/*
 * A raw context with white space, a control character or a byte that is
 * not ASCII gets no SID from the AVC and is not written to selinuxfs,
 * where the kernel would take the white space for the end of the context
 * and what follows it for the next field of the query.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <selinux/avc.h>
#include <selinux/selinux.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SCON "user_u:user_r:user_t:s0"
#define TCON "system_u:object_r:etc_t:s0"
#define NEWCON "system_u:object_r:usr_t:s0-s0:c0.c1023"
#define TCLASS 7

static char root[] = "/tmp/selinux-context-bytes-XXXXXX";
static unsigned int cases;

/* TCON, and what makes the rest of each read as the class of the query. */
static const char *const bad[] = {
	TCON " 6",
	TCON "\t6",
	TCON "\v6",
	TCON "\xa0"
	     "6",
	TCON "\n",
	" " TCON,
	TCON "\x1b[31m",
	TCON "\x7f",
	"syst\xc3\xa9m_u:object_r:etc_t:s0",
	NULL,
};

static void node_path(char *path, size_t len, const char *node)
{
	assert(snprintf(path, len, "%s/%s", root, node) < (int)len);
}

static void put(const char *node, const char *data, size_t len)
{
	char path[128];
	int fd;

	node_path(path, sizeof(path), node);
	fd = open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
	assert(fd >= 0);
	assert(write(fd, data, len) == (ssize_t)len);
	assert(close(fd) == 0);
}

/* What was written to the node since it was emptied. */
static const char *written(const char *node)
{
	static char buf[512];
	char path[128];
	ssize_t len;
	int fd;

	node_path(path, sizeof(path), node);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	assert(fd >= 0);
	len = read(fd, buf, sizeof(buf) - 1);
	assert(len >= 0);
	assert(close(fd) == 0);
	buf[len] = '\0';
	return buf;
}

/* The selinuxfs nodes that avc_open() reads. */
static void status_page(void)
{
	static char page[65536];
	long pagesize = sysconf(_SC_PAGESIZE);
	uint32_t status[5] = { 1, 2, 1, 1, 0 };

	assert(pagesize > 0 && (size_t)pagesize <= sizeof(page));
	memcpy(page, status, sizeof(status));
	put("status", page, (size_t)pagesize);
	put("enforce", "1", 1);
}

/*
 * Call one of the functions with contexts a, b and c and return what it
 * wrote to its node. The result of the call is left in *rc and errno.
 */
static const char *query(const char *node, const char *a, const char *b,
			 const char *c, int *rc)
{
	struct av_decision avd;
	char **list = NULL;
	char *con = NULL;
	int saved_errno;

	put(node, "", 0);
	errno = 0;
	if (!strcmp(node, "access"))
		*rc = security_compute_av_flags_raw(a, b, TCLASS, 0, &avd);
	else if (!strcmp(node, "create"))
		*rc = security_compute_create_name_raw(a, b, TCLASS, "name",
						       &con);
	else if (!strcmp(node, "member"))
		*rc = security_compute_member_raw(a, b, TCLASS, &con);
	else if (!strcmp(node, "relabel"))
		*rc = security_compute_relabel_raw(a, b, TCLASS, &con);
	else if (!strcmp(node, "user"))
		*rc = security_compute_user_raw(a, b, &list);
	else
		*rc = security_validatetrans_raw(a, b, TCLASS, c);
	saved_errno = errno;
	/* a node that is a file gives no answer to a query */
	free(con);
	assert(list == NULL);
	cases++;
	errno = saved_errno;
	return written(node);
}

static void check_queries(void)
{
	static const struct {
		const char *node;
		int contexts;
		const char *expected;
	} nodes[] = {
		{ "access", 2, SCON " " TCON " 7 0" },
		{ "create", 2, SCON " " TCON " 7 name" },
		{ "member", 2, SCON " " TCON " 7" },
		{ "relabel", 2, SCON " " TCON " 7" },
		{ "user", 2, SCON " " TCON },
		{ "validatetrans", 3, SCON " " TCON " 7 " NEWCON },
	};
	const char *con[3];
	int rc;

	for (size_t n = 0; n < sizeof(nodes) / sizeof(nodes[0]); n++) {
		const char *node = nodes[n].node;

		/* contexts without such bytes are written as they are */
		assert(!strcmp(query(node, SCON, TCON, NEWCON, &rc),
			       nodes[n].expected));

		for (int pos = 0; pos < nodes[n].contexts; pos++) {
			for (size_t i = 0; bad[i]; i++) {
				con[0] = SCON;
				con[1] = TCON;
				con[2] = NEWCON;
				con[pos] = bad[i];
				assert(!strcmp(query(node, con[0], con[1],
						     con[2], &rc),
					       ""));
				assert(rc == -1 && errno == EINVAL);
			}
		}
	}
}

static void check_sids(void)
{
	security_id_t sid, again;

	assert(avc_open(NULL, 0) == 0);

	assert(avc_context_to_sid_raw(TCON, &sid) == 0);
	assert(!strcmp(sid->ctx, TCON));
	assert(avc_context_to_sid(TCON, &again) == 0 && again == sid);
	cases += 2;

	for (size_t i = 0; bad[i]; i++) {
		sid = again;
		errno = 0;
		assert(avc_context_to_sid_raw(bad[i], &sid) == -1);
		assert(errno == EINVAL && sid == NULL);

		sid = again;
		errno = 0;
		assert(avc_context_to_sid(bad[i], &sid) == -1);
		assert(errno == EINVAL && sid == NULL);
		cases += 2;
	}

	/* no context at all, which the lookup must not read */
	for (int raw = 0; raw < 2; raw++) {
		const char *volatile none = NULL;

		sid = again;
		errno = 0;
		if (raw)
			assert(avc_context_to_sid_raw(none, &sid) == -1);
		else
			assert(avc_context_to_sid(none, &sid) == -1);
		assert(errno == EINVAL && sid == NULL);
		cases++;
	}

	avc_destroy();
}

static int no_log(int type __attribute__((unused)),
		  const char *fmt __attribute__((unused)), ...)
{
	return 0;
}

int main(void)
{
	union selinux_callback cb = { .func_log = no_log };
	static const char *const nodes[] = { "access", "create",
					     "member", "relabel",
					     "user",   "validatetrans",
					     "status", "enforce" };
	char path[128];

	selinux_set_callback(SELINUX_CB_LOG, cb);
	assert(mkdtemp(root));
	status_page();
	fini_selinuxmnt();
	set_selinuxmnt(root);

	check_queries();
	check_sids();

	for (size_t n = 0; n < sizeof(nodes) / sizeof(nodes[0]); n++) {
		node_path(path, sizeof(path), nodes[n]);
		assert(unlink(path) == 0);
	}
	assert(rmdir(root) == 0);

	printf("context-bytes: %u cases passed.\n", cases);
	return 0;
}

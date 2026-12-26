#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <selinux/avc.h>
#include <selinux/selinux.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char root[] = "/tmp/selinux-class-cache-XXXXXX";
static char record[1024];
static uint32_t policyload;
static security_id_t ssid, tsid;

int __wrap_security_compute_av_flags_raw(const char *scon, const char *tcon,
					 security_class_t tclass,
					 access_vector_t requested,
					 struct av_decision *avd);

/* The policy denies and audits everything. */
int __wrap_security_compute_av_flags_raw(const char *scon, const char *tcon,
					 security_class_t tclass,
					 access_vector_t requested,
					 struct av_decision *avd)
{
	(void)scon;
	(void)tcon;
	(void)tclass;
	(void)requested;
	avd->allowed = 0;
	avd->decided = ~0U;
	avd->auditallow = 0;
	avd->auditdeny = ~0U;
	avd->seqno = policyload;
	avd->flags = 0;
	return 0;
}

static int __attribute__((format(printf, 2, 3)))
log_record(int type, const char *fmt, ...)
{
	va_list ap;

	if (type != SELINUX_AVC)
		return 0;
	va_start(ap, fmt);
	vsnprintf(record, sizeof(record), fmt, ap);
	va_end(ap);
	return 0;
}

static void put(const char *path, const char *data, size_t len)
{
	int fd = open(path, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);

	assert(fd >= 0);
	assert(pwrite(fd, data, len, 0) == (ssize_t)len);
	assert(close(fd) == 0);
}

/* Create or remove a selinuxfs class with the permissions first=1, second=2. */
static void class_dir(const char *name, const char *index, const char *first,
		      const char *second, int create)
{
	char dir[128], perms[160], path[3][256];

	snprintf(dir, sizeof(dir), "%s/class/%s", root, name);
	snprintf(perms, sizeof(perms), "%s/perms", dir);
	snprintf(path[0], sizeof(path[0]), "%s/index", dir);
	snprintf(path[1], sizeof(path[1]), "%s/%s", perms, first);
	snprintf(path[2], sizeof(path[2]), "%s/%s", perms, second);
	if (create) {
		assert(mkdir(dir, 0700) == 0 && mkdir(perms, 0700) == 0);
		put(path[0], index, strlen(index));
		put(path[1], "1", 1);
		put(path[2], "2", 1);
	} else {
		assert(unlink(path[0]) == 0 && unlink(path[1]) == 0);
		assert(unlink(path[2]) == 0);
		assert(rmdir(perms) == 0 && rmdir(dir) == 0);
	}
}

/* Update the kernel status page in place, as a policy load does. */
static void load_policy(void)
{
	char path[64], page[65536] = { 0 };
	long pagesize = sysconf(_SC_PAGESIZE);
	uint32_t status[5];

	policyload++;
	status[0] = 1; /* version */
	status[1] = 2 * policyload; /* sequence */
	status[2] = 1; /* enforcing */
	status[3] = policyload;
	status[4] = 0; /* deny_unknown */
	assert(pagesize > 0 && (size_t)pagesize <= sizeof(page));
	memcpy(page, status, sizeof(status));
	snprintf(path, sizeof(path), "%s/status", root);
	put(path, page, policyload == 1 ? (size_t)pagesize : sizeof(status));
}

/*
 * An object manager's check: look the values up by name, as avc_has_perm(3)
 * asks, and audit the denial with the names that were asked for.
 */
static void check_stop(void)
{
	security_class_t tclass = string_to_security_class("service");
	access_vector_t stop = string_to_av_perm(tclass, "stop");

	assert(tclass == 70 && stop == 2);
	record[0] = '\0';
	errno = 0;
	assert(avc_has_perm(ssid, tsid, tclass, stop, NULL, NULL) == -1);
	assert(errno == EACCES);
	assert(strstr(record, "denied  { stop } for "));
	assert(strstr(record, " tclass=service "));
}

int main(void)
{
	union selinux_callback cb = { .func_log = log_record };
	security_class_t tclass;
	access_vector_t stop;
	char path[256];

	assert(mkdtemp(root));
	snprintf(path, sizeof(path), "%s/class", root);
	assert(mkdir(path, 0700) == 0);
	snprintf(path, sizeof(path), "%s/enforce", root);
	put(path, "1", 1);
	class_dir("service", "70", "start", "stop", 1);
	load_policy();
	fini_selinuxmnt();
	set_selinuxmnt(root);
	selinux_set_callback(SELINUX_CB_LOG, cb);
	assert(avc_open(NULL, 0) == 0);
	assert(avc_context_to_sid_raw("user_u:user_r:user_t:s0", &ssid) == 0);
	assert(avc_context_to_sid_raw("system_u:system_r:init_t:s0", &tsid) ==
	       0);

	/*
	 * avc_has_perm() processes a pending policy load, which flushes the
	 * class cache, before it audits the check it was called with.
	 */
	check_stop();
	load_policy();
	check_stop();
	check_stop();

	/* The same without the AVC; only value to name survives a flush. */
	tclass = string_to_security_class("service");
	stop = string_to_av_perm(tclass, "stop");
	selinux_flush_class_cache();
	assert(!strcmp(security_class_to_string(tclass), "service"));
	assert(!strcmp(security_av_perm_to_string(tclass, stop), "stop"));
	assert(!security_class_to_string(tclass + 1));
	assert(!security_av_perm_to_string(tclass + 1, stop));
	assert(!security_av_perm_to_string(tclass, stop << 1));
	errno = 0;
	assert(string_to_av_perm(tclass, "stop") == 0 && errno == EINVAL);

	/* The names of the loaded policy win once the value is looked up... */
	class_dir("service", "70", "start", "stop", 0);
	class_dir("unit", "70", "reload", "halt", 1);
	assert(string_to_security_class("unit") == tclass);
	assert(!strcmp(security_class_to_string(tclass), "unit"));
	assert(!strcmp(security_av_perm_to_string(tclass, stop), "halt"));
	/* ...and of the retired entries, the most recent one does. */
	selinux_flush_class_cache();
	assert(!strcmp(security_class_to_string(tclass), "unit"));
	assert(!strcmp(security_av_perm_to_string(tclass, stop), "halt"));

	avc_destroy();
	fini_selinuxmnt();
	class_dir("unit", "70", "reload", "halt", 0);
	snprintf(path, sizeof(path), "%s/class", root);
	assert(rmdir(path) == 0);
	snprintf(path, sizeof(path), "%s/enforce", root);
	assert(unlink(path) == 0);
	snprintf(path, sizeof(path), "%s/status", root);
	assert(unlink(path) == 0 && rmdir(root) == 0);
	puts("class cache flush: 3 AVC records and 11 name lookups passed");
	return 0;
}

#define _GNU_SOURCE
#include <assert.h>
#include <selinux/label.h>
#include <selinux/selinux.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#define ETC "/etc(/.*)? system_u:object_r:etc_t:s0\n"
#define MAIL "/etc/mail(/.*)? system_u:object_r:etc_mail_t:s0\n"
#define SSH "/etc/ssh(/.*)? system_u:object_r:sshd_key_t:s0\n"
#define SSH_RELABELED "/etc/ssh(/.*)? system_u:object_r:public_content_t:s0\n"
#define GSHADOW "/etc/gshadow -- system_u:object_r:shadow_t:s0\n"
#define SHADOW "/etc/shadow -- system_u:object_r:shadow_t:s0\n"
#define SHADOW_RELABELED \
	"/etc/shadow -- system_u:object_r:public_content_t:s0\n"

static const char reference[] = ETC SSH SHADOW;

/* What selabel_cmp(reference, rules) has to answer. */
static const struct {
	const char *rules;
	enum selabel_cmp_result expected;
} cases[] = {
	{ ETC SSH SHADOW, SELABEL_EQUAL },
	{ ETC SSH SHADOW GSHADOW, SELABEL_SUBSET },
	{ ETC MAIL SSH SHADOW, SELABEL_SUBSET },
	{ ETC MAIL SSH SHADOW GSHADOW, SELABEL_SUBSET },
	/* The reference's ssh entry is kept, after a twin with another label. */
	{ ETC SSH_RELABELED SSH SHADOW, SELABEL_SUBSET },
	{ ETC SSH SHADOW_RELABELED, SELABEL_INCOMPARABLE },
	{ ETC SSH SHADOW_RELABELED GSHADOW, SELABEL_INCOMPARABLE },
	{ ETC SSH "/etc/shadow -- <<none>>\n", SELABEL_INCOMPARABLE },
	{ ETC SSH_RELABELED SHADOW, SELABEL_INCOMPARABLE },
	/* The added literal decides subset/superset before the regexes. */
	{ ETC SSH_RELABELED SHADOW GSHADOW, SELABEL_INCOMPARABLE },
	/* The added regex sends the relabeled one to the successor search. */
	{ ETC MAIL SSH_RELABELED SHADOW, SELABEL_INCOMPARABLE },
};

static const char *compiler;

static int quiet(int type, const char *fmt, ...)
{
	(void)type;
	(void)fmt;
	return 0;
}

static struct selabel_handle *load(const char *path, const char *rules,
				   unsigned binary)
{
	const struct selinux_opt opts[] = { { SELABEL_OPT_PATH, path } };
	char bin[256];
	FILE *fp = fopen(path, "we");
	assert(fp && fputs(rules, fp) >= 0 && fclose(fp) == 0);
	if (binary) {
		pid_t pid = fork();
		assert(pid >= 0);
		if (!pid) {
			execl(compiler, compiler, path, NULL);
			_exit(127);
		}
		int status;
		assert(waitpid(pid, &status, 0) == pid);
		assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		/* With the text gone only the compiled file can be loaded. */
		assert(unlink(path) == 0);
	}
	struct selabel_handle *h = selabel_open(SELABEL_CTX_FILE, opts, 1);
	assert(h);
	snprintf(bin, sizeof(bin), "%s.bin", path);
	assert(unlink(binary ? bin : path) == 0);
	return h;
}

static enum selabel_cmp_result reverse(enum selabel_cmp_result result)
{
	if (result == SELABEL_SUBSET)
		return SELABEL_SUPERSET;
	if (result == SELABEL_SUPERSET)
		return SELABEL_SUBSET;
	return result;
}

int main(int argc, char **argv)
{
	unsigned failures = 0, total = 0;
	char path[128];

	assert(argc == 2);
	compiler = argv[1];
	char dir[] = "/tmp/selinux-label-cmp-XXXXXX";
	assert(mkdtemp(dir));
	snprintf(path, sizeof(path), "%s/contexts", dir);
	union selinux_callback cb = { .func_log = quiet };
	selinux_set_callback(SELINUX_CB_LOG, cb);
	for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		/* Bit 0: the reference is compiled; bit 1: the other one is. */
		for (unsigned binary = 0; binary < 4; binary++) {
			struct selabel_handle *h1 =
				load(path, reference, binary & 1);
			struct selabel_handle *h2 =
				load(path, cases[i].rules, binary & 2);
			enum selabel_cmp_result forward = selabel_cmp(h1, h2);
			enum selabel_cmp_result backward = selabel_cmp(h2, h1);
			if (forward != cases[i].expected ||
			    backward != reverse(cases[i].expected)) {
				fprintf(stderr,
					"label-cmp: case %u binary %u: got %d/%d, expected %d/%d\n",
					i, binary, forward, backward,
					cases[i].expected,
					reverse(cases[i].expected));
				failures++;
			}
			selabel_close(h2);
			selabel_close(h1);
			total++;
		}
	}
	assert(rmdir(dir) == 0);
	if (failures)
		return 1;
	printf("label-cmp: %u cases passed\n", total);
	return 0;
}

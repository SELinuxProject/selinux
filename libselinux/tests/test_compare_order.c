/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/label.h>
#include "label_file.h"

/* One regex line each: for the root, a chain of nodes and a sibling node. */
#define ROOT "/.* system_u:object_r:default_t:s0\n"
#define SRV "/srv/.* system_u:object_r:var_t:s0\n"
#define WWW "/srv/www/.* system_u:object_r:httpd_sys_content_t:s0\n"
#define WWW_DIR "/srv/www/.* -d system_u:object_r:httpd_sys_content_t:s0\n"
#define WWW_K "/srv/www/k.* system_u:object_r:cert_t:s0\n"
#define WWW_LOG "/srv/www/log.* system_u:object_r:httpd_log_t:s0\n"
#define KEYS "/srv/www/keys/.* system_u:object_r:cert_t:s0\n"
#define KEYS_PUB "/srv/www/keys/pub.* system_u:object_r:usr_t:s0\n"
#define FTP "/srv/ftp/.* system_u:object_r:public_content_t:s0\n"
#define LITERAL "/srv/www/keys/README system_u:object_r:usr_t:s0\n"

struct config {
	const char *base, *local;
	/* Give one entry another line number, as a compiled file may do. */
	uint32_t old_lineno, new_lineno;
};

#define BASE(b) { b, NULL, 0, 0 }
#define LOCAL(b, l) { b, l, 0, 0 }
#define MOVED(b, old, new) { b, NULL, old, new }

static const struct {
	struct config first, second;
	enum selabel_cmp_result expected;
} tests[] = {
	/* A node against its parent */
	{ BASE(WWW KEYS), BASE(WWW KEYS), SELABEL_EQUAL },
	{ BASE(WWW KEYS), BASE(KEYS WWW), SELABEL_INCOMPARABLE },
	{ BASE(WWW KEYS WWW_K), BASE(WWW WWW_K KEYS), SELABEL_INCOMPARABLE },
	{ BASE(KEYS WWW KEYS_PUB), BASE(KEYS KEYS_PUB WWW),
	  SELABEL_INCOMPARABLE },
	{ BASE(WWW_DIR KEYS WWW), BASE(KEYS WWW), SELABEL_SUPERSET },
	{ BASE(WWW_DIR KEYS WWW), BASE(WWW KEYS), SELABEL_INCOMPARABLE },
	/* A node against ancestors further up */
	{ BASE(SRV KEYS), BASE(KEYS SRV), SELABEL_INCOMPARABLE },
	{ BASE(ROOT KEYS), BASE(KEYS ROOT), SELABEL_INCOMPARABLE },
	/* Entries of the same node */
	{ BASE(WWW WWW_K), BASE(WWW_K WWW), SELABEL_INCOMPARABLE },
	/* Siblings, literals and comments do not affect any lookup */
	{ BASE(SRV WWW FTP), BASE(SRV FTP WWW), SELABEL_EQUAL },
	{ BASE(LITERAL WWW), BASE(WWW LITERAL), SELABEL_EQUAL },
	{ BASE(WWW KEYS), BASE("#\n" WWW "#\n#\n" KEYS), SELABEL_EQUAL },
	/* Extra entries on one side */
	{ BASE(WWW KEYS), BASE(ROOT WWW WWW_K KEYS SRV), SELABEL_SUBSET },
	{ BASE(WWW KEYS), BASE(KEYS WWW FTP), SELABEL_INCOMPARABLE },
	{ BASE(WWW KEYS), BASE(KEYS WWW_K WWW), SELABEL_INCOMPARABLE },
	{ BASE(WWW KEYS), BASE(KEYS_PUB KEYS WWW), SELABEL_INCOMPARABLE },
	{ BASE(WWW KEYS), BASE(KEYS WWW LITERAL), SELABEL_INCOMPARABLE },
	/* Entries spread over two inputs */
	{ BASE(WWW KEYS), LOCAL("#\n" WWW, KEYS), SELABEL_EQUAL },
	{ BASE(WWW KEYS), LOCAL("#\n" KEYS, WWW), SELABEL_INCOMPARABLE },
	{ LOCAL(WWW, KEYS), LOCAL(KEYS, WWW), SELABEL_INCOMPARABLE },
	/* The second input repeats entries of the first */
	{ BASE(WWW KEYS), LOCAL(WWW KEYS, WWW), SELABEL_SUBSET },
	{ BASE(KEYS WWW), LOCAL(WWW KEYS, WWW), SELABEL_SUBSET },
	{ BASE(WWW KEYS), LOCAL(KEYS WWW, KEYS), SELABEL_SUBSET },
	{ BASE(WWW KEYS), LOCAL(KEYS WWW, WWW KEYS), SELABEL_SUBSET },
	{ LOCAL(WWW KEYS, WWW), LOCAL(WWW, WWW KEYS), SELABEL_INCOMPARABLE },
	{ LOCAL(KEYS WWW, KEYS), LOCAL(KEYS, KEYS WWW), SELABEL_INCOMPARABLE },
	{ BASE(KEYS WWW SRV), LOCAL(SRV WWW KEYS, WWW SRV), SELABEL_SUBSET },
	{ BASE(WWW SRV FTP), LOCAL(SRV WWW FTP, SRV FTP), SELABEL_SUBSET },
	/* No single copy of the repeated entry suits all related entries */
	{ BASE(ROOT SRV FTP), LOCAL(SRV ROOT FTP, SRV), SELABEL_INCOMPARABLE },
	{ BASE(WWW SRV FTP), LOCAL(SRV WWW FTP, SRV), SELABEL_INCOMPARABLE },
	{ BASE(WWW ROOT WWW_K), LOCAL(ROOT WWW WWW_K, ROOT),
	  SELABEL_INCOMPARABLE },
	{ BASE(KEYS WWW SRV), LOCAL(WWW KEYS SRV, WWW), SELABEL_INCOMPARABLE },
	/* Descending line numbers in the parent node */
	{ BASE(KEYS WWW_LOG WWW), MOVED("#\n" KEYS WWW_LOG WWW, 4, 1),
	  SELABEL_INCOMPARABLE },
	{ BASE(WWW_LOG WWW KEYS), MOVED("#\n" KEYS WWW_LOG WWW, 4, 1),
	  SELABEL_EQUAL },
	{ BASE(KEYS WWW), MOVED("#\n" KEYS WWW WWW_LOG, 4, 1),
	  SELABEL_INCOMPARABLE },
	{ BASE(WWW KEYS), MOVED("#\n" KEYS WWW WWW_LOG, 4, 1), SELABEL_SUBSET },
	/* Descending line numbers in the child node */
	{ BASE(WWW KEYS KEYS_PUB), MOVED("#\n" WWW KEYS KEYS_PUB, 4, 1),
	  SELABEL_INCOMPARABLE },
	{ BASE(KEYS KEYS_PUB WWW), MOVED(KEYS KEYS_PUB WWW, 1, 4),
	  SELABEL_INCOMPARABLE },
	/* On equal line numbers the ancestor takes precedence */
	{ BASE(WWW KEYS), MOVED(WWW KEYS, 2, 1), SELABEL_INCOMPARABLE },
	{ BASE(KEYS WWW), MOVED(WWW KEYS, 2, 1), SELABEL_EQUAL },
};

static const char *compiler;
static bool fail_calloc;

void *__real_calloc(size_t nmemb, size_t size);
void *__wrap_calloc(size_t nmemb, size_t size);

void *__wrap_calloc(size_t nmemb, size_t size)
{
	if (fail_calloc) {
		errno = ENOMEM;
		return NULL;
	}
	return __real_calloc(nmemb, size);
}

static void put(const char *path, const char *text, unsigned int binary)
{
	FILE *fp = fopen(path, "we");
	assert(fp && fputs(text, fp) >= 0 && fclose(fp) == 0);
	if (binary) {
		pid_t pid = fork();
		assert(pid >= 0);
		if (!pid) {
			execl(compiler, compiler, path, (char *)NULL);
			_exit(127);
		}
		int status;
		assert(waitpid(pid, &status, 0) == pid);
		assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		/* Without the text only the compiled file can be loaded. */
		assert(unlink(path) == 0);
	}
}

static unsigned int renumber(struct spec_node *node, uint32_t old_lineno,
			     uint32_t new_lineno)
{
	unsigned int found = 0;

	for (uint32_t i = 0; i < node->regex_specs_num; i++) {
		if (node->regex_specs[i].lineno == old_lineno) {
			node->regex_specs[i].lineno = new_lineno;
			found++;
		}
	}
	for (uint32_t i = 0; i < node->children_num; i++)
		found += renumber(&node->children[i], old_lineno, new_lineno);
	return found;
}

static struct selabel_handle *load(const char *dir, const struct config *config,
				   unsigned int binary)
{
	static const char *const suffixes[] = { "", ".bin", ".local",
						".local.bin" };
	char base[256], path[sizeof(base) + sizeof(".local.bin")];
	struct selinux_opt opt = { SELABEL_OPT_PATH, base };
	struct selabel_handle *h;

	snprintf(base, sizeof(base), "%s/contexts", dir);
	put(base, config->base, binary);
	if (config->local) {
		snprintf(path, sizeof(path), "%s.local", base);
		put(path, config->local, binary);
	}

	h = selabel_open(SELABEL_CTX_FILE, &opt, 1);
	assert(h);
	if (config->old_lineno) {
		struct saved_data *data = h->data;
		assert(renumber(data->root, config->old_lineno,
				config->new_lineno) == 1);
	}

	for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
		snprintf(path, sizeof(path), "%s%s", base, suffixes[i]);
		assert(unlink(path) == 0 || errno == ENOENT);
	}
	return h;
}

static void same_labels(struct selabel_handle *h1, struct selabel_handle *h2)
{
	static const char *const keys[] = { "/srv/www/log",
					    "/srv/www/keys/tls.key",
					    "/srv/www/keys/pub.key" };

	for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
		char *con1 = NULL, *con2 = NULL;
		assert(selabel_lookup_raw(h1, &con1, keys[i], S_IFREG) == 0);
		assert(selabel_lookup_raw(h2, &con2, keys[i], S_IFREG) == 0);
		assert(!strcmp(con1, con2));
		freecon(con1);
		freecon(con2);
	}
}

static enum selabel_cmp_result swapped(enum selabel_cmp_result result)
{
	if (result == SELABEL_SUBSET)
		return SELABEL_SUPERSET;
	if (result == SELABEL_SUPERSET)
		return SELABEL_SUBSET;
	return result;
}

static int quiet(int type, const char *fmt, ...)
{
	(void)type;
	(void)fmt;
	return 0;
}

int main(int argc, char **argv)
{
	char dir[] = "/tmp/selinux-compare-order-XXXXXX";
	union selinux_callback cb = { .func_log = quiet };
	unsigned int cases = 0;

	assert(argc == 2);
	compiler = argv[1];
	assert(mkdtemp(dir));
	selinux_set_callback(SELINUX_CB_LOG, cb);

	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		/* Bit 0: compile the first input, bit 1: the second */
		for (unsigned int binary = 0; binary < 4; binary++) {
			struct selabel_handle *h1 =
				load(dir, &tests[i].first, binary & 1);
			struct selabel_handle *h2 =
				load(dir, &tests[i].second, binary & 2);

			assert(selabel_cmp(h1, h1) == SELABEL_EQUAL);
			assert(selabel_cmp(h2, h2) == SELABEL_EQUAL);
			assert(selabel_cmp(h1, h2) == tests[i].expected);
			assert(selabel_cmp(h2, h1) ==
			       swapped(tests[i].expected));
			if (tests[i].expected == SELABEL_EQUAL)
				same_labels(h1, h2);

			/* An order that cannot be checked is not accepted. */
			fail_calloc = true;
			assert(selabel_cmp(h1, h2) == SELABEL_INCOMPARABLE);
			fail_calloc = false;

			selabel_close(h2);
			selabel_close(h1);
			cases++;
		}
	}

	assert(rmdir(dir) == 0);
	printf("compare-order: %u cases passed\n", cases);
	return 0;
}

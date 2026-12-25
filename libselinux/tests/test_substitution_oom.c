/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <selinux/label.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void *live[16];
static unsigned calls, outstanding, fail_at, cases;
static bool active;

void *__real_malloc(size_t size);
void __real_free(void *ptr);

void *__wrap_malloc(size_t size);
void __wrap_free(void *ptr);

void *__wrap_malloc(size_t size)
{
	if (active && ++calls == fail_at) {
		errno = ENOMEM;
		return NULL;
	}
	void *ptr = __real_malloc(size);
	if (active && ptr) {
		unsigned i;
		for (i = 0; i < 16 && live[i]; i++) {
		}
		assert(i < 16);
		live[i] = ptr;
		outstanding++;
	}
	return ptr;
}

void __wrap_free(void *ptr)
{
	for (unsigned i = 0; ptr && i < 16; i++) {
		if (live[i] == ptr) {
			live[i] = NULL;
			outstanding--;
			break;
		}
	}
	__real_free(ptr);
}

static void put(const char *path, const char *text)
{
	FILE *fp = fopen(path, "we");
	assert(fp && fputs(text, fp) >= 0 && fclose(fp) == 0);
}

/* Resolve path itself, or as the only alias of a key no entry rewrites. */
static int lookup(struct selabel_handle *h, char **con, const char *path,
		  bool alias, unsigned fail)
{
	const char *aliases[] = { path, NULL };
	int rc;

	*con = NULL;
	calls = 0;
	fail_at = fail;
	active = true;
	if (alias)
		rc = selabel_lookup_best_match_raw(h, con, "/other", aliases,
						   0);
	else
		rc = selabel_lookup_raw(h, con, path, 0);
	active = false;
	assert(!outstanding);
	return rc;
}

static void check(struct selabel_handle *h, const char *path, const char *type,
		  unsigned substitutions)
{
	for (unsigned alias = 0; alias < 2; alias++) {
		char *con;
		/* Compile the regexes first to keep them out of the count. */
		assert(selabel_lookup_raw(h, &con, "/other", 0) == 0);
		freecon(con);
		assert(selabel_lookup_raw(h, &con, path, 0) == 0);
		freecon(con);
		assert(lookup(h, &con, path, alias, 0) == 0);
		assert(strstr(con, type));
		freecon(con);
		unsigned allocations = calls;
		assert(allocations >= substitutions);
		for (unsigned n = 1; n <= allocations; n++) {
			for (unsigned ambient = 0; ambient < 2; ambient++) {
				errno = ambient ? ENOENT : EIO;
				int rc = lookup(h, &con, path, alias, n);
				assert(rc == -1 && errno == ENOMEM && !con);
				assert(calls == n);
				assert(lookup(h, &con, path, alias, 0) == 0);
				assert(strstr(con, type));
				freecon(con);
				cases++;
			}
		}
	}
}

int main(void)
{
	char tmp[] = "/tmp/selinux-substitution-oom-XXXXXX", fc[128], subs[128],
	     dist[128];
	assert(mkdtemp(tmp));
	snprintf(fc, sizeof(fc), "%s/fc", tmp);
	snprintf(subs, sizeof(subs), "%s/fc.subs", tmp);
	snprintf(dist, sizeof(dist), "%s/fc.subs_dist", tmp);
	put(fc, "/.* system_u:object_r:default_t:s0\n"
		"/var/www(/.*)? system_u:object_r:www_t:s0\n"
		"/stage(/.*)? system_u:object_r:stage_t:s0\n");
	put(subs, "/srv/site /var/www\n"
		  "/srv/wild/* /var/www\n"
		  "/srv/chain /mid\n"
		  "/srv/both /stage\n");
	put(dist, "/mid /var/www\n"
		  "/srv/both /var/www\n");
	struct selinux_opt opts[] = { { SELABEL_OPT_PATH, fc } };
	struct selabel_handle *h = selabel_open(SELABEL_CTX_FILE, opts, 1);
	assert(h);

	check(h, "/srv/site/key", ":www_t:", 1);
	check(h, "/srv//site/key/", ":www_t:", 2);
	check(h, "/srv/wild/a/key", ":www_t:", 1);
	check(h, "/mid/key", ":www_t:", 1);
	/* Must not be labelled as /srv/chain/key nor as /mid/key. */
	check(h, "/srv/chain/key", ":www_t:", 2);
	/* The dist entry must not take over when the local rewrite fails. */
	check(h, "/srv/both/key", ":stage_t:", 1);
	check(h, "/srv/plain/key", ":default_t:", 0);

	selabel_close(h);
	assert(unlink(dist) == 0 && unlink(subs) == 0 && unlink(fc) == 0);
	assert(rmdir(tmp) == 0);
	printf("substitution-oom: %u scenarios passed\n", cases);
	return 0;
}

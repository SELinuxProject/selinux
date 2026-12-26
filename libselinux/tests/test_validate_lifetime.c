/*
 * A validation callback is allowed to free the context it receives and to
 * hand back another one. Threads that share the handle read the context of a
 * specification at the same time, so the loaded string has to stay usable.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <selinux/label.h>
#include <selinux/selinux.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "label_internal.h"

#define ALIAS "system_u:object_r:alias_t:s0"
#define CANONICAL "system_u:object_r:canonical_t:s0"

static char path[256];
static struct selabel_handle *shared;
static const char *shared_keys[2];
static uint8_t shared_digests[2][SHA1_HASH_SIZE];
static const char *replacement;
static int result;
static unsigned calls, cases;

static void *reader(void *arg)
{
	(void)arg;
	for (unsigned i = 0; i < 2; i++) {
		uint8_t digest[SHA1_HASH_SIZE];
		assert(selabel_partial_match(shared, shared_keys[i]));
		assert(selabel_hash_all_partial_matches(shared, shared_keys[i],
							digest));
		assert(!memcmp(digest, shared_digests[i], sizeof(digest)));
	}
	return NULL;
}

static int validate(char **ctx)
{
	calls++;
	if (strcmp(*ctx, ALIAS) != 0)
		return 0;
	/* Freed memory may still read fine, so spoil the string first. */
	strcpy(*ctx, "<<none>>");
	if (shared) {
		pthread_t thread;
		assert(pthread_create(&thread, NULL, reader, NULL) == 0);
		assert(pthread_join(thread, NULL) == 0);
	}
	freecon(*ctx);
	*ctx = strdup(replacement);
	assert(*ctx);
	errno = EINVAL;
	return result;
}

static int canoncon(const char *file, unsigned lineno, char **ctx)
{
	(void)file;
	(void)lineno;
	return validate(ctx) < 0;
}

static int quiet(int type, const char *fmt, ...)
{
	(void)type;
	(void)fmt;
	return 0;
}

static struct selabel_handle *open_handle(unsigned backend, const char *rule,
					  const char *context,
					  unsigned validating)
{
	FILE *fp = fopen(path, "we");
	assert(fp && fprintf(fp, "%s %s\n", rule, context) > 0);
	assert(fclose(fp) == 0);
	struct selinux_opt opts[] = {
		{ SELABEL_OPT_PATH, path },
		{ SELABEL_OPT_VALIDATE, validating ? "1" : NULL },
	};
	return selabel_open(backend, opts, 2);
}

static void lookup(struct selabel_handle *h, const char *key, int type)
{
	char *context = NULL;
	assert(selabel_lookup_raw(h, &context, key, type) == 0);
	assert(strcmp(context, CANONICAL) == 0);
	freecon(context);
	assert(selabel_lookup(h, &context, key, type) == 0);
	assert(strstr(context, ":canonical_t"));
	freecon(context);
}

/* An entry validated by its first lookup keeps its loaded string intact. */
static void test_lookup(unsigned backend, const char *rule, const char *key,
			int type, unsigned legacy, int success)
{
	struct selabel_handle *h = open_handle(backend, rule, ALIAS, 0);
	if (!h && errno == ENOTSUP)
		return;
	assert(h);
	h->validating = !legacy;

	const char *loaded = h->func_lookup(h, key, type)->ctx_raw;
	if (backend == SELABEL_CTX_FILE) {
		shared = h;
		shared_keys[0] = key;
		shared_keys[1] = "/dir";
		for (unsigned i = 0; i < 2; i++)
			assert(selabel_hash_all_partial_matches(
				h, shared_keys[i], shared_digests[i]));
	}

	char *context = NULL;
	replacement = CANONICAL;
	calls = 0;
	result = -1;
	errno = 0;
	assert(selabel_lookup_raw(h, &context, key, type) < 0);
	assert(errno == EINVAL);
	assert(strcmp(loaded, ALIAS) == 0);

	result = success;
	lookup(h, key, type);
	lookup(h, key, type);
	assert(calls == 2);
	assert(strcmp(loaded, ALIAS) == 0);

	shared = NULL;
	selabel_close(h);
	cases++;
}

/* Matching and the digests go by the context that lookups return. */
static void test_open(const char *rule, const char *key)
{
	uint8_t expected[SHA1_HASH_SIZE], digest[SHA1_HASH_SIZE];
	struct selabel_handle *h;
	char *context = NULL;

	result = 0;
	h = open_handle(SELABEL_CTX_FILE, rule, CANONICAL, 1);
	assert(h);
	lookup(h, key, 0);
	assert(selabel_hash_all_partial_matches(h, "/dir", expected));
	selabel_close(h);

	replacement = CANONICAL;
	h = open_handle(SELABEL_CTX_FILE, rule, ALIAS, 1);
	assert(h);
	assert(selabel_hash_all_partial_matches(h, "/dir", digest));
	assert(!memcmp(digest, expected, sizeof(digest)));
	lookup(h, key, 0);
	selabel_close(h);

	replacement = "<<none>>";
	h = open_handle(SELABEL_CTX_FILE, rule, ALIAS, 1);
	assert(h);
	assert(selabel_lookup_raw(h, &context, key, 0) < 0 && errno == ENOENT);
	selabel_close(h);
	cases += 3;
}

static void test_all(unsigned legacy)
{
	static const char *const rules[] = { "/dir/sub/file", "/dir/sub/.*" };

	for (unsigned i = 0; i < 2; i++) {
		test_lookup(SELABEL_CTX_FILE, rules[i], "/dir/sub/file", 0,
			    legacy, 0);
		test_open(rules[i], "/dir/sub/file");
	}
	test_lookup(SELABEL_CTX_MEDIA, "key", "key", 0, legacy, 0);
	test_lookup(SELABEL_CTX_X, "property key", "key", SELABEL_X_PROP,
		    legacy, 0);
	test_lookup(SELABEL_CTX_DB, "db_table key", "key", SELABEL_DB_TABLE,
		    legacy, 0);
}

int main(void)
{
	char dir[] = "/tmp/selinux-validate-lifetime-XXXXXX";
	assert(mkdtemp(dir));
	snprintf(path, sizeof(path), "%s/contexts", dir);
	union selinux_callback cb = { .func_log = quiet };
	selinux_set_callback(SELINUX_CB_LOG, cb);
	cb.func_validate = validate;
	selinux_set_callback(SELINUX_CB_VALIDATE, cb);

	test_all(0);
	/* A positive result counts as success too and must be final. */
	test_lookup(SELABEL_CTX_MEDIA, "key", "key", 0, 0, 1);

	set_matchpathcon_canoncon(canoncon);
	test_all(1);

	assert(unlink(path) == 0);
	assert(rmdir(dir) == 0);
	printf("validate-lifetime: %u cases passed\n", cases);
	return 0;
}

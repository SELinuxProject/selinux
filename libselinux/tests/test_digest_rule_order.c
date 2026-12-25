/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <selinux/label.h>
#include <selinux/selinux.h>

#define DIGEST_LEN 20
#define CTX(type) " system_u:object_r:" type ":s0\n"

/* Regex specs stored in the spec nodes srv/vault and srv/vault/app. */
#define KEY_RULE "/srv/vault/.*\\.key" CTX("secret_t")
#define APP_RULE "/srv/vault/app/.*" CTX("public_t")
/* A second regex spec stored in the same node as KEY_RULE. */
#define PEM_RULE "/srv/vault/.*\\.(key|pem)" CTX("public_t")
/* A literal spec, preferred over any regex spec regardless of the order. */
#define LITERAL_RULE "/srv/vault/app/site\\.key" CTX("literal_t")
#define OTHER_RULE "/opt/other(/.*)?" CTX("other_t")

static const char file[] = "/srv/vault/app/site.key";
static const char *const dirs[] = { "/", "/srv", "/srv/vault",
				    "/srv/vault/app" };
#define DIRS_NUM (sizeof(dirs) / sizeof(dirs[0]))

struct result {
	uint8_t digests[DIRS_NUM][DIGEST_LEN];
	char type[32];
};

static char fc[64], local[64];

static void put(const char *path, const char *text)
{
	FILE *fp = fopen(path, "w");
	assert(fp && fputs(text, fp) >= 0 && fclose(fp) == 0);
}

/*
 * Load the given file_contexts and file_contexts.local, and return the type
 * assigned to the file together with the digests of the directories above it.
 */
static struct result load(const char *base_rules, const char *local_rules)
{
	struct selinux_opt opts[] = { { SELABEL_OPT_PATH, fc } };
	struct selabel_handle *h;
	struct result res;
	char *context = NULL, *type, *end;

	put(fc, base_rules);
	put(local, local_rules);

	h = selabel_open(SELABEL_CTX_FILE, opts, 1);
	assert(h);

	assert(selabel_lookup_raw(h, &context, file, 0) == 0);
	type = strstr(context, ":object_r:");
	assert(type);
	type += strlen(":object_r:");
	end = strchr(type, ':');
	assert(end && (size_t)(end - type) < sizeof(res.type));
	memcpy(res.type, type, end - type);
	res.type[end - type] = '\0';
	freecon(context);

	for (size_t i = 0; i < DIRS_NUM; i++) {
		uint8_t *digest = res.digests[i];

		assert(selabel_hash_all_partial_matches(h, dirs[i], digest));
	}

	selabel_close(h);
	return res;
}

/* Count the directories whose digest differs between the two results. */
static size_t changed_dirs(const struct result *r1, const struct result *r2)
{
	size_t num = 0;

	for (size_t i = 0; i < DIRS_NUM; i++) {
		if (memcmp(r1->digests[i], r2->digests[i], DIGEST_LEN) != 0)
			num++;
	}

	return num;
}

/*
 * A directory whose stored digest still matches is skipped by restorecon, so
 * the digest of every directory above the file has to change whenever the
 * label of the file does.
 */
static void check(const struct result *r1, const struct result *r2,
		  const char *type1, const char *type2)
{
	bool changed = strcmp(type1, type2) != 0;

	assert(strcmp(r1->type, type1) == 0);
	assert(strcmp(r2->type, type2) == 0);
	assert(changed_dirs(r1, r2) == (changed ? DIRS_NUM : 0));
}

int main(void)
{
	char tmp[] = "/tmp/digest-rule-order-XXXXXX";
	struct result r1, r2;
	unsigned cases = 0;

	assert(mkdtemp(tmp));
	snprintf(fc, sizeof(fc), "%s/fc", tmp);
	snprintf(local, sizeof(local), "%s/fc.local", tmp);

	/* Two regex specs of different nodes swapped within one file. */
	r1 = load(KEY_RULE APP_RULE, "");
	r2 = load(APP_RULE KEY_RULE, "");
	check(&r1, &r2, "public_t", "secret_t");
	cases++;

	/* The same swap in file_contexts.local. */
	r1 = load(OTHER_RULE, KEY_RULE APP_RULE);
	r2 = load(OTHER_RULE, APP_RULE KEY_RULE);
	check(&r1, &r2, "public_t", "secret_t");
	cases++;

	/* One of the two moved to the later file, and the other one. */
	r1 = load(KEY_RULE APP_RULE, "");
	r2 = load(APP_RULE, KEY_RULE);
	check(&r1, &r2, "public_t", "secret_t");
	r1 = load(KEY_RULE, APP_RULE);
	check(&r1, &r2, "public_t", "secret_t");
	cases += 2;

	/* Two regex specs of the same node swapped. */
	r1 = load(KEY_RULE PEM_RULE, "");
	r2 = load(PEM_RULE KEY_RULE, "");
	check(&r1, &r2, "public_t", "secret_t");
	cases++;

	/* The same swap, which changes the label of /srv/vault/other.key. */
	r1 = load(KEY_RULE PEM_RULE APP_RULE, "");
	r2 = load(PEM_RULE KEY_RULE APP_RULE, "");
	assert(strcmp(r1.type, "public_t") == 0);
	assert(strcmp(r2.type, "public_t") == 0);
	assert(memcmp(r1.digests[2], r2.digests[2], DIGEST_LEN) != 0);
	cases++;

	/* A literal spec wins wherever it is. */
	r1 = load(LITERAL_RULE KEY_RULE APP_RULE, "");
	r2 = load(KEY_RULE APP_RULE LITERAL_RULE, "");
	check(&r1, &r2, "literal_t", "literal_t");
	cases++;

	/* Only the order counts, not the line numbers. */
	r1 = load(KEY_RULE APP_RULE, "");
	r2 = load("# comment\n\n" KEY_RULE "\n" APP_RULE, "");
	check(&r1, &r2, "public_t", "public_t");
	r1 = load(APP_RULE, KEY_RULE);
	r2 = load("\n" APP_RULE, "# comment\n" KEY_RULE);
	check(&r1, &r2, "secret_t", "secret_t");
	cases += 2;

	assert(unlink(fc) == 0 && unlink(local) == 0 && rmdir(tmp) == 0);
	printf("Digest rule order: %u scenarios passed.\n", cases);
	return 0;
}

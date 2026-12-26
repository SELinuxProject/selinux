/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <selinux/selinux.h>

static char subs[128];

static void check(const char *text, size_t len, const char *name,
		  const char *expected)
{
	FILE *fp = fopen(subs, "w");
	char *sub;

	assert(fp && fwrite(text, 1, len, fp) == len && fclose(fp) == 0);
	sub = selinux_boolean_sub(name);
	assert(sub);
	if (strcmp(sub, expected) != 0) {
		fprintf(stderr, "%s: got %s, expected %s\n", name, sub,
			expected);
		abort();
	}
	free(sub);
}

#define CHECK(text, name, expected) \
	check(text, sizeof(text) - 1, name, expected)

int main(void)
{
	char tmp[] = "/tmp/boolean-sub-XXXXXX";
	char line[120];
	unsigned cases = 0;

	assert(mkdtemp(tmp));
	snprintf(subs, sizeof(subs), "%s/booleans.subs_dist", tmp);
	assert(selinux_set_policy_root(tmp) == 0);

	/* Complete lines, with and without a final newline. */
	CHECK("allow_ypbind nis_enabled\nallow_ptrace\n", "allow_ypbind",
	      "nis_enabled");
	CHECK("allow_ypbind nis_enabled\nallow_ptrace\n", "allow_ptrace",
	      "allow_ptrace");
	CHECK("allow_ptrace\nallow_ypbind nis_enabled", "allow_ypbind",
	      "nis_enabled");
	cases += 3;

	/*
	 * A last line holding only the old name and no newline has no
	 * replacement; it must not pick up "nis_enabled", which the
	 * previous line left behind its terminating NUL.
	 */
	CHECK("allow_ypbind nis_enabled\nallow_ptrace", "allow_ptrace",
	      "allow_ptrace");
	CHECK("allow_ypbind nis_enabled\n\tallow_ptrace", "allow_ptrace",
	      "allow_ptrace");
	cases += 2;

	/* Nor may anything behind a NUL inside a line be parsed. */
	CHECK("allow_ptrace\0nis_enabled\n", "allow_ptrace", "allow_ptrace");
	cases++;

	/*
	 * Such a line of 119 bytes fills getline()'s initial buffer, so
	 * the parse must stop at its last byte (seen by ASan or valgrind).
	 */
	snprintf(line, sizeof(line), "%119s", "allow_ypbind");
	check(line, sizeof(line) - 1, "allow_ypbind", "allow_ypbind");
	cases++;

	assert(unlink(subs) == 0 && rmdir(tmp) == 0);
	printf("boolean-sub: %u scenarios passed\n", cases);
	return 0;
}

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <selinux/selinux.h>

#include "mcstrans.h"
#include "mls_level.h"

/* Must exceed CACHE_MAX_ENTRIES (65536) in mcstrans.c */
#define EXHAUST_VARIANTS 65600

int __wrap_is_selinux_mls_enabled(void);
const char *__wrap_selinux_translations_path(void);
char *__real_mls_level_to_string(mls_level_t *l);
char *__wrap_mls_level_to_string(mls_level_t *l);

static char trans_path[] = "/tmp/mcstrans-setrans-XXXXXX";
static unsigned int level_formats;

int __wrap_is_selinux_mls_enabled(void)
{
	return 1;
}

const char *__wrap_selinux_translations_path(void)
{
	return trans_path;
}

char *__wrap_mls_level_to_string(mls_level_t *l)
{
	level_formats++;
	return __real_mls_level_to_string(l);
}

static void write_setrans(void)
{
	int fd = mkstemp(trans_path);
	FILE *fp;

	assert(fd >= 0);
	fp = fdopen(fd, "w");
	assert(fp);
	fprintf(fp, "Domain=DEFAULT\n"
		    "s0=SystemLow\n"
		    "s1=UNCLASSIFIED\n"
		    "s1=UNCLAS\n"
		    "s15:c0.c1023=SystemHigh\n"
		    "Base=Sensitivity Levels\n"
		    "s2:c0,c10.c20=SECRET\n"
		    "s3:c0,c10.c20=TOP SECRET\n"
		    "s4:c0,c10.c20=TOP-SECRET\n"
		    "ModifierGroup=Releasable To\n"
		    "Whitespace=- ,/\n"
		    "Join=/\n"
		    "Prefix=REL TO\n"
		    "Default=c10.c20\n"
		    "~c10=AA\n"
		    "~c11=BB\n"
		    "~c12=CC\n");
	assert(fclose(fp) == 0);
}

static void expect_untrans(const char *in, const char *expected,
			   int expect_cache_hit)
{
	char *out = NULL;
	unsigned int before = level_formats;

	assert(untrans_context(in, &out) == 0);
	assert(out != NULL);
	if (strcmp(out, expected)) {
		fprintf(stderr, "MISMATCH untrans in=[%s] out=[%s] exp=[%s]\n",
			in, out, expected);
		abort();
	}
	if (expect_cache_hit)
		assert(level_formats == before);
	else
		assert(level_formats > before);
	free(out);
}

static void expect_trans(const char *in, const char *expected,
			 int expect_cache_hit)
{
	char *out = NULL;
	unsigned int before = level_formats;

	assert(trans_context(in, &out) == 0);
	assert(out != NULL);
	if (strcmp(out, expected)) {
		fprintf(stderr, "MISMATCH trans in=[%s] out=[%s] exp=[%s]\n",
			in, out, expected);
		abort();
	}
	if (expect_cache_hit)
		assert(level_formats == before);
	else
		assert(level_formats > before);
	free(out);
}

int main(void)
{
	char buf[256];
	unsigned int i;

	write_setrans();
	assert(init_translations() == 0);

	/* Configured aliases remain directly cached in trans_to_raw. */
	expect_untrans("u:r:t:UNCLAS", "u:r:t:s1", 1);

	/* Canonical computed single level is cached on first lookup. */
	expect_untrans("u:r:t:SECRET REL TO AA", "u:r:t:s2:c0,c11.c20", 0);
	expect_untrans("u:r:t:SECRET REL TO AA", "u:r:t:s2:c0,c11.c20", 1);

	/* Noncanonical variants still translate, but must not be cached. */
	expect_untrans("u:r:t:secret rel to aa", "u:r:t:s2:c0,c11.c20", 0);
	expect_untrans("u:r:t:secret rel to aa", "u:r:t:s2:c0,c11.c20", 0);
	expect_untrans("u:r:t:SECRET   REL TO   AA", "u:r:t:s2:c0,c11.c20", 0);
	expect_untrans("u:r:t:SECRET   REL TO   AA", "u:r:t:s2:c0,c11.c20", 0);
	expect_untrans("u:r:t:SECRET REL TO AA !!!", "u:r:t:s2:c0,c11.c20", 0);
	expect_untrans("u:r:t:SECRET REL TO AA !!!", "u:r:t:s2:c0,c11.c20", 0);

	/* Noncanonical lower and upper range halves must not be cached. */
	expect_untrans("u:r:t:secret rel to bb-SystemHigh",
		       "u:r:t:s2:c0,c10,c12.c20-s15:c0.c1023", 0);
	expect_untrans("u:r:t:secret rel to bb", "u:r:t:s2:c0,c10,c12.c20", 0);
	expect_untrans("u:r:t:SystemLow-secret rel to cc",
		       "u:r:t:s0-s2:c0,c10,c11,c13.c20", 0);
	expect_untrans("u:r:t:secret rel to cc", "u:r:t:s2:c0,c10,c11,c13.c20",
		       0);

	/*
	 * Upper half containing '-' must remain uncached even when canonical
	 * (preserves ANT-2026-SC4ZWN2V / 015cfcb0).
	 */
	expect_untrans("u:r:t:SystemLow-TOP-SECRET REL TO AA",
		       "u:r:t:s0-s4:c0,c11.c20", 0);
	expect_untrans("u:r:t:TOP-SECRET REL TO AA", "u:r:t:TOP-s2:c0,c11.c20",
		       1);

	/*
	 * Flooding untrans_context() with > CACHE_MAX_ENTRIES noncanonical
	 * variants of one level must not exhaust domain->cache_entries or
	 * disable caching for subsequent canonical trans_context() lookups.
	 */
	for (i = 0; i < EXHAUST_VARIANTS; i++) {
		char suffix[17];
		unsigned int x = i;
		unsigned int j;
		char *out = NULL;

		for (j = 0; j < 16; j++) {
			suffix[j] = (x & 1U) ? '!' : '@';
			x >>= 1;
		}
		suffix[16] = '\0';
		snprintf(buf, sizeof(buf), "u:r:t:SECRET REL TO AA %s", suffix);
		assert(untrans_context(buf, &out) == 0);
		assert(out != NULL);
		assert(!strcmp(out, "u:r:t:s2:c0,c11.c20"));
		free(out);
	}

	/* Subsequent canonical raw level must still enter raw_to_trans cache. */
	expect_trans("u:r:t:s3:c0,c11.c20", "u:r:t:TOP SECRET REL TO AA", 0);
	expect_trans("u:r:t:s3:c0,c11.c20", "u:r:t:TOP SECRET REL TO AA", 1);

	/* Subsequent canonical translated level must still enter trans_to_raw. */
	expect_untrans("u:r:t:TOP SECRET REL TO BB", "u:r:t:s3:c0,c10,c12.c20",
		       0);
	expect_untrans("u:r:t:TOP SECRET REL TO BB", "u:r:t:s3:c0,c10,c12.c20",
		       1);

	finish_context_translations();
	assert(unlink(trans_path) == 0);
	printf("PASS canonical trans_to_raw caching cases\n");
	return 0;
}

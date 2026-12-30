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

/*
 * Two modifier groups share the word TK, and a blank may stand between the
 * words of the first one: the label of s5:c21,c202,c203 is read back as
 * s5:c203, whose own label is another one.
 */
static void write_shared_word_setrans(void)
{
	FILE *fp = fopen(trans_path, "w");

	assert(fp);
	fprintf(fp, "s0=LOW\n"
		    "s9=HIGH\n"
		    "Base=Levels\n"
		    "s5:c200.c203=SECRET\n"
		    "ModifierGroup=Release\n"
		    "Whitespace=- ,/\n"
		    "Join=/\n"
		    "Prefix=REL\n"
		    "Default=c200.c203\n"
		    "~c200,~c201=AUS\n"
		    "~c200,~c202=TK\n"
		    "ModifierGroup=Codewords\n"
		    "c21=TK\n"
		    "c22=HCS\n");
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

	/*
	 * An end of a range that no domain can translate is displayed as the
	 * client has written it.  When the label is read back, that end is
	 * the text of the client and not one that trans_context() has made:
	 * a spelling of a translated level there must not be cached either,
	 * as the low end, as the high end or as both.
	 */
	expect_trans("u:r:t:s0-secret rel to aa",
		     "u:r:t:SystemLow-secret rel to aa", 0);
	expect_trans("u:r:t:s0-secret rel to aa",
		     "u:r:t:SystemLow-secret rel to aa", 0);
	expect_trans("u:r:t:secret rel to bb-s15:c0.c1023",
		     "u:r:t:secret rel to bb-SystemHigh", 0);
	expect_trans("u:r:t:secret rel to bb-s15:c0.c1023",
		     "u:r:t:secret rel to bb-SystemHigh", 0);
	expect_trans("u:r:t:secret rel to cc-secret rel to cc",
		     "u:r:t:secret rel to cc", 0);
	expect_trans("u:r:t:secret rel to cc-secret rel to cc",
		     "u:r:t:secret rel to cc", 0);
	expect_untrans("u:r:t:secret rel to aa", "u:r:t:s2:c0,c11.c20", 0);

	/* Nor can such ends exhaust the cache. */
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
		snprintf(buf, sizeof(buf), "u:r:t:s0-SECRET REL TO AA %s",
			 suffix);
		assert(trans_context(buf, &out) == 0);
		assert(out != NULL);
		assert(!strncmp(out, "u:r:t:SystemLow-SECRET REL TO AA ", 33));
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

	/*
	 * trans_context() reads back every label that it makes, and does not
	 * display one that is read as another level.  Such a label is not
	 * the canonical translation of the level that it is read as, but it
	 * is no spelling of a client either: there is one for a level.  It
	 * is cached, so that the level is displayed from the cache from then
	 * on, alone and as an end of a range.
	 */
	finish_context_translations();
	write_shared_word_setrans();
	assert(init_translations() == 0);
	expect_trans("u:r:t:s5:c203", "u:r:t:SECRET REL AUS/TK", 0);
	expect_trans("u:r:t:s5:c203", "u:r:t:SECRET REL AUS/TK", 1);
	expect_trans("u:r:t:s5:c21,c202,c203", "u:r:t:s5:c21,c202,c203", 0);
	expect_trans("u:r:t:s5:c21,c202,c203", "u:r:t:s5:c21,c202,c203", 1);
	expect_trans("u:r:t:s0-s5:c21,c202,c203", "u:r:t:s0-s5:c21,c202,c203",
		     1);
	expect_trans("u:r:t:s5:c21,c202,c203-s9", "u:r:t:s5:c21,c202,c203-s9",
		     1);

	/* The spelling of a client for the same text is still not cached. */
	expect_untrans("u:r:t:secret rel aus tk", "u:r:t:s5:c203", 0);
	expect_untrans("u:r:t:secret rel aus tk", "u:r:t:s5:c203", 0);

	/*
	 * The label that is read back is cached as well when it is one end
	 * of a range whose other end is the text of the client, and that
	 * text is not.
	 */
	finish_context_translations();
	assert(init_translations() == 0);
	expect_trans("u:r:t:s5:c21,c202,c203-secret rel aus tk",
		     "u:r:t:s5:c21,c202,c203-secret rel aus tk", 0);
	expect_trans("u:r:t:s5:c21,c202,c203", "u:r:t:s5:c21,c202,c203", 1);
	expect_untrans("u:r:t:secret rel aus tk", "u:r:t:s5:c203", 0);
	finish_context_translations();
	assert(init_translations() == 0);
	expect_trans("u:r:t:secret rel aus tk-s5:c21,c202,c203",
		     "u:r:t:secret rel aus tk-s5:c21,c202,c203", 0);
	expect_trans("u:r:t:s5:c21,c202,c203", "u:r:t:s5:c21,c202,c203", 1);
	expect_untrans("u:r:t:secret rel aus tk", "u:r:t:s5:c203", 0);

	finish_context_translations();
	assert(unlink(trans_path) == 0);
	printf("PASS canonical trans_to_raw caching cases\n");
	return 0;
}

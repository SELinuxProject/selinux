/*
 * A range is translated with every Domain of setrans.conf, as a single
 * level is, and not with the first one only.
 */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <selinux/selinux.h>

#include "mcstrans.h"

int __wrap_is_selinux_mls_enabled(void);
const char *__wrap_selinux_translations_path(void);

static char setrans_conf[] = "/tmp/mcstrans-domains-range-XXXXXX";

static const char conf[] = "Domain=First\n"
			   "s1=FirstLow\n"
			   "s2=FirstHigh\n"
			   "s1-s2=First Range\n"
			   "s5=Fifth\n"
			   "s6=Sixth\n"
			   "\n"
			   "Domain=Second\n"
			   "s3=SecondLow\n"
			   "s4=SecondHigh\n"
			   "s3-s4=Second-Range\n"
			   "s5-s6=Upper Half\n"
			   "s7=Seventh\n"
			   "\n"
			   "Domain=Third\n"
			   "s8=Eighth\n"
			   "s7-s8=Top\n";

static const struct {
	const char *raw;
	const char *trans; /* what the raw text is shown as */
	const char *typed; /* another text that gives the raw text, if any */
} cases[] = {
	/* single levels of each Domain */
	{ "s1", "FirstLow", NULL },
	{ "s4", "SecondHigh", NULL },
	{ "s8", "Eighth", NULL },
	/* a range that a Domain names as a whole */
	{ "s1-s2", "First Range", "FirstLow-FirstHigh" },
	{ "s3-s4", "Second-Range", "SecondLow-SecondHigh" },
	{ "s7-s8", "Top", "Seventh-Eighth" },
	/* the first Domain that knows both levels comes first */
	{ "s5-s6", "Fifth-Sixth", "Upper Half" },
	/* both levels from a later Domain */
	{ "s4-s7", "SecondHigh-Seventh", NULL },
	/* one level from each of two Domains */
	{ "s1-s4", "FirstLow-SecondHigh", NULL },
	{ "s3-s5", "SecondLow-Fifth", NULL },
	{ "s2-s8", "FirstHigh-Eighth", NULL },
	/* a level that no Domain names stays as it is */
	{ "s1-s9", "FirstLow-s9", NULL },
	{ "s0-s3", "s0-SecondLow", NULL },
	{ "s0-s9", "s0-s9", NULL },
};

/* raw text that is shown as something that gives another raw text */
static const struct {
	const char *raw;
	const char *trans;
} shown[] = {
	{ "s3-s3", "SecondLow" },
	{ "s8-s8", "Eighth" },
};

int __wrap_is_selinux_mls_enabled(void)
{
	return 1;
}

const char *__wrap_selinux_translations_path(void)
{
	return setrans_conf;
}

static unsigned int check(int (*translate)(const char *, char **),
			  const char *from, const char *to)
{
	char *in = NULL, *want = NULL, *out = NULL;
	unsigned int failed;

	assert(asprintf(&in, "a:b:c:%s", from) > 0);
	assert(asprintf(&want, "a:b:c:%s", to) > 0);
	assert(translate(in, &out) == 0 && out);
	failed = strcmp(out, want) != 0;
	if (failed)
		fprintf(stderr, "'%s' -> '%s', expected '%s'\n", in, out, want);
	freecon(out);
	free(want);
	free(in);
	return failed;
}

int main(void)
{
	unsigned int i, round, errors = 0;
	FILE *fp;
	int fd;

	fd = mkstemp(setrans_conf);
	assert(fd >= 0);
	fp = fdopen(fd, "w");
	assert(fp && fputs(conf, fp) >= 0 && fclose(fp) == 0);
	assert(init_translations() == 0);
	assert(unlink(setrans_conf) == 0);

	/* twice: the second round is answered from what the first cached */
	for (round = 0; round < 2; round++) {
		for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
			errors += check(trans_context, cases[i].raw,
					cases[i].trans);
			errors += check(untrans_context, cases[i].trans,
					cases[i].raw);
			if (cases[i].typed)
				errors += check(untrans_context, cases[i].typed,
						cases[i].raw);
		}
		for (i = 0; i < sizeof(shown) / sizeof(shown[0]); i++)
			errors += check(trans_context, shown[i].raw,
					shown[i].trans);
	}

	finish_context_translations();
	if (errors)
		return 1;
	printf("mcstrans ranges of several domains: %zu cases passed\n",
	       sizeof(cases) / sizeof(cases[0]) + i);
	return 0;
}

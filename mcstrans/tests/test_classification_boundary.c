/*
 * A translated label is only converted to a raw level when it starts
 * with a base classification that is a whole word: "R" must not be
 * taken from the start of "RUS", leaving "US" to be read as a modifier.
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

static char setrans_conf[] = "/tmp/mcstrans-classification-XXXXXX";

static const char conf[] = "Base=Sensitivity Levels\n"
			   "s1=U\n"
			   "s2:c200.c511=R\n"
			   "s3:c200.c511=C//\n"
			   "s4:c200.c511=SECRET\n"
			   "s4:c200.c511=S\n"
			   "\n"
			   "ModifierGroup=Eyes Only\n"
			   "Whitespace=- ,/\n"
			   "Join=/\n"
			   "Suffix=EYES ONLY\n"
			   "Default=c200.c511\n"
			   "~c278=GBR\n"
			   "~c388=RUS\n"
			   "~c390=SA\n"
			   "~c430=US\n"
			   "~c430=USA\n";

static const struct {
	const char *trans;
	const char *raw;
} cases[] = {
	/* a classification followed by white space or punctuation */
	{ "R RUS EYES ONLY", "s2:c200.c387,c389.c511" },
	{ "R US EYES ONLY", "s2:c200.c429,c431.c511" },
	{ "R/US EYES ONLY", "s2:c200.c429,c431.c511" },
	{ "U SA EYES ONLY", "s1" },
	{ "S USA EYES ONLY", "s4:c200.c429,c431.c511" },
	{ "SECRET USA EYES ONLY", "s4:c200.c429,c431.c511" },
	/* a classification that itself ends in punctuation */
	{ "C//US EYES ONLY", "s3:c200.c429,c431.c511" },
	{ "C// US EYES ONLY", "s3:c200.c429,c431.c511" },
	/* no classification: the label is returned untranslated */
	{ "GBR EYES ONLY", "GBR EYES ONLY" },
	/* the start of a longer word is not a classification either */
	{ "RUS EYES ONLY", "RUS EYES ONLY" },
	{ "USA EYES ONLY", "USA EYES ONLY" },
	{ "SUSA EYES ONLY", "SUSA EYES ONLY" },
	{ "SECRETUSA EYES ONLY", "SECRETUSA EYES ONLY" },
};

int __wrap_is_selinux_mls_enabled(void)
{
	return 1;
}

const char *__wrap_selinux_translations_path(void)
{
	return setrans_conf;
}

static unsigned int check(const char *trans, const char *raw)
{
	char *in = NULL, *want = NULL, *out = NULL;
	unsigned int failed;

	assert(asprintf(&in, "a:b:c:%s", trans) > 0);
	assert(asprintf(&want, "a:b:c:%s", raw) > 0);
	assert(untrans_context(in, &out) == 0 && out);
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
	unsigned int i, errors = 0;
	FILE *fp;
	int fd;

	fd = mkstemp(setrans_conf);
	assert(fd >= 0);
	fp = fdopen(fd, "w");
	assert(fp && fputs(conf, fp) >= 0 && fclose(fp) == 0);
	assert(init_translations() == 0);
	assert(unlink(setrans_conf) == 0);

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
		errors += check(cases[i].trans, cases[i].raw);

	finish_context_translations();
	if (errors)
		return 1;
	printf("mcstrans classification boundary: %u cases passed\n", i);
	return 0;
}

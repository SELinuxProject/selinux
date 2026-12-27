/*
 * A label that mcstransd displays is translated back to its raw level
 * when the parts that are recognised first leave a separator between them
 * that belongs to none: the blank between the suffix of one group and the
 * prefix of the next, or the Join of a group that is not in its
 * Whitespace.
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

static char setrans_conf[] = "/tmp/mcstrans-stray-separators-XXXXXX";

static const char conf[] = "Domain=Example\n"
			   "\n"
			   "Base=Sensitivity Levels\n"
			   "s1=PUBLIC\n"
			   "s2=SECRET\n"
			   "\n"
			   "ModifierGroup=Channels\n"
			   "Suffix=CHANNELS ONLY\n"
			   "c10=COMINT\n"
			   "c11=HUMINT\n"
			   "\n"
			   "ModifierGroup=Releasable To\n"
			   "Prefix=REL TO\n"
			   "c20=AUS\n"
			   "c21=GBR\n"
			   "\n"
			   "# neither the blank nor the Join is Whitespace\n"
			   "ModifierGroup=Notes\n"
			   "Whitespace=%\n"
			   "Join=; +\n"
			   "c40=DRAFT\n"
			   "c41=SIGNED\n"
			   "\n"
			   "ModifierGroup=Projects\n"
			   "c30=APOLLO\n"
			   "c31=GEMINI\n";

/* a raw level and what it is displayed as */
static const struct {
	const char *raw;
	const char *trans;
} displayed[] = {
	/* words of two of the three kinds of group */
	{ "s2:c10,c20", "SECRET COMINT CHANNELS ONLY REL TO AUS" },
	{ "s2:c10,c30", "SECRET COMINT CHANNELS ONLY APOLLO" },
	{ "s2:c20,c30", "SECRET REL TO AUS APOLLO" },
	/* a suffix, a prefix and then a group that has neither */
	{ "s2:c10,c20,c30", "SECRET COMINT CHANNELS ONLY REL TO AUS APOLLO" },
	{ "s2:c10,c11,c20,c21,c30,c31",
	  "SECRET COMINT HUMINT CHANNELS ONLY REL TO AUS GBR APOLLO GEMINI" },
	{ "s1-s2:c10,c20,c30",
	  "PUBLIC-SECRET COMINT CHANNELS ONLY REL TO AUS APOLLO" },
	/* a Join that is not Whitespace, before such a group */
	{ "s2:c30,c40,c41", "SECRET DRAFT; +SIGNED APOLLO" },
	{ "s2:c10,c20,c30,c40,c41",
	  "SECRET COMINT CHANNELS ONLY REL TO AUS DRAFT; +SIGNED APOLLO" },
};

/* other text that is taken for a raw level */
static const struct {
	const char *trans;
	const char *raw;
} accepted[] = {
	{ "SECRET COMINT CHANNELS ONLY  REL TO AUS  APOLLO", "s2:c10,c20,c30" },
	{ "SECRET COMINT CHANNELS ONLY, REL TO AUS, APOLLO", "s2:c10,c20,c30" },
	{ "secret comint channels only rel to aus apollo", "s2:c10,c20,c30" },
};

/* text that is not a label, and is returned as it is */
static const char *const refused[] = {
	/* a word that no group has, between recognised parts */
	"SECRET COMINT CHANNELS ONLY BOGUS REL TO AUS APOLLO",
	"SECRET COMINT CHANNELS ONLY \xc3\x96 REL TO AUS APOLLO",
	"SECRET COMINT CHANNELS ONLY REL TO AUS BOGUS APOLLO",
	"SECRET COMINT CHANNELS ONLY REL TO AUS APOLLO BOGUS",
	/* a separator next to a word that is not recognised */
	"SECRET COMINT CHANNELS ONLY REL TO AUS ; BOGUS",
	/* a prefix without its words */
	"SECRET COMINT CHANNELS ONLY REL TO APOLLO",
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
	unsigned int i, cases = 0, errors = 0;
	FILE *fp;
	int fd;

	fd = mkstemp(setrans_conf);
	assert(fd >= 0);
	fp = fdopen(fd, "w");
	assert(fp && fputs(conf, fp) >= 0 && fclose(fp) == 0);
	assert(init_translations() == 0);
	assert(unlink(setrans_conf) == 0);

	/* to raw first: nothing has been displayed and cached yet */
	for (i = 0; i < sizeof(displayed) / sizeof(displayed[0]); i++, cases++)
		errors += check(untrans_context, displayed[i].trans,
				displayed[i].raw);
	for (i = 0; i < sizeof(displayed) / sizeof(displayed[0]); i++)
		errors += check(trans_context, displayed[i].raw,
				displayed[i].trans);
	for (i = 0; i < sizeof(accepted) / sizeof(accepted[0]); i++, cases++)
		errors += check(untrans_context, accepted[i].trans,
				accepted[i].raw);
	for (i = 0; i < sizeof(refused) / sizeof(refused[0]); i++, cases++)
		errors += check(untrans_context, refused[i], refused[i]);

	finish_context_translations();
	if (errors)
		return 1;
	printf("mcstrans stray separators: %u cases passed\n", cases);
	return 0;
}

/*
 * A ModifierGroup with a Suffix and no Prefix is translated by searching
 * the text in front of the suffix for the run of words that ends there.
 * Check that such labels are translated, and that a run of words which
 * does not reach the suffix is searched once rather than once more from
 * each offset inside it.
 *
 * The work is counted in PCRE2 callouts instead of being timed, so the
 * result does not depend on the speed or load of the machine.
 */
#include <pcre2.h>
#include <selinux/selinux.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mcstrans.h"

#define CON "user_u:object_r:user_home_t:"

static const char config[] = "Domain=Test\n"
			     "\n"
			     "Base=Sensitivity Levels\n"
			     "s5=SECRET\n"
			     "\n"
			     "ModifierGroup=Eyes Only\n"
			     "Whitespace=- ,/\n"
			     "Join=/\n"
			     "Suffix=EYES ONLY\n"
			     "c1=AA\n"
			     "c2=BB\n"
			     "c3=CC\n"
			     "\n"
			     "ModifierGroup=Releasable To\n"
			     "Whitespace=- ,/\n"
			     "Join=/\n"
			     "Prefix=REL\n"
			     "c11=AA\n"
			     "c12=BB\n"
			     "c13=XX\n"
			     "\n"
			     "ModifierGroup=Pipes\n"
			     "Whitespace=, /\n"
			     "Join=,\n"
			     "Prefix=Handle Via\n"
			     "Suffix=Pipes Only\n"
			     "c21=Iron\n"
			     "c22=Copper\n";

static const struct {
	const char *trans;
	const char *raw;
} labels[] = {
	{ "SECRET AA EYES ONLY", "s5:c1" },
	{ "SECRET AA/BB, CC EYES ONLY", "s5:c1.c3" },
	{ "SECRET cc  aa eyes only", "s5:c1,c3" },
	{ "SECRET AA EYES ONLY-SECRET AA/CC EYES ONLY", "s5:c1-s5:c1,c3" },
	/* "AA BB" misses the suffix and is left to the other group */
	{ "SECRET REL AA BB XX CC EYES ONLY", "s5:c3,c11.c13" },
	{ "SECRET REL XX/AA EYES ONLY", "s5:c1,c13" },
	{ "SECRET Handle Via Iron, Copper Pipes Only", "s5:c21,c22" },
	/* not a label of this configuration: returned as it is */
	{ "SECRET AA ! BB EYES ONLY", "SECRET AA ! BB EYES ONLY" },
	{ "SECRET AA XX EYES ONLY", "SECRET AA XX EYES ONLY" },
	{ "SECRET AA   !BB EYES ONLY", "SECRET AA   !BB EYES ONLY" },
	{ "SECRET Handle Via Iron ! Pipes Only",
	  "SECRET Handle Via Iron ! Pipes Only" },
};

static char path[] = "/tmp/mcstrans-suffix-regexp-XXXXXX";
static unsigned long steps;

int __wrap_is_selinux_mls_enabled(void);
const char *__wrap_selinux_translations_path(void);
pcre2_code *__wrap_pcre2_compile_8(PCRE2_SPTR pattern, PCRE2_SIZE length,
				   uint32_t options, int *errorcode,
				   PCRE2_SIZE *erroroffset,
				   pcre2_compile_context *context);
int __wrap_pcre2_match_8(const pcre2_code *code, PCRE2_SPTR subject,
			 PCRE2_SIZE length, PCRE2_SIZE start, uint32_t options,
			 pcre2_match_data *data, pcre2_match_context *context);

/* the test does not need SELinux, and brings its own setrans.conf */
int __wrap_is_selinux_mls_enabled(void)
{
	return 1;
}

const char *__wrap_selinux_translations_path(void)
{
	return path;
}

static int count_step(pcre2_callout_block *block, void *data)
{
	(void)block;
	(void)data;
	steps++;
	return 0;
}

/* a callout in front of every item of every pattern of mcstrans.c ... */
pcre2_code *__real_pcre2_compile_8(PCRE2_SPTR, PCRE2_SIZE, uint32_t, int *,
				   PCRE2_SIZE *, pcre2_compile_context *);
pcre2_code *__wrap_pcre2_compile_8(PCRE2_SPTR pattern, PCRE2_SIZE length,
				   uint32_t options, int *errorcode,
				   PCRE2_SIZE *erroroffset,
				   pcre2_compile_context *context)
{
	return __real_pcre2_compile_8(pattern, length,
				      options | PCRE2_AUTO_CALLOUT, errorcode,
				      erroroffset, context);
}

/* ... counted in steps */
int __real_pcre2_match_8(const pcre2_code *, PCRE2_SPTR, PCRE2_SIZE, PCRE2_SIZE,
			 uint32_t, pcre2_match_data *, pcre2_match_context *);
int __wrap_pcre2_match_8(const pcre2_code *code, PCRE2_SPTR subject,
			 PCRE2_SIZE length, PCRE2_SIZE start, uint32_t options,
			 pcre2_match_data *data, pcre2_match_context *context)
{
	static pcre2_match_context *counting;

	(void)context;
	if (!counting) {
		counting = pcre2_match_context_create(NULL);
		if (!counting)
			return PCRE2_ERROR_NOMEMORY;
		pcre2_set_callout(counting, count_step, NULL);
	}
	return __real_pcre2_match_8(code, subject, length, start, options, data,
				    counting);
}

static int write_config(void)
{
	int fd = mkstemp(path);
	ssize_t len = sizeof(config) - 1;

	if (fd < 0 || write(fd, config, len) != len || close(fd) != 0) {
		perror(path);
		return -1;
	}
	return 0;
}

static int test_labels(void)
{
	char incon[128], expected[128], *rcon;
	size_t i;
	int failed = 0;

	for (i = 0; i < sizeof(labels) / sizeof(labels[0]); i++) {
		snprintf(incon, sizeof(incon), CON "%s", labels[i].trans);
		snprintf(expected, sizeof(expected), CON "%s", labels[i].raw);
		if (untrans_context(incon, &rcon) < 0)
			rcon = NULL;
		if (!rcon || strcmp(rcon, expected)) {
			fprintf(stderr, "'%s' -> '%s', expected '%s'\n", incon,
				rcon ? rcon : "(error)", expected);
			failed = 1;
		}
		freecon(rcon);
	}
	return failed;
}

/*
 * The steps taken for a label with a run of words that stops at a '!'
 * instead of the suffix, followed by some words that do have the suffix.
 * Each of the latter is translated in a round of its own, and each round
 * searches the text in front of it, which includes the run.
 */
static long steps_for_run_of(unsigned int words)
{
	static const char word[] = "AA ", round[] = "AA EYES ONLY ";
	const unsigned int rounds = 8;
	char *incon, *p, *rcon;
	unsigned int i;
	int rc;

	incon = malloc(sizeof(CON "SECRET !") + words * strlen(word) +
		       rounds * strlen(round));
	if (!incon)
		return -1;
	p = stpcpy(incon, CON "SECRET ");
	for (i = 0; i < words; i++)
		p = stpcpy(p, word);
	p = stpcpy(p, "!");
	for (i = 0; i < rounds; i++)
		p = stpcpy(p, round);

	steps = 0;
	rc = untrans_context(incon, &rcon);
	/* the run cannot be translated, so neither can the label */
	if (rc < 0 || !rcon || strcmp(rcon, incon)) {
		fprintf(stderr, "run of %u words: unexpected result\n", words);
		rc = -1;
	}
	freecon(rcon);
	free(incon);
	return rc < 0 ? -1 : (long)steps;
}

static int test_run_without_suffix(void)
{
	/* the longer label is 3.7 KiB; mcstransd accepts up to 4 KiB */
	const unsigned int words = 600;
	long shorter = steps_for_run_of(words);
	long longer = steps_for_run_of(2 * words);

	if (shorter <= 0 || longer <= 0)
		return 1;
	/*
	 * Twice the run is twice the steps if the run is searched once per
	 * round, and four times the steps if it is searched again from
	 * each of its offsets.
	 */
	if (longer > 3 * shorter) {
		fprintf(stderr, "%u words: %ld steps, %u words: %ld steps\n",
			words, shorter, 2 * words, longer);
		return 1;
	}
	return 0;
}

int main(void)
{
	int failed;

	if (write_config() < 0)
		return 1;
	if (init_translations() < 0) {
		fprintf(stderr, "%s: cannot load test configuration\n", path);
		unlink(path);
		return 1;
	}
	unlink(path);

	failed = test_labels();
	failed |= test_run_without_suffix();
	finish_context_translations();

	if (failed)
		return 1;
	printf("test-suffix-regexp: OK\n");
	return 0;
}

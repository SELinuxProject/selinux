/*
 * Modifier words apply to every base classification, sensitivity 0 included:
 * a raw level that a translated label maps to must translate back to it.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mcstrans.h"

/* Stand-ins for an MLS kernel and for the installed setrans.conf. */
int __wrap_is_selinux_mls_enabled(void);
const char *__wrap_selinux_translations_path(void);

static char conf_path[] = "/tmp/mcstrans-s0-modifiers-XXXXXX";

int __wrap_is_selinux_mls_enabled(void)
{
	return 1;
}

const char *__wrap_selinux_translations_path(void)
{
	return conf_path;
}

struct check {
	int (*translate)(const char *, char **);
	const char *in;
	const char *expected;
};

/* Words that set categories. */
static const char normal_conf[] = "Base=Sensitivity Levels\n"
				  "s0=Public\n"
				  "s1=Restricted\n"
				  "ModifierGroup=Departments\n"
				  "c1=Payroll\n"
				  "c2=Legal\n";

/*
 * Raw levels come first: untrans_context() caches the spelling it is given
 * for a raw level that has no computed translation, which would hide a
 * failure to compute one.
 */
static const struct check normal_checks[] = {
	{ trans_context, "u:r:t:s1:c1", "u:r:t:Restricted Payroll" },
	{ trans_context, "u:r:t:s0", "u:r:t:Public" },
	{ trans_context, "u:r:t:s0:c1", "u:r:t:Public Payroll" },
	{ trans_context, "u:r:t:s0:c1,c2", "u:r:t:Public Payroll Legal" },
	{ trans_context, "u:r:t:s0-s0:c1", "u:r:t:Public-Public Payroll" },
	{ trans_context, "u:r:t:s0:c3", "u:r:t:s0:c3" },
	{ untrans_context, "u:r:t:Public Payroll", "u:r:t:s0:c1" },
	{ NULL, NULL, NULL },
};

/* Words that only clear categories of their group's Default. */
static const char inverse_conf[] = "Base=Sensitivity Levels\n"
				   "s0:c200.c205=Public\n"
				   "ModifierGroup=Releasability\n"
				   "Default=c200.c205\n"
				   "Prefix=REL\n"
				   "~c200=USA\n"
				   "~c201=GBR\n";

static const struct check inverse_checks[] = {
	{ trans_context, "u:r:t:s0:c200.c205", "u:r:t:Public" },
	{ trans_context, "u:r:t:s0:c201.c205", "u:r:t:Public REL USA" },
	{ trans_context, "u:r:t:s0:c202.c205", "u:r:t:Public REL USA GBR" },
	{ untrans_context, "u:r:t:Public REL USA", "u:r:t:s0:c201.c205" },
	{ NULL, NULL, NULL },
};

static int run(const char *conf, const struct check *check)
{
	int failures = 0;
	FILE *fp = fopen(conf_path, "w");

	if (!fp) {
		perror(conf_path);
		return 1;
	}
	if (fputs(conf, fp) == EOF) {
		perror(conf_path);
		fclose(fp);
		return 1;
	}
	if (fclose(fp) == EOF) {
		perror(conf_path);
		return 1;
	}

	if (init_translations() < 0) {
		fprintf(stderr, "init_translations failed\n");
		finish_context_translations();
		return 1;
	}

	for (; check->translate; check++) {
		char *out = NULL;

		if (check->translate(check->in, &out) < 0 || !out ||
		    strcmp(out, check->expected)) {
			fprintf(stderr, "FAIL: '%s' -> '%s', expected '%s'\n",
				check->in, out ? out : "(error)",
				check->expected);
			failures++;
		}
		free(out);
	}

	finish_context_translations();
	return failures;
}

int main(void)
{
	int failures = 0;
	int fd = mkstemp(conf_path);

	if (fd < 0) {
		perror("mkstemp");
		return 1;
	}
	close(fd);

	failures += run(normal_conf, normal_checks);
	failures += run(inverse_conf, inverse_checks);

	unlink(conf_path);

	if (failures) {
		fprintf(stderr, "test-s0-modifiers: %d failure(s)\n", failures);
		return 1;
	}
	printf("test-s0-modifiers: all checks passed\n");
	return 0;
}

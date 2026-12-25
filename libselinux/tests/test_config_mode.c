/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
/* Make the library code look for ./config, not for the system's file. */
#include "../src/selinux_internal.h"
#undef SELINUXDIR
#define SELINUXDIR "./"
#undef SELINUXFALLBACKDIRS
#define SELINUXFALLBACKDIRS "./fallback/"
#include "../src/selinux_config.c"

#define UNSET -2

static const struct {
	const char *text;
	int mode;
} cases[] = {
	{ "SELINUX=enforcing\n", 1 },
	{ "SELINUX= \tPermissive\n", 0 },
	{ "SELINUX=disabled", -1 },
	/* Indentation and case are tolerated as they are for SELINUXTYPE=. */
	{ "    SELINUX=enforcing\n", 1 },
	{ "\tSELINUX=permissive\n", 0 },
	{ " \t SELINUX=disabled", -1 },
	{ "selinux=enforcing\n", 1 },
	{ "\n \n  SeLinux= Enforcing\n", 1 },
	/* No mode comes from a comment, another key or an unknown value. */
	{ "", UNSET },
	{ "#SELINUX=enforcing\n", UNSET },
	{ "\t# selinux=enforcing\n", UNSET },
	{ " XSELINUX=enforcing\n", UNSET },
	{ " SELINUXTYPE=enforcing\n", UNSET },
	{ " SELINUX=bogus\n", UNSET },
	{ "#SELINUX=disabled\n SELINUX=enforcing\n", 1 },
	{ " SELINUX=bogus\n SELINUX=enforcing\n", 1 },
	{ "SELINUX=bogus\n SELINUX=enforcing\n", 1 },
	{ " SELINUX=enforcing\nSELINUX=bogus\n", 1 },
	/* Of two lines of the same kind, the earlier one decides. */
	{ "SELINUX=enforcing\nSELINUX=permissive\n", 1 },
	{ "SELINUX=permissive\nSELINUX=enforcing\n", 0 },
	{ "\tSELINUX=enforcing\nselinux=permissive\n", 1 },
	{ "selinux=permissive\n\tSELINUX=enforcing\n", 0 },
	/* The exact tag at the start of a line decides wherever it stands. */
	{ "SELINUX=enforcing\n SELINUX=permissive\n", 1 },
	{ "\tSELINUX=disabled\nSELINUX=enforcing\n", 1 },
	{ "Selinux=permissive\nSELINUX=enforcing\n", 1 },
	{ " SELINUX=enforcing\nSELINUX=permissive\n", 0 },
	{ " SELINUX=enforcing\nselinux=permissive\nSELINUX=disabled\n", -1 },
	{ " SELINUX=disabled\nSELINUX=bogus\nSELINUX=enforcing\n", 1 },
	{ " SELINUX=disabled\nSELINUX=enforcing\nSELINUX=permissive\n", 1 },
};

static void check(const char *text, int expected)
{
	int mode = UNSET;
	FILE *fp = fopen("config", "we");

	assert(fp && fputs(text, fp) >= 0 && fclose(fp) == 0);
	assert(selinux_getenforcemode(&mode) == (expected == UNSET ? -1 : 0));
	assert(mode == expected);
}

int main(void)
{
	char tmp[] = "/tmp/selinux-config-mode-XXXXXX";
	const size_t page = (size_t)sysconf(_SC_PAGESIZE);
	char *text;
	size_t n;

	assert(mkdtemp(tmp) && chdir(tmp) == 0);
	for (n = 0; n < sizeof(cases) / sizeof(cases[0]); n++)
		check(cases[n].text, cases[n].mode);

	/*
	 * A line is read whole, however long it is: the end of a long
	 * comment is not a line, and a tag is found after a long indentation.
	 */
	text = malloc(page + 64);
	assert(text);
	memset(text, 'x', page);
	text[0] = '#';
	strcpy(text + page - 1, "SELINUX=disabled\n SELINUX=enforcing\n");
	check(text, 1);
	n++;
	strcpy(text + page - 1, "SELINUX=disabled\n");
	check(text, UNSET);
	n++;
	memset(text, ' ', page + 8);
	strcpy(text + page + 8, "SELINUX=permissive\n");
	check(text, 0);
	n++;
	free(text);

	assert(unlink("config") == 0 && chdir("/") == 0 && rmdir(tmp) == 0);
	printf("config-mode: %zu cases passed\n", n);
	return 0;
}

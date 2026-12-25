/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "utilities.h"

static unsigned cases;

static void compare(char *found, const char *value)
{
	if (value)
		assert(found && !strcmp(found, value));
	else
		assert(!found);
	free(found);
}

/*
 * Look up var in a file made of text: first is the value of the first line
 * that sets it and last the one of the last line, NULL if it must not be
 * found.
 */
static void check2(const char *text, const char *var, const char *delim,
		   const char *first, const char *last)
{
	char path[] = "/tmp/semanage-findval-XXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0);
	FILE *fp = fdopen(fd, "w");
	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
	compare(semanage_findval(path, var, delim), first);
	compare(semanage_findval_last(path, var, delim), last);
	assert(unlink(path) == 0);
	cases++;
}

static void check(const char *text, const char *var, const char *delim,
		  const char *value)
{
	check2(text, var, delim, value, value);
}

int main(void)
{
	const char *const blank[] = { NULL, "" };

	/* login.defs: shadow skips blanks and tabs in front of a name */
	for (size_t i = 0; i < sizeof(blank) / sizeof(blank[0]); i++) {
		check("UID_MIN 1000\n", "UID_MIN", blank[i], "1000");
		check("  UID_MIN 5000\n", "UID_MIN", blank[i], "5000");
		check("\tUID_MIN\t5000\n", "UID_MIN", blank[i], "5000");
		check(" \t UID_MAX  60000\n", "UID_MAX", blank[i], "60000");
		check2("# UID_MIN 100\n  UID_MIN 5000\nUID_MIN 1000\n",
		       "UID_MIN", blank[i], "5000", "1000");
		check2("UID_MIN 1000\n  UID_MIN 5000\n# UID_MIN 100\n",
		       "UID_MIN", blank[i], "1000", "5000");
		check("  # UID_MIN 100\n", "UID_MIN", blank[i], NULL);
		check("  SYS_UID_MIN 100\n", "UID_MIN", blank[i], NULL);
		check("  \n", "UID_MIN", blank[i], NULL);
	}

	/* default/useradd: useradd ignores a name that is not in column 0 */
	check("HOME=/home\n", "HOME", "=", "/home");
	check("  HOME=/srv\n", "HOME", "=", NULL);
	check("\tHOME=/srv\nHOME=/home\n", "HOME", "=", "/home");
	check("HOME=/home\n\tHOME=/srv\n", "HOME", "=", "/home");

	printf("Indented settings: %u cases passed.\n", cases);
	return 0;
}

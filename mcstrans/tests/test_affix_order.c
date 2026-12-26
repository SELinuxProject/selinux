/*
 * Every Prefix and Suffix of a ModifierGroup has to be usable in a label,
 * including one that starts with a shorter affix listed ahead of it.
 * Translating a raw level still shows the affix that was listed first.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mcstrans.h"

int __wrap_is_selinux_mls_enabled(void);
const char *__wrap_selinux_translations_path(void);

static unsigned int cases, failures;

int __wrap_is_selinux_mls_enabled(void)
{
	return 1;
}

const char *__wrap_selinux_translations_path(void)
{
	return "affix_order.conf";
}

static void check(int (*translate)(const char *, char **), const char *in,
		  const char *expected)
{
	char *out = NULL;

	cases++;
	if (translate(in, &out) < 0 || !out || strcmp(out, expected)) {
		printf("FAIL '%s' -> '%s', expected '%s'\n", in,
		       out ? out : "(null)", expected);
		failures++;
	}
	free(out);
}

int main(void)
{
	if (init_translations() < 0) {
		printf("FAIL cannot read affix_order.conf\n");
		return 1;
	}

	check(untrans_context, "a:b:c:SECRET REL AUS", "a:b:c:s5:c202.c209");
	check(untrans_context, "a:b:c:SECRET REL TO AUS", "a:b:c:s5:c202.c209");
	check(untrans_context, "a:b:c:secret rel to aus/can",
	      "a:b:c:s5:c203.c209");
	check(untrans_context, "a:b:c:SECRET RELEASABLE TO AUS",
	      "a:b:c:s5:c202.c209");
	check(trans_context, "a:b:c:s5:c202.c209", "a:b:c:SECRET REL AUS");

	check(untrans_context, "a:b:c:SECRET DISPLAY TO NZL",
	      "a:b:c:s5:c11,c200.c209");
	check(untrans_context, "a:b:c:SECRET DISPLAY TO",
	      "a:b:c:s5:c10,c200.c209");
	check(untrans_context, "a:b:c:SECRET DISPLAY TO/NZL",
	      "a:b:c:s5:c10,c11,c200.c209");
	check(untrans_context, "a:b:c:SECRET DISPLAY TO TO/NZL",
	      "a:b:c:s5:c10,c11,c200.c209");

	check(untrans_context, "a:b:c:SECRET Handle Via Iron Pipe",
	      "a:b:c:s5:c102,c200.c209");
	check(untrans_context, "a:b:c:SECRET Handle Via Iron Pipes",
	      "a:b:c:s5:c102,c200.c209");
	check(untrans_context, "a:b:c:SECRET Handle Via Iron Pipes Only",
	      "a:b:c:s5:c102,c200.c209");
	check(untrans_context,
	      "a:b:c:SECRET REL TO AUS Handle Via Iron,Plastic Pipes Only",
	      "a:b:c:s5:c101,c102,c202.c209");
	check(trans_context, "a:b:c:s5:c102,c200.c209",
	      "a:b:c:SECRET Handle Via Iron Pipe");

	finish_context_translations();

	if (failures)
		return 1;
	printf("PASS %u affix-order cases\n", cases);
	return 0;
}

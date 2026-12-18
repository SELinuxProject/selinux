/*
 * Check which contexts newrole puts into its USER_ROLE_CHANGE record.
 *
 * The new context holds the level as the caller wrote it with -l. Where
 * levels are translated, text that the translation daemon accepts is not
 * limited to the names of the levels: a 0x1d byte after a name is taken
 * as well, and in the record it hides every field after it from those
 * who read the record with auparse. The record has to hold the context
 * that the text stands for.
 *
 * newrole.c is compiled into the test, with the calls to the translation
 * daemon and to the audit system replaced, so that neither SELinux nor a
 * privilege is needed. The test is built with AUDIT_LOG_PRIV=y only.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* main() of newrole.c is not used here */
int newrole_main(int argc, char *argv[]);
#define main newrole_main
#define selinux_trans_to_raw_context test_trans_to_raw_context
#define audit_open test_audit_open
#define audit_log_user_message test_audit_log_user_message
#include "../newrole.c"
#undef main

#define OLD "staff_u:staff_r:staff_t:s0-s15:c0.c1023"
#define PREFIX "staff_u:sysadm_r:sysadm_t:"
#define RAW PREFIX "s2:c200.c511-s15:c0.c1023"

static int translate;
static char record[512];

/* What the daemon does with the "pipes" example configuration, or nothing. */
int test_trans_to_raw_context(const char *trans, char **rawp)
{
	if (translate && (!strcmp(trans, PREFIX "Restricted-SystemHigh") ||
			  !strcmp(trans, PREFIX "Restricted\x1d-SystemHigh") ||
			  !strcmp(trans, PREFIX "Restricted -SystemHigh")))
		trans = RAW;
	else if (translate && !strcmp(trans, "staff_u:staff_r:staff_t:"
					     "SystemLow-SystemHigh"))
		trans = OLD;
	*rawp = strdup(trans);
	return *rawp ? 0 : -1;
}

int test_audit_open(void)
{
	return open("/dev/null", O_WRONLY | O_CLOEXEC);
}

int test_audit_log_user_message(int audit_fd __attribute__((unused)),
				int type __attribute__((unused)),
				const char *message,
				const char *hostname __attribute__((unused)),
				const char *addr __attribute__((unused)),
				const char *tty __attribute__((unused)),
				int result __attribute__((unused)))
{
	snprintf(record, sizeof(record), "%s", message);
	return 1;
}

static int failures;

static void check(const char *what, const char *old_context,
		  const char *new_context, const char *expected)
{
	int ok;

	record[0] = '\0';
	ok = !send_audit_message(1, old_context, new_context, "/dev/tty1") &&
	     !strcmp(record, expected);
	printf("%s: %s\n", ok ? "ok" : "FAIL", what);
	if (!ok)
		failures++;
}

int main(void)
{
	const char *raw = "newrole: old-context=" OLD " new-context=" RAW;
	const char *unknown = "newrole: old-context=" OLD " new-context=?";

	translate = 1;
	check("a translated level is recorded as the kernel has it",
	      "staff_u:staff_r:staff_t:SystemLow-SystemHigh",
	      PREFIX "Restricted-SystemHigh", raw);
	check("a 0x1d byte that the daemon accepts is not recorded", OLD,
	      PREFIX "Restricted\x1d-SystemHigh", raw);
	check("a space that the daemon accepts is not recorded", OLD,
	      PREFIX "Restricted -SystemHigh", raw);

	translate = 0;
	check("a context is recorded as it is without a daemon", OLD, RAW, raw);
	check("a 0x1d byte is not recorded without a daemon", OLD,
	      PREFIX "s2\x1d-s15:c0.c1023", unknown);
	check("a space is not recorded without a daemon", OLD,
	      PREFIX "s2 res=failed", unknown);
	check("no context is recorded as ?", NULL, NULL,
	      "newrole: old-context=? new-context=?");

	return failures ? 1 : 0;
}

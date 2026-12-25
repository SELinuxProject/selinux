/*
 * Check that newrole -l leaves a record when it refuses the change of
 * level on account of the terminal.
 *
 * The change is refused when the type of the terminal is not one of the
 * securetty_types, and in enforcing mode when the context of the terminal
 * cannot be read. Like the other refusals, each has to send one failed
 * USER_ROLE_CHANGE record, and to send it before anything is written to
 * the standard error of the caller.
 *
 * newrole.c is compiled into the test, with the calls to libselinux and
 * to the audit system replaced, so that neither SELinux nor a privilege
 * is needed. The test is built with AUDIT_LOG_PRIV=y only.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* main() of newrole.c is not used here */
int newrole_main(int argc, char *argv[]);
#define main newrole_main
#define is_selinux_mls_enabled test_is_selinux_mls_enabled
#define fgetfilecon test_fgetfilecon
#define selinux_check_securetty_context test_selinux_check_securetty_context
#define security_check_context test_security_check_context
#define audit_open test_audit_open
#define audit_log_user_message test_audit_log_user_message
#define selinux_trans_to_raw_context test_trans_to_raw_context
#include "../newrole.c"
#undef main

#undef NDEBUG
#include <assert.h>

enum terminal { SECURE, NOT_SECURE, UNKNOWN };

#define OLD_CONTEXT "staff_u:staff_r:staff_t:s0-s5"

static char test_tty[] = "/dev/pts/0";
static enum terminal terminal;
static int records, failed_records;
static off_t stderr_at_record;

int test_is_selinux_mls_enabled(void)
{
	return 1;
}

int test_fgetfilecon(int fd __attribute__((unused)), char **con)
{
	if (terminal == UNKNOWN) {
		errno = EACCES;
		return -1;
	}
	*con = strdup("staff_u:object_r:user_devpts_t:s0");
	return *con ? (int)strlen(*con) + 1 : -1;
}

int test_selinux_check_securetty_context(const char *con
					 __attribute__((unused)))
{
	return terminal == SECURE ? 0 : -1;
}

int test_security_check_context(const char *con __attribute__((unused)))
{
	return 0;
}

int test_trans_to_raw_context(const char *trans, char **rawp)
{
	*rawp = strdup(trans);
	return *rawp ? 0 : -1;
}

int test_audit_open(void)
{
	return open("/dev/null", O_WRONLY | O_CLOEXEC);
}

int test_audit_log_user_message(int fd __attribute__((unused)), int type,
				const char *message,
				const char *hostname __attribute__((unused)),
				const char *addr __attribute__((unused)),
				const char *tty, int result)
{
	records++;
	if (type == AUDIT_USER_ROLE_CHANGE && result == 0 &&
	    !strcmp(message,
		    "newrole: old-context=" OLD_CONTEXT " new-context=?") &&
	    !strcmp(tty, test_tty))
		failed_records++;
	stderr_at_record = lseek(STDERR_FILENO, 0, SEEK_CUR);
	return 1;
}

static void run_case(enum terminal term, int enforcing, int refused)
{
	char arg0[] = "newrole", arg1[] = "-l", arg2[] = "s3";
	char *argv[] = { arg0, arg1, arg2, NULL };
	char *new_context = NULL;
	int preserve_environment, rc;
	int saved_stderr = dup(STDERR_FILENO);
	FILE *captured = tmpfile();
	off_t written;

	assert(saved_stderr >= 0 && captured);
	terminal = term;
	records = failed_records = 0;
	stderr_at_record = -1;
	optind = 0;

	assert(dup2(fileno(captured), STDERR_FILENO) == STDERR_FILENO);
	rc = parse_command_line_arguments(3, argv, test_tty, OLD_CONTEXT,
					  &new_context, &preserve_environment,
					  enforcing);
	written = lseek(STDERR_FILENO, 0, SEEK_CUR);
	assert(dup2(saved_stderr, STDERR_FILENO) == STDERR_FILENO);
	assert(close(saved_stderr) == 0);
	assert(fclose(captured) == 0);

	if (refused) {
		assert(rc == -1 && !new_context);
		assert(records == 1 && failed_records == 1);
		assert(stderr_at_record == 0 && written > 0);
	} else {
		assert(rc == 0);
		assert(!strcmp(new_context, "staff_u:staff_r:staff_t:s3-s5"));
		assert(records == 0 && written == 0);
		free(new_context);
	}
}

int main(void)
{
	run_case(SECURE, 1, 0);
	run_case(SECURE, 0, 0);
	run_case(NOT_SECURE, 1, 1);
	run_case(NOT_SECURE, 0, 1);
	run_case(UNKNOWN, 1, 1);
	run_case(UNKNOWN, 0, 0);
	printf("ok: a refusal on account of the terminal is recorded\n");
	return 0;
}

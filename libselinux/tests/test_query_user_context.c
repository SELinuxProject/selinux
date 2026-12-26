#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <selinux/get_context_list.h>
#include <selinux/selinux.h>

int __wrap_is_selinux_mls_enabled(void);
int __wrap_security_check_context(const char *con);

static char input_path[] = "/tmp/selinux-query-user-context-XXXXXX";
static char first[] = "staff_u:staff_r:staff_t:s0";
static char second[] = "staff_u:sysadm_r:sysadm_t:s0";
static int mls;
static unsigned int cases;

int __wrap_is_selinux_mls_enabled(void)
{
	return mls;
}

int __wrap_security_check_context(const char *con)
{
	if (strstr(con, ":invalid_t")) {
		errno = EINVAL;
		return -1;
	}
	return 0;
}

/* Make the rest of standard input consist of exactly this text. */
static void answer(const char *text)
{
	FILE *fp = fopen(input_path, "w");

	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
	assert(freopen(input_path, "r", stdin));
}

static void check_query(const char *text, const char *expected)
{
	char *list[] = { first, second, NULL };
	char *sentinel = (char *)&cases;
	char *con = sentinel;
	int rc;

	answer(text);
	rc = query_user_context(list, &con);
	if (expected) {
		assert(rc == 0);
		assert(!strcmp(con, expected));
		freecon(con);
	} else {
		assert(rc == -1);
		assert(con == sentinel);
	}
	cases++;
}

static void check_manual(int mls_enabled, const char *text,
			 const char *expected)
{
	char *sentinel = (char *)&cases;
	char *con = sentinel;
	int rc;

	mls = mls_enabled;
	answer(text);
	rc = manual_user_enter_context("staff_u", &con);
	if (expected) {
		assert(rc == 0);
		assert(!strcmp(con, expected));
		freecon(con);
	} else {
		assert(rc == -1);
		assert(con == sentinel);
	}
	cases++;
}

int main(void)
{
	int fd, out, null;

	/* A prompt repeated forever at end of input ends the test instead. */
	alarm(10);

	fd = mkstemp(input_path);
	assert(fd >= 0);
	assert(close(fd) == 0);

	/* Keep the prompts out of the test output. */
	assert(fflush(stdout) == 0);
	out = dup(STDOUT_FILENO);
	null = open("/dev/null", O_WRONLY);
	assert(out >= 0 && null >= 0);
	assert(dup2(null, STDOUT_FILENO) == STDOUT_FILENO);
	assert(close(null) == 0);

	/* Complete answers, the last of them with or without a newline. */
	check_query("\n", first);
	check_query("n\n", first);
	check_query("y\n1\n", first);
	check_query("Y\n2\n", second);
	check_query("y\n0\n3\nx\n\n2\n", second);
	check_query("y\n2", second);

	/* End of input at either prompt is a failure. */
	check_query("", NULL);
	check_query("y\n", NULL);
	check_query("y\n3\n", NULL);

	/* The same for each field of a manually entered context. */
	check_manual(0, "\nstaff_r\nstaff_t\n", "staff_u:staff_r:staff_t");
	check_manual(0, "y\n\nstaff_r\n\nstaff_t\n", "staff_u:staff_r:staff_t");
	check_manual(1, "y\nstaff_r\nstaff_t\ns0-s1\n",
		     "staff_u:staff_r:staff_t:s0-s1");
	check_manual(0, "y\nstaff_r\ninvalid_t\ny\nstaff_r\nstaff_t\n",
		     "staff_u:staff_r:staff_t");
	check_manual(0, "y\nstaff_r\nstaff_t", "staff_u:staff_r:staff_t");
	check_manual(0, "n\n", NULL);

	check_manual(0, "", NULL);
	check_manual(0, "y\n", NULL);
	check_manual(0, "y\n\n", NULL);
	check_manual(0, "y\nstaff_r\n", NULL);
	check_manual(0, "y\nstaff_r\n\n", NULL);
	check_manual(1, "y\nstaff_r\nstaff_t\n", NULL);
	check_manual(1, "y\nstaff_r\nstaff_t\n\n", NULL);
	check_manual(0, "y\nstaff_r\ninvalid_t\n", NULL);
	check_manual(0, "y\nstaff_r\ninvalid_t\ny\n", NULL);

	assert(fflush(stdout) == 0);
	assert(dup2(out, STDOUT_FILENO) == STDOUT_FILENO);
	assert(close(out) == 0);
	assert(unlink(input_path) == 0);
	printf("PASS %u query-user-context cases\n", cases);
	return 0;
}

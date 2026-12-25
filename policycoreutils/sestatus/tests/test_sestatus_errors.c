/*
 * Build sestatus on top of stub libselinux calls and run "sestatus -vb" once
 * per call that can fail. Every failure has to show up on stdout as the value
 * of the field it belongs to, on that field's own line.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/selinux.h>

#define LINK "/test/link"
#define LINK_CON "system_u:object_r:link_t:s0"
#define ROOT_DIR "/test/selinux/"
#define POLICY_ROOT ROOT_DIR "policy"
#define ERR "Permission denied"
#define UNKNOWN "unknown (" ERR ")"
#define ERROR "error (" ERR ")"

static const char *fault;

static int fails(const char *name)
{
	if (strcmp(name, fault))
		return 0;
	errno = EACCES;
	return 1;
}

static int get_context(const char *name, const char *value, char **con)
{
	if (fails(name))
		return -1;
	*con = strdup(value);
	assert(*con);
	return 0;
}

static FILE *test_fopen(void)
{
	static char conf[] = "[files]\n" LINK "\n";

	return fmemopen(conf, strlen(conf), "r");
}

static int test_lstat(struct stat *st)
{
	if (fails("lstat"))
		return -1;
	st->st_mode = S_IFLNK;
	return 0;
}

static char *test_strdup(const char *str)
{
	return fails(str) ? NULL : strdup(str);
}

int sestatus_main(int argc, char **argv);

#undef VENDORDIR
#undef strdup
#define fopen(path, mode) test_fopen()
#define lstat(path, st) test_lstat(st)
#define strdup test_strdup
#define main sestatus_main
#include "../sestatus.c"
#undef main
#undef strdup

static char mnt[] = "/test/selinuxfs";
char *selinux_mnt = mnt;

int is_selinux_enabled(void)
{
	return fails("is_selinux_enabled") ? -1 : 1;
}

int is_selinux_mls_enabled(void)
{
	return fails("is_selinux_mls_enabled") ? -1 : 1;
}

int security_getenforce(void)
{
	return fails("security_getenforce") ? -1 : 0;
}

int security_deny_unknown(void)
{
	return fails("security_deny_unknown") ? -1 : 0;
}

int security_get_checkreqprot(void)
{
	return fails("security_get_checkreqprot") ? -1 : 0;
}

int security_policyvers(void)
{
	return fails("security_policyvers") ? -1 : 33;
}

const char *selinux_path(void)
{
	return fails("selinux_path") ? NULL : ROOT_DIR;
}

const char *selinux_policy_root(void)
{
	return POLICY_ROOT;
}

int selinux_getenforcemode(int *enforce)
{
	if (fails("selinux_getenforcemode"))
		return -1;
	*enforce = 1;
	return 0;
}

int security_get_boolean_names(char ***names, int *len)
{
	*names = malloc(sizeof(**names));
	assert(*names);
	**names = strdup("test_bool");
	assert(**names);
	*len = 1;
	return 0;
}

int security_get_boolean_active(const char *name)
{
	(void)name;
	return fails("active") ? -1 : 1;
}

int security_get_boolean_pending(const char *name)
{
	(void)name;
	return fails("pending") ? -1 : 1;
}

int getcon(char **con)
{
	return get_context("getcon", "user_u:user_r:user_t:s0", con);
}

int getpidcon(pid_t pid, char **con)
{
	(void)pid;
	return get_context("getpidcon", "system_u:system_r:init_t:s0", con);
}

int lgetfilecon(const char *path, char **con)
{
	if (path && !strcmp(path, LINK))
		return get_context("link", LINK_CON, con);
	return get_context("terminal", "user_u:object_r:tty_t:s0", con);
}

int getfilecon(const char *path, char **con)
{
	(void)path;
	return get_context("getfilecon", "system_u:object_r:file_t:s0", con);
}

void freecon(char *con)
{
	free(con);
}

static const struct {
	const char *fault, *label, *value;
} cases[] = {
	{ "none", "Current mode:", "permissive" },
	{ "is_selinux_enabled", "SELinux status:", UNKNOWN },
	{ "selinux_path", "SELinux root directory:", ERROR },
	{ ROOT_DIR, "SELinux root directory:", "malloc " ERROR },
	{ POLICY_ROOT, "Loaded policy name:", ERROR },
	{ "security_getenforce", "Current mode:", UNKNOWN },
	{ "selinux_getenforcemode", "Mode from config file:", ERROR },
	{ "is_selinux_mls_enabled", "Policy MLS status:", ERROR },
	{ "security_deny_unknown", "Policy deny_unknown status:", ERROR },
	{ "security_get_checkreqprot", "Memory protection checking:", ERROR },
	{ "security_policyvers", "Max kernel policy version:", UNKNOWN },
	{ "active", "test_bool", UNKNOWN " (activate pending)" },
	{ "pending", "test_bool", "on (pending error: " ERR ")" },
	{ "getcon", "Current context:", UNKNOWN },
	{ "getpidcon", "Init context:", UNKNOWN },
	{ "terminal", "Controlling terminal:", UNKNOWN },
	{ "lstat", LINK, LINK_CON " (could not check link status (" ERR ")!)" },
	{ "getfilecon", LINK, LINK_CON " -> " UNKNOWN },
};

int main(void)
{
	char name[] = "sestatus", opts[] = "-vb";
	char *argv[] = { name, opts, NULL };
	char output[4096], expected[256];
	unsigned int i, failed = 0;
	size_t len;
	int status;
	FILE *out;
	pid_t pid;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		out = tmpfile();
		assert(out);

		fflush(stdout);
		pid = fork();
		assert(pid >= 0);
		if (pid == 0) {
			fault = cases[i].fault;
			assert(dup2(fileno(out), STDOUT_FILENO) >= 0);
			exit(sestatus_main(2, argv));
		}
		assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status));

		/* start with a newline so that the first label is found too */
		output[0] = '\n';
		rewind(out);
		len = fread(output + 1, 1, sizeof(output) - 2, out);
		output[len + 1] = '\0';
		fclose(out);

		snprintf(expected, sizeof(expected), "\n%-*s%s\n", (int)COL,
			 cases[i].label, cases[i].value);
		if (!strstr(output, expected)) {
			printf("FAIL %s: expected%sin%s\n", cases[i].fault,
			       expected, output);
			failed++;
		}
	}

	printf("sestatus-errors: %u of %u cases failed\n", failed, i);
	return failed ? EXIT_FAILURE : EXIT_SUCCESS;
}

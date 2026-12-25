#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#include <selinux/context.h>
#include <selinux/get_context_list.h>
#include <selinux/selinux.h>

#define FROMCON "system_u:source_r:source_t:s0"
#define NAPIS 6

int __wrap_security_check_context(const char *con);
int __real_security_check_context(const char *con);

/* errno for the check of each candidate, 0 if it is valid. */
static int first_errno, second_errno;
static int real_check;
static unsigned int failsafe_checks, logged, cases;

int __wrap_security_check_context(const char *con)
{
	int err = 0;

	if (real_check)
		return __real_security_check_context(con);

	if (strstr(con, ":failsafe_t:"))
		failsafe_checks++;
	else if (strstr(con, ":first_t:"))
		err = first_errno;
	else
		err = second_errno;
	if (err) {
		errno = err;
		return -1;
	}
	return 0;
}

static int count_log(int type __attribute__((unused)),
		     const char *fmt __attribute__((unused)), ...)
{
	logged++;
	return 0;
}

static void put_file(const char *path, const char *text)
{
	FILE *fp = fopen(path, "w");

	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

/*
 * Returns the number of contexts found and the type of the first one, or -1
 * with errno set after checking that the caller's pointer was left alone.
 */
static int lookup(int api, char *type, size_t type_len)
{
	char *sentinel = (char *)&cases;
	char *one = sentinel;
	char **list = (char **)&cases;
	context_t con;
	int rc, saved_errno;

	failsafe_checks = logged = 0;
	errno = 0;
	switch (api) {
	case 0:
		rc = get_ordered_context_list("test_u", FROMCON, &list);
		break;
	case 1:
		rc = get_ordered_context_list_with_level("test_u", "s0",
							 FROMCON, &list);
		break;
	case 2:
		rc = get_default_context("test_u", FROMCON, &one);
		break;
	case 3:
		rc = get_default_context_with_level("test_u", "s0", FROMCON,
						    &one);
		break;
	case 4:
		rc = get_default_context_with_role("test_u", "session_r",
						   FROMCON, &one);
		break;
	default:
		rc = get_default_context_with_rolelevel("test_u", "session_r",
							"s0", FROMCON, &one);
		break;
	}
	saved_errno = errno;
	cases++;

	if (rc < 0) {
		assert(rc == -1);
		assert(one == sentinel && list == (char **)&cases);
		errno = saved_errno;
		return -1;
	}
	if (api < 2) {
		assert(rc > 0 && list[rc] == NULL);
		one = strdup(list[0]);
		assert(one);
		freeconary(list);
	} else {
		assert(rc == 0);
		rc = 1;
	}
	con = context_new(one);
	assert(con);
	assert(!strcmp(context_user_get(con), "test_u"));
	assert(!strcmp(context_role_get(con), "session_r"));
	assert(strlen(context_type_get(con)) < type_len);
	strcpy(type, context_type_get(con));
	context_free(con);
	freecon(one);
	return rc;
}

/* Leave the process with exactly one descriptor it can still open. */
static void one_free_descriptor(struct rlimit *saved)
{
	struct rlimit limit;
	int fd = open("/dev/null", O_RDONLY);

	assert(fd >= 0);
	assert(close(fd) == 0);
	assert(getrlimit(RLIMIT_NOFILE, saved) == 0);
	limit = *saved;
	limit.rlim_cur = fd + 1;
	assert(setrlimit(RLIMIT_NOFILE, &limit) == 0);
}

int main(void)
{
	static const struct {
		int first_errno, second_errno;
		int count; /* list length, or -1 and the errno below */
		const char *type; /* of the first context */
		int error;
	} checks[] = {
		{ 0, 0, 2, "first_t", 0 },
		{ EINVAL, 0, 1, "second_t", 0 },
		/* Every candidate rejected, or no selinuxfs: failsafe. */
		{ EINVAL, EINVAL, 1, "failsafe_t", 0 },
		{ ENOENT, ENOENT, 1, "failsafe_t", 0 },
		/* A candidate that could not be checked: no answer. */
		{ EMFILE, EMFILE, -1, "", EMFILE },
		{ ENOMEM, 0, -1, "", ENOMEM },
		{ 0, EACCES, -1, "", EACCES },
		{ EINVAL, ENFILE, -1, "", ENFILE },
	};
	const char *entries =
		"source_r:source_t:s0 session_r:first_t:s0 session_r:second_t:s0\n";
	char root[] = "/tmp/selinux-context-check-XXXXXX";
	char contexts[256], users[256], user[256], defaults[256], failsafe[256];
	char selinuxfs[256], check[256], type[64];
	union selinux_callback cb = { .func_log = count_log };
	struct rlimit saved;
	int rc;

	assert(mkdtemp(root));
	assert(snprintf(contexts, sizeof(contexts), "%s/contexts", root) > 0);
	assert(snprintf(users, sizeof(users), "%s/contexts/users", root) > 0);
	assert(snprintf(user, sizeof(user), "%s/contexts/users/test_u", root) >
	       0);
	assert(snprintf(defaults, sizeof(defaults),
			"%s/contexts/default_contexts", root) > 0);
	assert(snprintf(failsafe, sizeof(failsafe),
			"%s/contexts/failsafe_context", root) > 0);
	assert(snprintf(selinuxfs, sizeof(selinuxfs), "%s/selinuxfs", root) >
	       0);
	assert(snprintf(check, sizeof(check), "%s/selinuxfs/context", root) >
	       0);
	assert(mkdir(contexts, 0700) == 0);
	assert(mkdir(users, 0700) == 0);
	assert(mkdir(selinuxfs, 0700) == 0);
	assert(selinux_set_policy_root(root) == 0);
	selinux_set_callback(SELINUX_CB_LOG, cb);
	put_file(failsafe, "session_r:failsafe_t:s0\n");

	/* The candidates come from the per-user file, then the global one. */
	for (int global = 0; global < 2; global++) {
		put_file(user, global ? "" : entries);
		put_file(defaults, global ? entries : "");
		for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++)
			for (int api = 0; api < NAPIS; api++) {
				int fallback =
					!strcmp(checks[i].type, "failsafe_t");

				first_errno = checks[i].first_errno;
				second_errno = checks[i].second_errno;
				rc = lookup(api, type, sizeof(type));
				assert(failsafe_checks == (unsigned)fallback);
				if (checks[i].count < 0) {
					assert(rc == -1);
					assert(errno == checks[i].error);
					assert(logged);
					continue;
				}
				assert(rc == (api < 2 ? checks[i].count : 1));
				assert(!strcmp(type, checks[i].type));
			}
	}

	/*
	 * The same with the real check against a stand-in for selinuxfs that
	 * accepts every context. The configuration file is open while its
	 * candidates are checked, the failsafe one is not: with a single free
	 * descriptor only the failsafe context can be checked.
	 */
	put_file(check, "");
	set_selinuxmnt(selinuxfs);
	real_check = 1;
	for (int api = 0; api < NAPIS; api++) {
		rc = lookup(api, type, sizeof(type));
		assert(rc == (api < 2 ? 2 : 1) && !strcmp(type, "first_t"));

		one_free_descriptor(&saved);
		rc = lookup(api, type, sizeof(type));
		assert(rc == -1 && errno == EMFILE);
		assert(logged);
		assert(setrlimit(RLIMIT_NOFILE, &saved) == 0);
	}

	assert(unlink(check) == 0);
	assert(rmdir(selinuxfs) == 0);
	assert(unlink(user) == 0);
	assert(unlink(defaults) == 0);
	assert(unlink(failsafe) == 0);
	assert(rmdir(users) == 0);
	assert(rmdir(contexts) == 0);
	assert(rmdir(root) == 0);
	printf("PASS %u context-check cases\n", cases);
	return 0;
}

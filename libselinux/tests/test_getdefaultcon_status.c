#define _GNU_SOURCE
#include <assert.h>
#include <sys/stat.h>
#include <sys/wait.h>

int getdefaultcon_main(int argc, char **argv);
/* Run the utility's own main() against private configuration files. */
#define main getdefaultcon_main
#include "../utils/getdefaultcon.c"
#undef main

int __wrap_is_selinux_enabled(void);
int __wrap_security_check_context(const char *con);
int __wrap_getseuser(const char *username, const char *service, char **r_seuser,
		     char **r_level);
int __real_getseuser(const char *username, const char *service, char **r_seuser,
		     char **r_level);

static int seuser_failure;

int __wrap_is_selinux_enabled(void)
{
	return 1;
}

int __wrap_security_check_context(const char *con __attribute__((unused)))
{
	return 0;
}

int __wrap_getseuser(const char *username, const char *service, char **r_seuser,
		     char **r_level)
{
	if (seuser_failure) {
		errno = ENOMEM;
		return -1;
	}
	return __real_getseuser(username, service, r_seuser, r_level);
}

static void put_file(const char *path, const char *text)
{
	FILE *fp = fopen(path, "w");

	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

/* Return the exit status of getdefaultcon and what it wrote to stdout. */
static int run(char **argv, char *out, size_t size)
{
	int fds[2], status, argc = 0;
	ssize_t len;
	pid_t pid;

	while (argv[argc])
		argc++;
	assert(pipe(fds) == 0);
	assert(fflush(NULL) == 0);
	pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		assert(dup2(fds[1], STDOUT_FILENO) == STDOUT_FILENO);
		assert(close(fds[0]) == 0 && close(fds[1]) == 0);
		assert(freopen("/dev/null", "w", stderr));
		exit(getdefaultcon_main(argc, argv));
	}
	assert(close(fds[1]) == 0);
	len = read(fds[0], out, size - 1);
	assert(len >= 0);
	out[len] = '\0';
	assert(close(fds[0]) == 0);
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status));
	return WEXITSTATUS(status);
}

int main(void)
{
	char root[] = "/tmp/selinux-getdefaultcon-XXXXXX";
	char contexts[256], defaults[256], seusers[256], out[256];
	char prog[] = "getdefaultcon", user[] = "alice";
	char from[] = "system_u:system_r:sshd_t:s0";
	char opt_r[] = "-r", opt_v[] = "-v";
	char user_r[] = "user_r", sysadm_r[] = "sysadm_r";
	char *found[] = { prog, user, from, NULL };
	char *found_role[] = { prog, opt_r, user_r, user, from, NULL };
	char *found_verbose[] = { prog, opt_v, user, from, NULL };
	char *no_role[] = { prog, opt_r, sysadm_r, user, from, NULL };
	unsigned int cases = 0;

	assert(mkdtemp(root));
	assert(snprintf(contexts, sizeof(contexts), "%s/contexts", root) > 0);
	assert(snprintf(defaults, sizeof(defaults),
			"%s/contexts/default_contexts", root) > 0);
	assert(snprintf(seusers, sizeof(seusers), "%s/seusers", root) > 0);
	assert(mkdir(contexts, 0700) == 0);
	assert(selinux_set_policy_root(root) == 0);
	put_file(seusers, "__default__:user_u:s0\n");
	put_file(defaults, "system_r:sshd_t:s0 user_r:user_t:s0\n");

	/* A lookup that prints the default context is a success. */
	assert(run(found, out, sizeof(out)) == 0);
	assert(!strcmp(out, "user_u:user_r:user_t:s0\n"));
	cases++;
	assert(run(found_role, out, sizeof(out)) == 0);
	assert(!strcmp(out, "user_u:user_r:user_t:s0\n"));
	cases++;
	assert(run(found_verbose, out, sizeof(out)) == 0);
	assert(strstr(out, " -> user_u:user_r:user_t:s0\n"));
	cases++;

	/* No default context for the role: nothing printed, failure status. */
	assert(run(no_role, out, sizeof(out)) != 0);
	assert(out[0] == '\0');
	cases++;

	/* No SELinux user for the login: nothing printed, failure status. */
	seuser_failure = 1;
	assert(run(found, out, sizeof(out)) != 0);
	assert(out[0] == '\0');
	cases++;
	seuser_failure = 0;

	assert(unlink(defaults) == 0);
	assert(unlink(seusers) == 0);
	assert(rmdir(contexts) == 0);
	assert(rmdir(root) == 0);
	printf("PASS %u getdefaultcon exit status cases\n", cases);
	return 0;
}

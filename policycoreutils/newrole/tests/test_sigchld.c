/*
 * Regression test: newrole reports the exit status of the shell it runs in
 * the new role, also when newrole itself is started with SIGCHLD ignored.
 *
 * An ignored SIGCHLD is inherited across fork() and execve(). While it is
 * ignored the kernel discards the status of terminated children and
 * waitpid() fails with ECHILD, so newrole has to reset the disposition.
 *
 * newrole.c is built into this program without PAM and audit support. The
 * libselinux calls that need a SELinux kernel, the passwd and shadow lookups
 * and the password prompt are wrapped, so the test needs neither SELinux nor
 * privileges. The program executes itself as newrole and, from there, as the
 * shell of the calling user.
 */
int newrole_main(int argc, char *argv[]);

#define main newrole_main
#include "../newrole.c"
#undef main

#define SHELL_STATUS 7

int __wrap_is_selinux_enabled(void);
int __wrap_security_getenforce(void);
int __wrap_getprevcon(char **con);
int __wrap_security_check_context(const char *con);
int __wrap_setexeccon(const char *con);
struct passwd *__wrap_getpwuid(uid_t uid);
char *__wrap_getusershell(void);
struct spwd *__wrap_getspnam(const char *name);
char *__wrap_getpass(const char *prompt);
char *__wrap_crypt(const char *key, const char *salt);

/* Path of this program, which is also the shell of the calling user. */
static char *self;

int __wrap_is_selinux_enabled(void)
{
	return 1;
}

int __wrap_security_getenforce(void)
{
	return 1;
}

int __wrap_getprevcon(char **con)
{
	*con = strdup("user_u:user_r:user_t");
	return *con ? 0 : -1;
}

int __wrap_security_check_context(const char *con __attribute__((unused)))
{
	return 0;
}

int __wrap_setexeccon(const char *con __attribute__((unused)))
{
	return 0;
}

struct passwd *__wrap_getpwuid(uid_t uid)
{
	static char name[] = "newrole-test";
	static char dir[] = "/";
	static struct passwd pw;

	pw.pw_name = name;
	pw.pw_uid = uid;
	pw.pw_dir = dir;
	pw.pw_shell = self;
	return &pw;
}

/* The list of valid shells consists of this program. */
char *__wrap_getusershell(void)
{
	static int listed;

	return listed++ ? NULL : self;
}

/* The stored hash is "x" and so is the hash of every password. */
struct spwd *__wrap_getspnam(const char *name __attribute__((unused)))
{
	static char hash[] = "x";
	static struct spwd sp;

	sp.sp_pwdp = hash;
	return &sp;
}

char *__wrap_getpass(const char *prompt __attribute__((unused)))
{
	static char password[2];

	password[0] = 'x';
	return password;
}

char *__wrap_crypt(const char *key __attribute__((unused)),
		   const char *salt __attribute__((unused)))
{
	static char hash[2];

	hash[0] = 'x';
	return hash;
}

/* The shell that newrole starts, as "-c exit" or "-c kill". */
static int shell_main(int argc, char *argv[])
{
	if (argc == 3 && !strcmp(argv[2], "kill"))
		raise(SIGKILL);
	return SHELL_STATUS;
}

/*
 * Run newrole with the given disposition of SIGCHLD and let it pass the
 * command to the shell. Returns the exit status of newrole, -1 on error.
 */
static int run_newrole(void (*disposition)(int), const char *cmd)
{
	const char *args[] = { self, "-t", "test_t", "--", "-c", cmd, NULL };
	int status;
	pid_t pid;
	int fd;

	pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		/* Without a terminal newrole does not try to relabel one. */
		fd = open("/dev/null", O_RDWR);
		if (fd < 0 || dup2(fd, STDIN_FILENO) < 0 ||
		    signal(SIGCHLD, disposition) == SIG_ERR)
			_exit(127);
		execv(self, (char *const *)args);
		_exit(127);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return -1;
	return WEXITSTATUS(status);
}

int main(int argc, char *argv[])
{
	static const struct {
		const char *sigchld;
		void (*disposition)(int);
		const char *command;
		int expected;
	} tests[] = {
		{ "default", SIG_DFL, "exit", SHELL_STATUS },
		{ "default", SIG_DFL, "kill", 128 + SIGKILL },
		{ "ignored", SIG_IGN, "exit", SHELL_STATUS },
		{ "ignored", SIG_IGN, "kill", 128 + SIGKILL },
	};
	unsigned int i, failed = 0;
	int rc;

	if (argv[0][0] == '-')
		return shell_main(argc, argv);
	self = argv[0];
	if (argc > 1)
		return newrole_main(argc, argv);

	/* The test itself may have been started with SIGCHLD ignored. */
	if (signal(SIGCHLD, SIG_DFL) == SIG_ERR) {
		perror("signal");
		return 1;
	}

	for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		rc = run_newrole(tests[i].disposition, tests[i].command);
		if (rc == tests[i].expected)
			continue;
		fprintf(stderr,
			"FAIL: SIGCHLD %s, -c %s: status %d, expected %d\n",
			tests[i].sigchld, tests[i].command, rc,
			tests[i].expected);
		failed++;
	}
	if (failed)
		return 1;
	printf("PASS %u newrole exit status cases\n", i);
	return 0;
}

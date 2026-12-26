/*
 * newrole audits the success of a role change before it executes the shell,
 * since that is the last moment at which it may do so, but the role change
 * only takes place in that execve().  Check that a role change whose shell
 * could not be executed is audited as failed after all.
 *
 * This is newrole.c as built with AUDIT_LOG_PRIV=y and without PAM.  The
 * audit, capability, password and SELinux kernel interfaces it uses are
 * wrapped, so that neither privileges nor a SELinux kernel are needed.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>

int newrole_main(int argc, char *argv[]);
#define main newrole_main
#include "../newrole.c"
#undef main

#define CMD "exit 7"
#define TEST_PASSWORD "secret"
#define TEST_HASH "hash-of-"

int __wrap_is_selinux_enabled(void);
int __wrap_security_getenforce(void);
int __wrap_getprevcon(char **con);
int __wrap_security_check_context(const char *con);
int __wrap_setexeccon(const char *con);
uid_t __wrap_audit_getloginuid(void);
int __wrap_audit_open(void);
int __wrap_audit_log_user_message(int audit_fd, int type, const char *message,
				  const char *hostname, const char *addr,
				  const char *tty, int result);
void __wrap_capng_setpid(int pid);
void __wrap_capng_clear(capng_select_t set);
int __wrap_capng_update(capng_act_t action, capng_type_t type,
			unsigned int capability);
int __wrap_capng_apply(capng_select_t set);
struct passwd *__wrap_getpwuid(uid_t uid);
char *__wrap_getusershell(void);
void __wrap_endusershell(void);
struct spwd *__wrap_getspnam(const char *name);
char *__wrap_getpass(const char *prompt);
char *__wrap_crypt(const char *key, const char *salt);

static int test_audit_fd = -1; /* receives 'S' or 'F' per audit record */
static const char *test_shell; /* the user's shell */
static const char *test_typed; /* what the user types at the prompt */
static int test_shells_listed;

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
	*con = strdup("staff_u:staff_r:staff_t");
	return *con ? 0 : -1;
}

int __wrap_security_check_context(const char *con __attribute__((unused)))
{
	return 0;
}

/* As in the kernel, this only stores the context for the next execve(). */
int __wrap_setexeccon(const char *con __attribute__((unused)))
{
	return 0;
}

uid_t __wrap_audit_getloginuid(void)
{
	return (uid_t)-1;
}

int __wrap_audit_open(void)
{
	return dup(test_audit_fd);
}

int __wrap_audit_log_user_message(int audit_fd,
				  int type __attribute__((unused)),
				  const char *message __attribute__((unused)),
				  const char *hostname __attribute__((unused)),
				  const char *addr __attribute__((unused)),
				  const char *tty __attribute__((unused)),
				  int result)
{
	return write(audit_fd, result ? "S" : "F", 1);
}

void __wrap_capng_setpid(int pid __attribute__((unused)))
{
}

void __wrap_capng_clear(capng_select_t set __attribute__((unused)))
{
}

int __wrap_capng_update(capng_act_t action __attribute__((unused)),
			capng_type_t type __attribute__((unused)),
			unsigned int capability __attribute__((unused)))
{
	return 0;
}

int __wrap_capng_apply(capng_select_t set __attribute__((unused)))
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
	pw.pw_gid = getgid();
	pw.pw_dir = dir;
	pw.pw_shell = (char *)test_shell;
	return &pw;
}

/* The user's shell is the one shell listed in /etc/shells. */
char *__wrap_getusershell(void)
{
	if (test_shells_listed++)
		return NULL;
	return (char *)test_shell;
}

void __wrap_endusershell(void)
{
	test_shells_listed = 0;
}

struct spwd *__wrap_getspnam(const char *name)
{
	static char hash[] = TEST_HASH TEST_PASSWORD;
	static char user[64];
	static struct spwd sp;

	snprintf(user, sizeof(user), "%s", name);
	sp.sp_namp = user;
	sp.sp_pwdp = hash;
	return &sp;
}

char *__wrap_getpass(const char *prompt __attribute__((unused)))
{
	static char typed[64];

	snprintf(typed, sizeof(typed), "%s", test_typed);
	return typed;
}

char *__wrap_crypt(const char *key, const char *salt __attribute__((unused)))
{
	static char hash[128];

	snprintf(hash, sizeof(hash), TEST_HASH "%s", key);
	return hash;
}

/*
 * Run "newrole -t new_t -- -c CMD" for a user with the given shell who
 * types the given password.  Stores newrole's exit status and, in their
 * order, the results it audited: 'S' for success, 'F' for failed.
 */
static void run_newrole(const char *shell, const char *typed, char *audited,
			size_t size, int *status)
{
	const char *av[] = { "newrole", "-t", "new_t", "--", "-c", CMD, NULL };
	int fds[2], devnull, rc;
	size_t used = 0;
	ssize_t len;
	pid_t pid;

	rc = pipe2(fds, O_CLOEXEC);
	assert(rc == 0);
	fflush(NULL);
	pid = fork();
	assert(pid >= 0);
	if (!pid) {
		/* No terminal, and newrole's own messages are not shown. */
		devnull = open("/dev/null", O_RDWR);
		if (devnull < 0 || dup2(devnull, STDIN_FILENO) < 0 ||
		    dup2(devnull, STDERR_FILENO) < 0)
			_exit(99);
		test_audit_fd = fds[1];
		test_shell = shell;
		test_typed = typed;
		_exit(newrole_main(6, (char **)av));
	}

	/* End of file: newrole's parent and child are both gone. */
	close(fds[1]);
	while (used < size - 1 &&
	       (len = read(fds[0], audited + used, size - 1 - used)) > 0)
		used += len;
	audited[used] = '\0';
	close(fds[0]);

	do {
		rc = waitpid(pid, status, 0);
	} while (rc < 0 && errno == EINTR);
	assert(rc == pid);
	assert(WIFEXITED(*status));
}

int main(void)
{
	char audited[8];
	int status;

	/* The shell is executed: the role change took place. */
	run_newrole("/bin/sh", TEST_PASSWORD, audited, sizeof(audited),
		    &status);
	assert(WEXITSTATUS(status) == 7);
	assert(!strcmp(audited, "S"));

	/* The user is not authenticated: nothing is attempted. */
	run_newrole("/bin/sh", "wrong", audited, sizeof(audited), &status);
	assert(WEXITSTATUS(status) == 255);
	assert(!strcmp(audited, "F"));

	/*
	 * The user is authenticated and success is audited, but the execve()
	 * of the shell is refused: the role change did not take place.
	 */
	run_newrole("/dev/null", TEST_PASSWORD, audited, sizeof(audited),
		    &status);
	assert(WEXITSTATUS(status) == 255);
	assert(!strcmp(audited, "SF"));

	printf("PASS newrole exec audit\n");
	return 0;
}

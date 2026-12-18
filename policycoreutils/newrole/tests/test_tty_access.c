/*
 * Check which terminal on standard input newrole hands to the new shell or
 * command.
 *
 * newrole opens the terminal again, for reading and writing, and the new
 * process gets that descriptor. Some builds of newrole do this with
 * CAP_DAC_OVERRIDE, so the caller must have the terminal open for reading
 * and writing already: a member of the group tty has the terminals of other
 * users for writing only.
 *
 * newrole.c is compiled into the test, with the calls that read, compute
 * and set labels replaced, so that neither SELinux nor a privilege is
 * needed.
 */
#define _GNU_SOURCE
#include <sys/wait.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* main() of newrole.c is not used here */
int newrole_main(int argc, char *argv[]);
#define main newrole_main
#define fgetfilecon_raw test_fgetfilecon_raw
#define fsetfilecon_raw test_fsetfilecon_raw
#define selinux_trans_to_raw_context test_trans_to_raw_context
#define security_compute_relabel_raw test_compute_relabel_raw
#define string_to_security_class test_string_to_security_class
#include "../newrole.c"
#undef main

#define LABEL "user_u:object_r:user_devpts_t:s0"

int test_fgetfilecon_raw(int fd __attribute__((unused)), char **con)
{
	*con = strdup(LABEL);
	return *con ? (int)strlen(LABEL) : -1;
}

int test_fsetfilecon_raw(int fd __attribute__((unused)),
			 const char *con __attribute__((unused)))
{
	return 0;
}

security_class_t test_string_to_security_class(const char *name
					       __attribute__((unused)))
{
	return 7;
}

int test_trans_to_raw_context(const char *trans, char **rawp)
{
	*rawp = strdup(trans);
	return *rawp ? 0 : -1;
}

int test_compute_relabel_raw(const char *scon __attribute__((unused)),
			     const char *tcon,
			     security_class_t tclass __attribute__((unused)),
			     char **newcon)
{
	*newcon = strdup(tcon);
	return *newcon ? 0 : -1;
}

static int failures;

/*
 * Run relabel_tty() with the terminal on standard input, opened with the
 * given flags, and check whether it returns a descriptor of the terminal.
 */
static void check(const char *what, const char *slave_name, int flags,
		  int accepted)
{
	int status, ok;
	pid_t pid;

	fflush(stdout);
	pid = fork();
	if (pid < 0)
		exit(2);
	if (pid == 0) {
		char *tty_context = NULL, *new_tty_context = NULL;
		int fd = open(slave_name, flags | O_NOCTTY);

		if (fd < 0 || dup2(fd, STDIN_FILENO) < 0 ||
		    !freopen("/dev/null", "w", stderr))
			_exit(2);
		fd = relabel_tty(slave_name, "user_u:user_r:user_t:s0",
				 &tty_context, &new_tty_context, 1);
		if (fd < 0)
			_exit(1);
		_exit((fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDWR ? 0 : 2);
	}
	if (waitpid(pid, &status, 0) != pid)
		exit(2);
	ok = WIFEXITED(status) && WEXITSTATUS(status) == (accepted ? 0 : 1);
	printf("%s: %s\n", ok ? "ok" : "FAIL", what);
	if (!ok)
		failures++;
}

int main(void)
{
	char *slave_name;
	int master;

	master = posix_openpt(O_RDWR | O_NOCTTY);
	if (master < 0 || grantpt(master) || unlockpt(master) ||
	    !(slave_name = ptsname(master))) {
		perror("pty");
		return 2;
	}

	check("a terminal open for reading and writing is handed on",
	      slave_name, O_RDWR, 1);
	check("a terminal open for writing only is refused", slave_name,
	      O_WRONLY, 0);
	check("a terminal open for reading only is refused", slave_name,
	      O_RDONLY, 0);

	return failures ? 1 : 0;
}

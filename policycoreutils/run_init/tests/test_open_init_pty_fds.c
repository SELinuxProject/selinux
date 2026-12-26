/*
 * Regression test for open_init_pty started with many inherited descriptors.
 *
 * forkpty() hands out the lowest free descriptor, so a caller that holds all
 * of the descriptors below FD_SETSIZE makes the pty master one that select()
 * cannot watch. open_init_pty must then fail cleanly instead of using the
 * descriptor with its fd_sets, and must keep working with the largest
 * descriptor that still fits.
 *
 * usage: test-open-init-pty-fds PATH_TO_OPEN_INIT_PTY
 */

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
#include <unistd.h>

#include <sys/resource.h>
#include <sys/select.h>
#include <sys/wait.h>

#define LINE "abcdefghijklmnopqrstuvwxyz0123456789"
#define REPLY "got:" LINE "\n"
#define SCRIPT "read -r line; echo \"got:$line\"; exit 42"
#define TIMEOUT 60 /* seconds before a hung open_init_pty fails the test */

static rlim_t nofile;

/*
 * Run SCRIPT under open_init_pty with the descriptors 0..pty_master-1 in
 * use, send it LINE and collect what comes back on stdout. Returns the
 * wait status of open_init_pty.
 */
static int run(const char *path, int pty_master, char *out, size_t size)
{
	int in_pipe[2], out_pipe[2], status, fd;
	size_t len = 0;
	ssize_t n;
	pid_t pid;

	if (pipe(in_pipe) < 0 || pipe(out_pipe) < 0) {
		perror("pipe()");
		exit(EXIT_FAILURE);
	}

	pid = fork();
	if (pid < 0) {
		perror("fork()");
		exit(EXIT_FAILURE);
	}
	if (pid == 0) {
		if (dup2(in_pipe[0], STDIN_FILENO) < 0 ||
		    dup2(out_pipe[1], STDOUT_FILENO) < 0)
			_exit(EXIT_FAILURE);
		for (fd = STDERR_FILENO + 1; fd < (int)nofile; fd++)
			close(fd);
		/* open() returns the lowest free descriptor as well. */
		do {
			fd = open("/dev/null", O_RDONLY);
		} while (fd >= 0 && fd < pty_master - 1);
		if (fd != pty_master - 1)
			_exit(EXIT_FAILURE);
		execl(path, path, "/bin/sh", "-c", SCRIPT, (char *)NULL);
		_exit(EXIT_FAILURE);
	}
	close(in_pipe[0]);
	close(out_pipe[1]);

	/* May fail with EPIPE if open_init_pty has refused to go on. */
	n = write(in_pipe[1], LINE "\n", strlen(LINE "\n"));
	(void)n;

	while (len < size - 1) {
		n = read(out_pipe[0], out + len, size - 1 - len);
		if (n <= 0)
			break;
		len += n;
	}
	out[len] = '\0';
	close(in_pipe[1]);
	close(out_pipe[0]);

	if (waitpid(pid, &status, 0) != pid) {
		perror("waitpid()");
		exit(EXIT_FAILURE);
	}
	return status;
}

int main(int argc, char *argv[])
{
	struct rlimit rlim;
	char out[1024];
	size_t len;
	int status;

	if (argc != 2) {
		fprintf(stderr, "usage: %s PATH_TO_OPEN_INIT_PTY\n", argv[0]);
		return EXIT_FAILURE;
	}

	/* Room for the pty master and slave above FD_SETSIZE. */
	nofile = FD_SETSIZE + 16;
	if (getrlimit(RLIMIT_NOFILE, &rlim) < 0) {
		perror("getrlimit(RLIMIT_NOFILE)");
		return EXIT_FAILURE;
	}
	rlim.rlim_cur = nofile;
	if (rlim.rlim_max < nofile || setrlimit(RLIMIT_NOFILE, &rlim) < 0) {
		printf("SKIP: cannot open more than FD_SETSIZE descriptors\n");
		return EXIT_SUCCESS;
	}

	signal(SIGPIPE, SIG_IGN);
	alarm(TIMEOUT);

	/*
	 * The largest pty master that fits in an fd_set: the line must be
	 * relayed both ways. The pty may echo it before the program under
	 * it has turned echo off, so only the end of the output is compared.
	 */
	status = run(argv[1], FD_SETSIZE - 1, out, sizeof(out));
	len = strlen(out);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 42 ||
	    len < strlen(REPLY) ||
	    strcmp(out + len - strlen(REPLY), REPLY) != 0) {
		fprintf(stderr,
			"FAIL: pty master %d: status 0x%x, output \"%s\"\n",
			FD_SETSIZE - 1, status, out);
		return EXIT_FAILURE;
	}

	/* The smallest pty master that does not fit: a clean refusal. */
	status = run(argv[1], FD_SETSIZE, out, sizeof(out));
	if (!WIFEXITED(status) || WEXITSTATUS(status) != EX_OSERR ||
	    strstr(out, "got:") != NULL) {
		fprintf(stderr,
			"FAIL: pty master %d: status 0x%x, output \"%s\"\n",
			FD_SETSIZE, status, out);
		return EXIT_FAILURE;
	}

	printf("PASS: open_init_pty with a pty master at FD_SETSIZE\n");
	return EXIT_SUCCESS;
}

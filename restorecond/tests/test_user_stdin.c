/*
 * Check that the user instance of restorecond, which watches its standard
 * input to end with its terminal, does not end when it is sent input.
 *
 * user.c is compiled into the test. A child process has a pipe for its
 * standard input, set up as local_server() does it, and calls the callback
 * of the watch as the main loop would.
 */
#define _GNU_SOURCE
#include <sys/wait.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../user.c"

int debug_mode = 0;
int run_as_user = 1;
int master_wd = -1;
const char *homedir = "/";
volatile sig_atomic_t terminate = 0;

void exitApp(const char *msg)
{
	perror(msg);
	exit(2);
}

void read_config(int fd __attribute__((unused)),
		 const char *watch_file __attribute__((unused)))
{
}

int watch_list_find(int wd __attribute__((unused)),
		    const char *file __attribute__((unused)))
{
	return 0;
}

int watch_list_isempty(void)
{
	return 0;
}

static int failures;

static void check(const char *what, int ok)
{
	printf("%s: %s\n", ok ? "ok" : "FAIL", what);
	if (!ok)
		failures++;
}

/*
 * The child reports each call of the callback that returns with a byte on
 * @report and exits with 3 if the last one returns.
 */
static void __attribute__((__noreturn__)) child(int report, int close_input)
{
	GIOChannel *in;
	int input[2], out_fd;

	/*
	 * The pipe is made here, and not before the fork: the input ends
	 * when no process has it open for writing any more.
	 */
	if (pipe(input) < 0 || dup2(input[0], 0) < 0)
		_exit(2);
	close(input[0]);
	out_fd = input[1];
	in = g_io_channel_unix_new(0);
	g_io_channel_set_encoding(in, NULL, NULL);
	g_io_channel_set_flags(
		in, g_io_channel_get_flags(in) | G_IO_FLAG_NONBLOCK, NULL);

	/* a line that is typed, and nothing after it yet */
	if (write(out_fd, "ls\n", 3) != 3)
		_exit(2);
	if (!stdin_callback(in, G_IO_IN, NULL))
		_exit(2);
	if (write(report, "1", 1) != 1)
		_exit(2);

	/* more than one read of the callback holds */
	for (int i = 0; i < 100; i++) {
		if (write(out_fd, "0123456789", 10) != 10)
			_exit(2);
	}
	if (!stdin_callback(in, G_IO_IN, NULL))
		_exit(2);
	if (write(report, "2", 1) != 1)
		_exit(2);

	if (close_input) {
		/* the end of the input, with some input before it */
		if (write(out_fd, "x", 1) != 1)
			_exit(2);
		close(out_fd);
		stdin_callback(in, G_IO_IN, NULL);
	} else {
		/* the terminal goes away */
		stdin_callback(in, G_IO_HUP, NULL);
	}
	_exit(3);
}

static void run(const char *what, int close_input)
{
	int report[2], status;
	char seen[8] = "";
	pid_t pid;

	if (pipe(report) < 0)
		exitApp("pipe");
	fflush(stdout);
	pid = fork();
	if (pid < 0)
		exitApp("fork");
	if (pid == 0) {
		close(report[0]);
		child(report[1], close_input);
	}
	close(report[1]);
	if (waitpid(pid, &status, 0) != pid)
		exitApp("waitpid");
	if (read(report[0], seen, sizeof(seen) - 1) < 0)
		exitApp("read");
	close(report[0]);

	check("input does not end restorecond", !strcmp(seen, "12"));
	check(what, WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(void)
{
	run("the end of the input ends it", 1);
	run("a hangup of the terminal ends it", 0);
	return failures ? 1 : 0;
}

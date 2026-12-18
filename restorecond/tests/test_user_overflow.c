/*
 * Check that the user instance of restorecond rereads its watch list when
 * the kernel reports that it dropped events.
 *
 * All watched directories share one queue of events. When it is full, the
 * kernel queues one event with IN_Q_OVERFLOW in place of the ones it drops,
 * among them the events for files that restorecond is to relabel.
 *
 * user.c is compiled into the test. The events come from a pipe, and the
 * functions of watch.c are replaced by ones that record their calls.
 */
#define _GNU_SOURCE
#include <sys/inotify.h>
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

static char calls[1024];

void exitApp(const char *msg)
{
	perror(msg);
	exit(2);
}

void read_config(int fd __attribute__((unused)), const char *watch_file)
{
	strcat(calls, "read_config ");
	strcat(calls, watch_file);
	strcat(calls, "\n");
}

int watch_list_find(int wd __attribute__((unused)), const char *file)
{
	strcat(calls, "watch_list_find ");
	strcat(calls, file);
	strcat(calls, "\n");
	return 0;
}

int watch_list_isempty(void)
{
	return 0;
}

static int failures;

static void check(const char *what, const char *expected)
{
	int ok = !strcmp(calls, expected);

	printf("%s: %s\n", ok ? "ok" : "FAIL", what);
	if (!ok) {
		printf("calls:\n%sexpected:\n%s", calls, expected);
		failures++;
	}
	calls[0] = '\0';
}

/* Queue an event as the kernel does, the name padded with NUL bytes. */
static void queue(int fd, uint32_t mask, const char *name)
{
	char buf[sizeof(struct inotify_event) + 16] = { 0 };
	struct inotify_event *event = (struct inotify_event *)buf;

	event->wd = name ? 1 : -1;
	event->mask = mask;
	event->len = name ? 16 : 0;
	if (name)
		strcpy(event->name, name);
	if (write(fd, buf, sizeof(*event) + event->len) < 0)
		exitApp("write");
}

int main(void)
{
	static char watch_file[] = "the watch list";
	GIOChannel *channel;
	int fds[2];

	if (pipe2(fds, O_NONBLOCK | O_CLOEXEC) < 0)
		exitApp("pipe2");
	channel = g_io_channel_unix_new(fds[0]);

	queue(fds[1], IN_CREATE, "first");
	queue(fds[1], IN_MOVED_TO, "second");
	io_channel_callback(channel, G_IO_IN, watch_file);
	check("the files of the events are looked up",
	      "watch_list_find first\nwatch_list_find second\n");

	queue(fds[1], IN_CREATE, "first");
	queue(fds[1], IN_Q_OVERFLOW, NULL);
	io_channel_callback(channel, G_IO_IN, watch_file);
	check("the watch list is read again after an overflow",
	      "watch_list_find first\nread_config the watch list\n");

	io_channel_callback(channel, G_IO_IN, watch_file);
	check("nothing is done without an event", "");

	g_io_channel_unref(channel);
	return failures ? 1 : 0;
}

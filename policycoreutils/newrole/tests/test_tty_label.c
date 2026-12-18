/*
 * Check that newrole gives a terminal its label back when the command has
 * ended, unless the terminal has been hung up in the meantime.
 *
 * The command has the terminal and may select any line discipline for it.
 * With the null line discipline, isatty() fails on a terminal that has not
 * been hung up, and restore_tty_label() left the label of the new context on
 * it without a word.
 *
 * newrole.c is compiled into the test, with the calls that read and set the
 * label replaced, so that neither SELinux nor a privilege is needed.
 */
#define _GNU_SOURCE
#include <sys/ioctl.h>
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
#include "../newrole.c"
#undef main

#ifndef N_NULL
#define N_NULL 27
#endif

#define OLD "user_u:object_r:user_devpts_t:s2"
#define NEW "user_u:object_r:user_devpts_t:s0"

static char label[128];

int test_fgetfilecon_raw(int fd __attribute__((unused)), char **con)
{
	*con = strdup(label);
	return *con ? (int)strlen(label) : -1;
}

int test_fsetfilecon_raw(int fd __attribute__((unused)), const char *con)
{
	snprintf(label, sizeof(label), "%s", con);
	return 0;
}

static int failures;

static void check(const char *what, int ok)
{
	printf("%s: %s\n", ok ? "ok" : "FAIL", what);
	if (!ok)
		failures++;
}

/* Open a pseudoterminal, which is not made the controlling terminal. */
static int open_pty(int *master)
{
	int fd;

	*master = posix_openpt(O_RDWR | O_NOCTTY);
	if (*master < 0 || grantpt(*master) < 0 || unlockpt(*master) < 0) {
		perror("posix_openpt");
		exit(1);
	}
	fd = open(ptsname(*master), O_RDWR | O_NOCTTY);
	if (fd < 0) {
		perror(ptsname(*master));
		exit(1);
	}
	return fd;
}

/* Have newrole restore the label of a terminal that has the new one. */
static int restore(int fd)
{
	snprintf(label, sizeof(label), "%s", NEW);
	return restore_tty_label(fd, "the terminal", OLD, NEW);
}

int main(void)
{
	int fd, master, rc;
	int ldisc = N_NULL;

	fd = open_pty(&master);
	rc = restore(fd);
	check("the label of the terminal is restored",
	      rc == 0 && !strcmp(label, OLD));

	if (ioctl(fd, TIOCSETD, &ldisc) < 0) {
		printf("skip: no null line discipline: %s\n", strerror(errno));
	} else {
		rc = restore(fd);
		check("the label is restored with the null line discipline",
		      rc == 0 && !strcmp(label, OLD));
	}

	/* the end of the master hangs the terminal up */
	close(master);
	rc = restore(fd);
	check("the label of a terminal that was hung up is left alone",
	      rc == 0 && !strcmp(label, NEW));
	close(fd);

	fd = open_pty(&master);
	snprintf(label, sizeof(label), "%s", "user_u:object_r:other_t:s0");
	rc = restore_tty_label(fd, "the terminal", OLD, NEW);
	check("a label that newrole did not set is left alone",
	      rc != 0 && strcmp(label, OLD));
	close(fd);
	close(master);

	return failures ? 1 : 0;
}

/*                               -*- Mode: C -*- 
 * open_init_pty.c --- 
 * Author           : Manoj Srivastava ( srivasta@glaurung.internal.golden-gryphon.com ) 
 * Created On       : Fri Jan 14 10:48:28 2005
 * Created On Node  : glaurung.internal.golden-gryphon.com
 * Last Modified By : Manoj Srivastava
 * Last Modified On : Thu Sep 15 00:57:00 2005
 * Last Machine Used: glaurung.internal.golden-gryphon.com
 * Update Count     : 92
 * Status           : Unknown, Use with caution!
 * HISTORY          : 
 * Description      : 
 *
 * Distributed under the terms of the GNU General Public License v2
 *
 * open_init_pty
 *
 * SYNOPSIS:
 *
 * This program allows a systems administrator to execute daemons
 * which need to work in the initrc domain, and which need to have
 * pty's as system_u:system_r:initrc_t
 *
 * USAGE:
 *
 * * arch-tag: a5583d39-72b9-4cdf-ba1b-5678ea4cbe20
 */

#define _GNU_SOURCE /* ptsname() */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>

#include <sysexits.h>

#include <pty.h> /* for openpty */
#include <utmp.h> /* for login_tty */
#include <termios.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>

#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/wait.h>

#define MAXRETR 3 /* The max number of IO retries on a fd */
#define BUFSIZE 2048 /* The ring buffer size */
#define EOF_INTERVAL 100 /* ms from one try at signalling EOF to the next */

static struct termios saved_termios;
static struct termios raw_termios;
static volatile int saved_fd = -1;
static volatile enum { RESET, RAW, CBREAK } tty_state = RESET;
static volatile sig_atomic_t stdio_nonblock;

static int tty_semi_raw(int fd)
{
	struct termios buf;
	sigset_t all, old;
	int rc;

	if (tty_state == RESET) {
		if (tcgetattr(fd, &saved_termios) < 0) {
			return -1;
		}
	}

	buf = saved_termios;
	/*
	 * echo off, canonical mode off, extended input processing off,
	 * signal chars off 
	 */
	buf.c_lflag &= ~(ECHO | ICANON | IEXTEN | ISIG);
	/*
	 * no SIGINT on break, CR-to-NL off, input parity check off, do not
	 * strip 8th bit on input,output flow control off
	 */
	buf.c_iflag &= ~(BRKINT | ICRNL | INPCK | ISTRIP | IXON);
	/* Clear size bits, parity checking off */
	buf.c_cflag &= ~(CSIZE | PARENB);
	/* set 8 bits/char */
	buf.c_cflag |= CS8;
	/* Output processing off 
	   buf.c_oflag    &= ~(OPOST); */

	buf.c_cc[VMIN] = 1; /* one byte at a time, no timer */
	buf.c_cc[VTIME] = 0;

	/* A background job gets stopped here, with nothing changed yet */
	if (tcsetattr(fd, TCSANOW, &saved_termios) < 0) {
		return -1;
	}

	/* No fatal_handler() between going raw and recording that we did */
	sigfillset(&all);
	sigprocmask(SIG_BLOCK, &all, &old);
	rc = tcsetattr(fd, TCSANOW, &buf);
	if (rc == 0) {
		tcgetattr(fd, &raw_termios);
		tty_state = RAW;
		saved_fd = fd;
	}
	sigprocmask(SIG_SETMASK, &old, NULL);
	return rc;
}

static void tty_atexit(void)
{
	if (tty_state != CBREAK && tty_state != RAW) {
		return;
	}

	if (tcsetattr(saved_fd, TCSANOW, &saved_termios) < 0) {
		return;
	}
	tty_state = RESET;
	return;
}

/* The simple ring buffer */
struct ring_buffer {
	char *buf; /* pointer to buffer memory */
	char *wptr;
	char *rptr;
	size_t size; /* the number of bytes allocated for buf */
	size_t count;
	char last; /* the last byte that was read into the buffer */
};

static void rb_init(struct ring_buffer *b, char *buf, size_t size)
{
	b->buf = b->wptr = b->rptr = buf;
	b->size = size;
	b->count = 0;
	b->last = 0;
}

static int rb_isempty(struct ring_buffer *b)
{
	return b->count == 0;
}

/* return the unused space size in the buffer */
static size_t rb_space(struct ring_buffer *b)
{
	if (b->rptr > b->wptr)
		return b->rptr - b->wptr;

	if (b->rptr < b->wptr || b->count == 0)
		return b->buf + b->size - b->wptr;

	return 0; /* should not hit this */
}

/* return the used space in the buffer */
static size_t rb_chunk_size(struct ring_buffer *b)
{
	if (b->rptr < b->wptr)
		return b->wptr - b->rptr;

	if (b->rptr > b->wptr || b->count > 0)
		return b->buf + b->size - b->rptr;

	return 0; /* should not hit this */
}

/* read from fd and write to buffer memory */
static ssize_t rb_read(struct ring_buffer *b, int fd)
{
	ssize_t n = read(fd, b->wptr, rb_space(b));
	if (n <= 0)
		return n;

	b->last = b->wptr[n - 1];
	b->wptr += n;
	b->count += n;
	if (b->buf + b->size <= b->wptr)
		b->wptr = b->buf;

	return n;
}

static ssize_t rb_write(struct ring_buffer *b, int fd)
{
	ssize_t n = write(fd, b->rptr, rb_chunk_size(b));
	if (n <= 0)
		return n;

	b->rptr += n;
	b->count -= n;
	if (b->buf + b->size <= b->rptr)
		b->rptr = b->buf;

	return n;
}

static void setfd_nonblock(int fd)
{
	int fsflags = fcntl(fd, F_GETFL);

	if (fsflags < 0) {
		fprintf(stderr, "fcntl(%d, F_GETFL): %s\n", fd,
			strerror(errno));
		exit(EX_IOERR);
	}

	if (fcntl(fd, F_SETFL, fsflags | O_NONBLOCK) < 0) {
		fprintf(stderr, "fcntl(%d, F_SETFL, ... | O_NONBLOCK): %s\n",
			fd, strerror(errno));
		exit(EX_IOERR);
	}
}

static void setfd_block(int fd)
{
	int fsflags = fcntl(fd, F_GETFL);

	if (fsflags < 0) {
		fprintf(stderr, "fcntl(%d, F_GETFL): %s\n", fd,
			strerror(errno));
		exit(EX_IOERR);
	}

	if (fcntl(fd, F_SETFL, fsflags & ~O_NONBLOCK) < 0) {
		fprintf(stderr, "fcntl(%d, F_SETFL, ... & ~O_NONBLOCK): %s\n",
			fd, strerror(errno));
		exit(EX_IOERR);
	}
}

static void setfd_atexit(void)
{
	setfd_block(STDIN_FILENO);
	setfd_block(STDOUT_FILENO);
	return;
}

static long long now_ms(void)
{
	struct timespec ts = { 0 };

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

/*
 * Tell the program on the pty that its input is over.  There is no way to
 * close one direction of a pty; the line discipline only offers the EOF
 * character, which means something in canonical mode alone and makes just
 * one read(2) return.  Hence the caller comes here every EOF_INTERVAL from
 * the moment stdin has ended and everything read from it was passed on.
 *
 * A pty that is not in canonical mode is left alone: the program has set
 * the mode that it wants, and there the character would be input like any
 * other.
 */
static void send_eof(int pty_master, int *unfinished_line)
{
	struct termios attr;
	struct pollfd slave = { .fd = -1, .events = POLLIN };
	const int flags = O_RDONLY | O_NOCTTY | O_NONBLOCK;
	const char *name;
	int i;

	/* Opened per call: held open, it would mask the master's EIO. */
#ifdef TIOCGPTPEER
	slave.fd = ioctl(pty_master, TIOCGPTPEER, flags);
#endif
	if (slave.fd < 0) {
		name = ptsname(pty_master);
		if (name)
			slave.fd = open(name, flags);
	}
	if (slave.fd < 0)
		return;

	/* Input, or an earlier EOF character, is still unread: not yet. */
	if (poll(&slave, 1, 0) != 0 || tcgetattr(slave.fd, &attr) < 0)
		goto out;

	if (!(attr.c_lflag & ICANON) || attr.c_cc[VEOF] == _POSIX_VDISABLE)
		goto out;

	if (write(pty_master, &attr.c_cc[VEOF], 1) != 1)
		goto out;

	/*
	 * After a last line without a newline, the first EOF character
	 * hands that line to the program, and has to stay until the line is
	 * read.  A program that leaves canonical mode before it reads the
	 * line finds a NUL byte after it.
	 */
	if (*unfinished_line) {
		*unfinished_line = 0;
		goto out;
	}

	/*
	 * The input now holds the EOF character and nothing else.  Unless a
	 * reader takes it shortly, discard it again: left there, it turns
	 * into a NUL byte should the program switch to non-canonical mode.
	 */
	for (i = 0; i < 5; i++) {
		usleep(200);
		if (poll(&slave, 1, 0) == 0)
			goto out;
	}
	tcflush(slave.fd, TCIFLUSH);
out:
	close(slave.fd);
}

static void sigchld_handler(int asig __attribute__((unused)))
{
}

/*
 * In the foreground the terminal mode is ours to undo.  After the terminal
 * went to another process group, only while it is still the mode we set.
 */
static int tty_mode_is_ours(void)
{
	struct termios now;
	pid_t pgrp = tcgetpgrp(saved_fd);

	if (pgrp < 0 || pgrp == getpgrp())
		return 1;

	return tcgetattr(saved_fd, &now) == 0 &&
	       now.c_iflag == raw_termios.c_iflag &&
	       now.c_oflag == raw_termios.c_oflag &&
	       now.c_cflag == raw_termios.c_cflag &&
	       now.c_lflag == raw_termios.c_lflag;
}

/* Undo what the atexit handlers would undo, then let the signal kill us */
static void fatal_handler(int sig)
{
	int fd, fsflags;

	if (tty_mode_is_ours())
		tty_atexit();

	/* open coded, setfd_block() is not async-signal-safe */
	for (fd = STDIN_FILENO; stdio_nonblock && fd <= STDOUT_FILENO; fd++) {
		fsflags = fcntl(fd, F_GETFL);
		if (fsflags >= 0)
			fcntl(fd, F_SETFL, fsflags & ~O_NONBLOCK);
	}

	/* blocked here, delivered with its default action on return */
	signal(sig, SIG_DFL);
	raise(sig);
}

static void set_fatal_handlers(void)
{
	struct sigaction act, old;
	int sig;

	/* the kernel drops unhandled signals sent to a PID namespace init */
	if (getpid() == 1)
		return;

	/*
	 * All signals are blocked in the handler, so SIGTTOU cannot stop it.
	 * No SA_RESETHAND, a second signal could kill us before it has run.
	 */
	memset(&act, 0, sizeof(act));
	act.sa_handler = fatal_handler;
	sigfillset(&act.sa_mask);

	for (sig = 1; sig <= SIGRTMAX; sig++) {
		/* the default action of these is not to terminate */
		if (sig == SIGCHLD || sig == SIGCONT || sig == SIGURG ||
		    sig == SIGWINCH || sig == SIGTSTP || sig == SIGTTIN ||
		    sig == SIGTTOU)
			continue;

		/* what was inherited as ignored (e.g. nohup) stays ignored */
		if (sigaction(sig, NULL, &old) == 0 &&
		    old.sa_handler == SIG_DFL)
			sigaction(sig, &act, NULL);
	}
}

int main(int argc, char *argv[])
{
	pid_t child_pid;
	int child_exit_status;
	struct termios tty_attr;
	struct winsize window_size;
	int pty_master;
	int pty_slave;
	int rc;

	/* for select */
	fd_set readfds;
	fd_set writefds;

	unsigned err_n_rpty = 0;
	unsigned err_n_wpty = 0;
	unsigned err_n_stdin = 0;
	unsigned err_n_stdout = 0;

	int done = 0;
	long long next_eof = 0;
	/* the input so far does not end in a newline */
	int unfinished_line = 0;

	/* the ring buffers */
	char inbuf_mem[BUFSIZE];
	char outbuf_mem[BUFSIZE];
	struct ring_buffer inbuf;
	struct ring_buffer outbuf;
	rb_init(&inbuf, inbuf_mem, sizeof(inbuf_mem));
	rb_init(&outbuf, outbuf_mem, sizeof(outbuf_mem));

	if (argc < 2) {
		printf("usage: %s PROGRAM [ARGS]...\n", argv[0]);
		exit(1);
	}

	/* We need I/O calls to fail with EINTR on SIGCHLD... */
	if (signal(SIGCHLD, sigchld_handler) == SIG_ERR) {
		perror("signal(SIGCHLD,...)");
		exit(EX_OSERR);
	}

	/* Fill a closed stdin, or the pty master would get descriptor 0. */
	if (fcntl(STDIN_FILENO, F_GETFD) < 0 &&
	    open("/dev/null", O_RDONLY) < 0) {
		perror("open(/dev/null)");
		exit(EX_OSERR);
	}

	if (isatty(STDIN_FILENO)) {
		/* get terminal parameters associated with stdin */
		if (tcgetattr(STDIN_FILENO, &tty_attr) < 0) {
			perror("tcgetattr(stdin,...)");
			exit(EX_OSERR);
		}

		/* get window size */
		if (ioctl(STDIN_FILENO, TIOCGWINSZ, &window_size) < 0) {
			perror("ioctl(stdin,...)");
			exit(1);
		}

		rc = openpty(&pty_master, &pty_slave, NULL, &tty_attr,
			     &window_size);
	} else { /* not interactive */
		rc = openpty(&pty_master, &pty_slave, NULL, NULL, NULL);
	}

	if (rc < 0) {
		perror("openpty()");
		exit(EX_OSERR);
	}

	/* select() cannot watch a descriptor that does not fit in an fd_set. */
	if (pty_master >= FD_SETSIZE) {
		fprintf(stderr, "pty master fd %d is too large for select()\n",
			pty_master);
		exit(EX_OSERR);
	}

	/*
	 * Before there is a child, and so before any input is passed on:
	 * what is waiting on the standard input would be echoed to the
	 * standard output if the child were to turn echo off itself.
	 */
	if (tcgetattr(pty_slave, &tty_attr) < 0) {
		perror("tcgetattr(pty_slave,...)");
		exit(EX_OSERR);
	}
	/* Turn off echo */
	tty_attr.c_lflag &= ~(ECHO | ECHOE | ECHOK | ECHONL);
	/* Also turn of NL to CR?LF on output */
	tty_attr.c_oflag &= ~(ONLCR);
	if (tcsetattr(pty_slave, TCSANOW, &tty_attr) < 0) {
		perror("tcsetattr(pty_slave,...)");
		exit(EX_OSERR);
	}

	child_pid = fork();
	if (child_pid < 0) {
		perror("fork()");
		exit(EX_OSERR);
	}
	if (child_pid == 0) { /* in the child */
		close(pty_master);
		if (login_tty(pty_slave)) {
			perror("login_tty()");
			exit(EXIT_FAILURE);
		}

		if (execvp(argv[1], argv + 1)) {
			perror("execvp()");
			exit(EXIT_FAILURE);
		}
	}
	close(pty_slave);

	set_fatal_handlers();

	/* Raw mode first, a job stopped by SIGTTOU leaves stdio blocking. */
	if (isatty(STDIN_FILENO)) {
		if (tty_semi_raw(STDIN_FILENO) < 0) {
			perror("tty_semi_raw(stdin)");
		}
		if (atexit(tty_atexit) < 0) {
			perror("atexit()");
		}
	}

	/* Non blocking mode for all file descriptors. */
	setfd_nonblock(pty_master);
	stdio_nonblock = 1;
	/*
	 * But not for a terminal that the standard output is not: what
	 * comes after us in a pipe may write to that terminal, and would get
	 * EAGAIN there.  It is read only when select() has something for us.
	 */
	if (!isatty(STDIN_FILENO) || isatty(STDOUT_FILENO))
		setfd_nonblock(STDIN_FILENO);
	setfd_nonblock(STDOUT_FILENO);
	if (atexit(setfd_atexit) < 0) {
		perror("atexit()");
		exit(EXIT_FAILURE);
	}

	do {
		/* Accept events only on fds, that we can handle now. */
		int do_select = 0;
		struct timeval eof_timer, *timeout = NULL;
		FD_ZERO(&readfds);
		FD_ZERO(&writefds);

		if (rb_space(&outbuf) > 0 && err_n_rpty < MAXRETR) {
			FD_SET(pty_master, &readfds);
			do_select = 1;
		}

		if (!rb_isempty(&inbuf) && err_n_wpty < MAXRETR) {
			FD_SET(pty_master, &writefds);
			do_select = 1;
		}

		if (rb_space(&inbuf) > 0 && err_n_stdin < MAXRETR) {
			FD_SET(STDIN_FILENO, &readfds);
			do_select = 1;
		}

		if (!rb_isempty(&outbuf) && err_n_stdout < MAXRETR) {
			FD_SET(STDOUT_FILENO, &writefds);
			do_select = 1;
		}

		/* stdin is over and fully relayed: let the program know. */
		if (!done && err_n_stdin >= MAXRETR && rb_isempty(&inbuf) &&
		    err_n_rpty < MAXRETR && err_n_wpty < MAXRETR) {
			long long now = now_ms();

			if (now >= next_eof) {
				/* First let the child set up the pty. */
				if (next_eof)
					send_eof(pty_master, &unfinished_line);
				next_eof = now + EOF_INTERVAL;
			}
			eof_timer.tv_sec = 0;
			eof_timer.tv_usec = (next_eof - now) * 1000;
			timeout = &eof_timer;
			do_select = 1;
		}

		if (!do_select) {
#ifdef DEBUG
			fprintf(stderr,
				"No I/O job for us, calling waitpid()...\n");
#endif
			while (waitpid(child_pid, &child_exit_status, 0) < 0) {
				/* nothing */
			}
			break;
		}

		errno = 0;
		int select_rc = select(pty_master + 1, &readfds, &writefds,
				       NULL, timeout);
		if (select_rc < 0 && errno != EINTR) {
			perror("select()");
			exit(EX_IOERR);
		}
		if (select_rc < 0) {
			/* interrupted: nothing is known to be ready */
			FD_ZERO(&readfds);
			FD_ZERO(&writefds);
		}
#ifdef DEBUG
		fprintf(stderr, "select() returned %d\n", select_rc);
#endif

		if (FD_ISSET(STDOUT_FILENO, &writefds)) {
#ifdef DEBUG
			fprintf(stderr, "stdout can be written\n");
#endif
			ssize_t n = rb_write(&outbuf, STDOUT_FILENO);
			if (n == 0 ||
			    (n < 0 && errno != EINTR && errno != EAGAIN))
				err_n_stdout++;
#ifdef DEBUG
			if (n >= 0)
				fprintf(stderr,
					"%d bytes written into stdout\n", n);
			else
				perror("write(stdout,...)");
#endif
		}

		if (FD_ISSET(pty_master, &writefds)) {
#ifdef DEBUG
			fprintf(stderr, "pty_master can be written\n");
#endif
			ssize_t n = rb_write(&inbuf, pty_master);
			if (n == 0 ||
			    (n < 0 && errno != EINTR && errno != EAGAIN))
				err_n_wpty++;
#ifdef DEBUG
			if (n >= 0)
				fprintf(stderr,
					"%d bytes written into pty_master\n",
					n);
			else
				perror("write(pty_master,...)");
#endif
		}

		if (FD_ISSET(STDIN_FILENO, &readfds)) {
#ifdef DEBUG
			fprintf(stderr, "stdin can be read\n");
#endif
			ssize_t n = rb_read(&inbuf, STDIN_FILENO);
			if (n == 0 ||
			    (n < 0 && errno != EINTR && errno != EAGAIN))
				err_n_stdin++;
			if (n > 0)
				unfinished_line = inbuf.last != '\n';
#ifdef DEBUG
			if (n >= 0)
				fprintf(stderr, "%d bytes read from stdin\n",
					n);
			else
				perror("read(stdin,...)");
#endif
		}

		if (FD_ISSET(pty_master, &readfds)) {
#ifdef DEBUG
			fprintf(stderr, "pty_master can be read\n");
#endif
			ssize_t n = rb_read(&outbuf, pty_master);
			if (n == 0 ||
			    (n < 0 && errno != EINTR && errno != EAGAIN))
				err_n_rpty++;
#ifdef DEBUG
			if (n >= 0)
				fprintf(stderr,
					"%d bytes read from pty_master\n", n);
			else
				perror("read(pty_master,...)");
#endif
		}

		if (!done &&
		    waitpid(child_pid, &child_exit_status, WNOHANG) > 0)
			done = 1;

	} while (!done || !(rb_isempty(&inbuf) || err_n_wpty >= MAXRETR) ||
		 !(rb_isempty(&outbuf) || err_n_stdout >= MAXRETR));

#ifdef DEBUG
	fprintf(stderr, "inbuf: %u bytes left, outbuf: %u bytes left\n",
		inbuf.count, outbuf.count);
	fprintf(stderr,
		"err_n_rpty=%u, err_n_wpty=%u, err_n_stdin=%u, err_n_stdout=%u\n",
		err_n_rpty, err_n_wpty, err_n_stdin, err_n_stdout);
#endif

	if (WIFEXITED(child_exit_status))
		exit(WEXITSTATUS(child_exit_status));
	else if (WIFSIGNALED(child_exit_status))
		exit(128 + WTERMSIG(child_exit_status));

	exit(EXIT_FAILURE);
}

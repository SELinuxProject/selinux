/*
 * relabel_tty() has to set the label of the terminal that stdin is, and has
 * to keep its hands off /dev/tty and ptmx, which only give access to one.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <sys/stat.h>

/* When set, a pty claims to be this device, one that only root may open. */
static dev_t posing_as;

static int test_fstat(int fd, struct stat *buf)
{
	int ret = fstat(fd, buf);

	if (posing_as)
		buf->st_rdev = posing_as;
	return ret;
}

int newrole_main(int argc, char *argv[]);

#undef fstat
#define fstat test_fstat
#define fgetfilecon_raw test_fgetfilecon_raw
#define fsetfilecon_raw test_fsetfilecon_raw
#define security_compute_relabel_raw test_compute_relabel_raw
#define selinux_trans_to_raw_context test_trans_to_raw_context
#define string_to_security_class test_string_to_security_class
#define main newrole_main
#include "../newrole.c"
#undef main

#include <sys/sysmacros.h>

#define UNUSED __attribute__((unused))

/* Device number of the node that got a new label, 0 while none did. */
static dev_t relabeled;

static int copy_context(const char *from, char **to)
{
	*to = strdup(from);
	assert(*to);
	return 0;
}

int fgetfilecon_raw(int fd UNUSED, char **con)
{
	return copy_context("u:object_r:old_t:s0", con);
}

int fsetfilecon_raw(int fd, const char *con UNUSED)
{
	struct stat buf;

	assert(fstat(fd, &buf) == 0);
	relabeled = buf.st_rdev;
	return 0;
}

int security_compute_relabel_raw(const char *scon UNUSED,
				 const char *tcon UNUSED,
				 security_class_t tclass UNUSED, char **newcon)
{
	return copy_context("u:object_r:new_t:s0", newcon);
}

int selinux_trans_to_raw_context(const char *trans, char **rawp)
{
	return copy_context(trans, rawp);
}

/* The class is looked up in the loaded policy: there may be none here. */
security_class_t string_to_security_class(const char *name UNUSED)
{
	return 7;
}

/* True if newrole would carry on and start the shell with tty on stdin. */
static bool relabel(int tty, int enforcing)
{
	char *old_con = NULL, *new_con = NULL;
	int fd;

	relabeled = 0;
	assert(dup2(tty, STDIN_FILENO) == STDIN_FILENO);
	fd = relabel_tty("tty", "u:r:d:s0", &old_con, &new_con, enforcing);
	if (fd < 0)
		return false;

	/* restore_tty_label() acts on new_con: set only if a label was */
	assert(!new_con == !relabeled);
	freecon(old_con);
	freecon(new_con);
	close(fd);
	return true;
}

static void test_terminal(int tty)
{
	struct stat buf;

	assert(fstat(tty, &buf) == 0);
	assert(relabel(tty, 1) && relabeled == buf.st_rdev);
	assert(relabel(tty, 0) && relabeled == buf.st_rdev);
}

static void test_shared_node(int tty)
{
	assert(!relabel(tty, 1) && !relabeled);
	assert(relabel(tty, 0) && !relabeled);
}

int main(void)
{
	int status, master, slave, devtty;
	pid_t pid;

	/* setsid() is refused to a process group leader, so use a child. */
	pid = fork();
	assert(pid >= 0);
	if (pid) {
		assert(waitpid(pid, &status, 0) == pid);
		return !WIFEXITED(status) || WEXITSTATUS(status);
	}
	assert(setsid() >= 0);

	master = posix_openpt(O_RDWR | O_NOCTTY);
	if (master < 0 || grantpt(master) || unlockpt(master) ||
	    (slave = open(ptsname(master), O_RDWR)) < 0 ||
	    (devtty = open("/dev/tty", O_RDWR)) < 0 ||
	    access("/proc/self/fd/", X_OK)) {
		perror("SKIP: relabel_tty needs a pty, /dev/tty and /proc");
		return 0;
	}

	test_terminal(slave);
	test_shared_node(devtty);
	test_shared_node(master);

	/* Logins happen on /dev/console and /dev/tty0: still relabeled. */
	posing_as = makedev(5, 1);
	test_terminal(slave);
	posing_as = makedev(4, 0);
	test_terminal(slave);

	puts("PASS: relabel_tty");
	return 0;
}

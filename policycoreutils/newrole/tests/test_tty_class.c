/*
 * Check that newrole does not ask for the new label of the terminal when it
 * could not look up the class of the terminal.
 *
 * string_to_security_class() returns 0 when the lookup fails, for instance
 * because no more files can be opened. No type_change rule is for a class 0,
 * and the answer to the question is a label with the type that the terminal
 * already has: newrole went on with the old type on the terminal, in
 * enforcing mode as well, and without a word.
 *
 * newrole.c is compiled into the test, with the calls to libselinux
 * replaced, so that neither SELinux nor a privilege is needed.
 */
#define _GNU_SOURCE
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

#define CONTEXT "staff_u:sysadm_r:sysadm_t:s0"
#define OLD "staff_u:object_r:user_devpts_t:s0"
#define NEW "staff_u:object_r:sysadm_devpts_t:s0"
#define CHR_FILE 7

static security_class_t class;
static int asked, set;
static char label[128];

security_class_t test_string_to_security_class(const char *name)
{
	if (strcmp(name, "chr_file"))
		exit(2);
	if (!class)
		errno = EMFILE;
	return class;
}

int test_fgetfilecon_raw(int fd __attribute__((unused)), char **con)
{
	*con = strdup(label);
	return *con ? (int)strlen(label) : -1;
}

int test_fsetfilecon_raw(int fd __attribute__((unused)), const char *con)
{
	set++;
	snprintf(label, sizeof(label), "%s", con);
	return 0;
}

int test_trans_to_raw_context(const char *trans, char **rawp)
{
	*rawp = strdup(trans);
	return *rawp ? 0 : -1;
}

/* As the kernel does: the type only changes for the class of the terminal. */
int test_compute_relabel_raw(const char *scon __attribute__((unused)),
			     const char *tcon, security_class_t tclass,
			     char **newcon)
{
	asked++;
	*newcon = strdup(tclass == CHR_FILE ? NEW : tcon);
	return *newcon ? 0 : -1;
}

static int failures;

static void check(const char *what, int ok)
{
	printf("%s: %s\n", ok ? "ok" : "FAIL", what);
	if (!ok)
		failures++;
}

/* Run relabel_tty() for a terminal that has the old label. */
static int relabel(security_class_t tclass, int enforcing, char **old,
		   char **new)
{
	class = tclass;
	asked = set = 0;
	*old = *new = NULL;
	snprintf(label, sizeof(label), "%s", OLD);
	return relabel_tty("the terminal", CONTEXT, old, new, enforcing);
}

int main(void)
{
	char *old, *new;
	int fd, master;

	/* relabel_tty() wants the terminal on standard input */
	master = posix_openpt(O_RDWR | O_NOCTTY);
	if (master < 0 || grantpt(master) < 0 || unlockpt(master) < 0) {
		perror("posix_openpt");
		return 1;
	}
	fd = open(ptsname(master), O_RDWR | O_NOCTTY);
	if (fd < 0 || dup2(fd, STDIN_FILENO) < 0) {
		perror(ptsname(master));
		return 1;
	}
	close(fd);
	/* the messages of newrole are not looked at */
	if (!freopen("/dev/null", "w", stderr))
		return 1;

	for (int enforcing = 0; enforcing < 2; enforcing++) {
		fd = relabel(CHR_FILE, enforcing, &old, &new);
		check(enforcing ? "the terminal is relabeled, enforcing" :
				  "the terminal is relabeled, permissive",
		      fd >= 0 && asked == 1 && set == 1 &&
			      !strcmp(label, NEW) && old && !strcmp(old, OLD) &&
			      new && !strcmp(new, NEW));
		if (fd >= 0)
			close(fd);
		freecon(old);
		freecon(new);
	}

	fd = relabel(0, 1, &old, &new);
	check("without the class, newrole fails in enforcing mode",
	      fd < 0 && !asked && !set && !strcmp(label, OLD));
	if (fd >= 0) {
		close(fd);
		freecon(old);
		freecon(new);
	}

	fd = relabel(0, 0, &old, &new);
	check("without the class, the terminal is left alone in permissive mode",
	      fd >= 0 && !asked && !set && !strcmp(label, OLD) && old &&
		      !strcmp(old, OLD) && !new);
	if (fd >= 0)
		close(fd);
	freecon(old);
	freecon(new);

	close(master);
	return failures ? 1 : 0;
}

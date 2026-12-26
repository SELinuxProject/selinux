/*
 * Regression test for restorecond started by a user without -u.
 *
 * Such an instance asks the D-Bus service to start and, when that fails,
 * serves the user session itself. It must then expand "~" in
 * restorecond_user.conf as "restorecond -u" does, to the home directory of
 * its own user, and not to the home directories of all logged in users as the
 * system daemon does.
 *
 * main() of restorecond.c and the watch list of watch.c are the real ones.
 * The D-Bus service, utmp, the password database and libselinux are replaced
 * by the stand-ins below, so that the test needs neither SELinux nor a
 * particular user to run.
 */

#define _GNU_SOURCE
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* main() of restorecond, under a name that leaves room for the one below */
int restorecond_main(int argc, char **argv);
#define main restorecond_main
#include "../restorecond.c"
#undef main

#define TEST_UID 1000

static char tmpdir[] = "/tmp/restorecond-test-XXXXXX";
static char own_home[64];
static char own_file[64];
static char other_home[64];
static char other_file[64];
static char conf_path[64];

static int start_result;
static int start_calls;
static int server_calls;
static int own_relabels;
static int other_relabels;
static int failures;

/* The caller is an ordinary user whose home directory is own_home. */
uid_t __wrap_getuid(void);
struct passwd *__wrap_getpwuid(uid_t uid);

uid_t __wrap_getuid(void)
{
	return TEST_UID;
}

struct passwd *__wrap_getpwuid(uid_t uid)
{
	static struct passwd pw;

	if (uid != TEST_UID)
		return NULL;
	pw.pw_dir = own_home;
	return &pw;
}

/* libselinux: SELinux is enabled, and a relabel is only counted. */
int is_selinux_enabled(void)
{
	return 1;
}

void selabel_close(struct selabel_handle *rec __attribute__((unused)))
{
}

int selinux_restorecon(const char *pathname,
		       unsigned int flags __attribute__((unused)))
{
	if (strcmp(pathname, own_file) == 0)
		own_relabels++;
	else
		other_relabels++;
	return 0;
}

/* restore.c: no file contexts to load. */
void restore_init(struct restore_opts *opts __attribute__((unused)))
{
}

void restore_refresh(struct restore_opts *opts __attribute__((unused)))
{
}

/* user.c: the D-Bus service starts or not, as the test case says ... */
int start(void)
{
	start_calls++;
	return start_result;
}

/* ... and the user session server only reads its watch list. */
int server(int fd, const char *path __attribute__((unused)))
{
	server_calls++;
	read_config(fd, conf_path);
	return 0;
}

/* utmpwatcher.c: one other user is logged in. */
int utmpwatcher_handle(int inotify_fd __attribute__((unused)),
		       int wd __attribute__((unused)))
{
	return -1;
}

void utmpwatcher_add(int inotify_fd, const char *path)
{
	char *other = NULL;

	if (asprintf(&other, "%s%s", other_home, path) < 0)
		exitApp("asprintf");
	watch_list_add(inotify_fd, other);
	free(other);
}

void utmpwatcher_free(void)
{
}

static void create(const char *path, const char *content)
{
	FILE *file = fopen(path, "w");

	if (!file || fputs(content, file) < 0 || fclose(file) != 0)
		exitApp(path);
}

static void set_up(void)
{
	if (!mkdtemp(tmpdir))
		exitApp(tmpdir);
	snprintf(own_home, sizeof(own_home), "%s/own", tmpdir);
	snprintf(own_file, sizeof(own_file), "%s/own/file", tmpdir);
	snprintf(other_home, sizeof(other_home), "%s/other", tmpdir);
	snprintf(other_file, sizeof(other_file), "%s/other/file", tmpdir);
	snprintf(conf_path, sizeof(conf_path), "%s/conf", tmpdir);
	if (mkdir(own_home, 0700) < 0)
		exitApp(own_home);
	if (mkdir(other_home, 0700) < 0)
		exitApp(other_home);
	create(own_file, "");
	create(other_file, "");
	create(conf_path, "~/*\n");
}

static void tear_down(void)
{
	unlink(conf_path);
	unlink(other_file);
	unlink(own_file);
	rmdir(other_home);
	rmdir(own_home);
	rmdir(tmpdir);
}

static void run_restorecond(int user_option, int dbus_service_starts)
{
	static char arg0[] = "restorecond";
	static char arg_u[] = "-u";
	char *argv[] = { arg0, user_option ? arg_u : NULL, NULL };

	start_result = dbus_service_starts ? 0 : 1;
	start_calls = 0;
	server_calls = 0;
	own_relabels = 0;
	other_relabels = 0;
	run_as_user = 0;
	optind = 1;

	if (restorecond_main(user_option ? 2 : 1, argv) != 0)
		failures++;

	/* what a restorecond process leaves to its exit */
	watch_list_free(master_fd);
	close(master_fd);
	free((void *)homedir);
	homedir = NULL;
}

static void expect(const char *what, int value, int expected)
{
	if (value == expected)
		return;
	fprintf(stderr, "FAIL: %s: %d, expected %d\n", what, value, expected);
	failures++;
}

int main(void)
{
	set_up();

	/* restorecond -u: serves the session, watches its own home only. */
	run_restorecond(1, 0);
	expect("-u: start() calls", start_calls, 0);
	expect("-u: server() calls", server_calls, 1);
	expect("-u: relabels in own home", own_relabels, 1);
	expect("-u: relabels in other home", other_relabels, 0);

	/* restorecond: the D-Bus service takes over, nothing left to do. */
	run_restorecond(0, 1);
	expect("service: start() calls", start_calls, 1);
	expect("service: server() calls", server_calls, 0);
	expect("service: relabels in own home", own_relabels, 0);
	expect("service: relabels in other home", other_relabels, 0);

	/* restorecond: no D-Bus service, falls back to what -u does. */
	run_restorecond(0, 0);
	expect("fallback: start() calls", start_calls, 1);
	expect("fallback: server() calls", server_calls, 1);
	expect("fallback: relabels in own home", own_relabels, 1);
	expect("fallback: relabels in other home", other_relabels, 0);

	tear_down();

	if (failures) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	printf("test-user-fallback: ok\n");
	return 0;
}

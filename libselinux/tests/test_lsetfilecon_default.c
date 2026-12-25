/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <selinux/selinux.h>

#define ETC_T "system_u:object_r:etc_t:s0"
#define SHADOW_T "system_u:object_r:shadow_t:s0"
#define HOME_T "system_u:object_r:user_home_t:s0"

static char root[PATH_MAX];
static char labeled_path[PATH_MAX];
static char labeled_context[128];
static unsigned int label_calls;
static unsigned int cases;

int __wrap_lsetfilecon_raw(const char *path, const char *context);

/* Record the request instead of changing security.selinux. */
int __wrap_lsetfilecon_raw(const char *path, const char *context)
{
	assert(strlen(path) < sizeof(labeled_path));
	assert(strlen(context) < sizeof(labeled_context));
	strcpy(labeled_path, path);
	strcpy(labeled_context, context);
	label_calls++;
	return 0;
}

/* Accept the contexts as written, whether or not SELinux is enabled. */
static int keep_context(const char *path, unsigned lineno, char **context)
{
	(void)path;
	(void)lineno;
	(void)context;
	return 0;
}

static const char *in_root(char *buf, const char *name)
{
	assert(snprintf(buf, PATH_MAX, "%s%s", root, name) < PATH_MAX);
	return buf;
}

static void put_dir(const char *name)
{
	char path[PATH_MAX];

	assert(mkdir(in_root(path, name), 0700) == 0);
}

static void put_file(const char *name)
{
	char path[PATH_MAX];
	FILE *fp = fopen(in_root(path, name), "we");

	assert(fp);
	assert(fclose(fp) == 0);
}

static void put_link(const char *name, const char *target)
{
	char path[PATH_MAX];

	assert(symlink(target, in_root(path, name)) == 0);
}

static void put_contexts(const char *name)
{
	char path[PATH_MAX];
	FILE *fp = fopen(in_root(path, name), "we");

	assert(fp);
	assert(fprintf(fp, "%s/etc(/.*)?\t" ETC_T "\n", root) > 0);
	assert(fprintf(fp, "%s/etc/shadow\t--\t" SHADOW_T "\n", root) > 0);
	assert(fprintf(fp, "%s/home/[^/]+/.+\t" HOME_T "\n", root) > 0);
	assert(fclose(fp) == 0);
	set_matchpathcon_canoncon(keep_context);
	assert(matchpathcon_init(path) == 0);
}

/*
 * Label NAME and expect the file TARGET to be given CONTEXT, or nothing to
 * be labeled when CONTEXT is NULL.  TARGET is below the test root, and so
 * is NAME unless RELATIVE is set.
 */
static void check(int relative, const char *name, const char *target,
		  const char *context)
{
	char path[PATH_MAX], expected[PATH_MAX];

	if (!relative)
		name = in_root(path, name);
	in_root(expected, target);
	label_calls = 0;
	assert(selinux_lsetfilecon_default(name) == 0);
	if (context) {
		assert(label_calls == 1);
		assert(!strcmp(labeled_path, expected));
		assert(!strcmp(labeled_context, context));
	} else {
		assert(label_calls == 0);
	}
	cases++;
}

static void remove_all(const char *const *names, size_t count)
{
	char path[PATH_MAX];

	while (count--)
		assert(remove(in_root(path, names[count])) == 0);
}

int main(void)
{
	char tmp[] = "/tmp/selinux-lsetfilecon-default-XXXXXX";
	char path[PATH_MAX];
	const char *const names[] = {
		"",
		"/etc",
		"/etc/shadow",
		"/etc/link",
		"/home",
		"/home/user",
		"/home/user/file",
		"/home/user/link",
		"/home/user/project",
		"/file_contexts",
	};

	assert(mkdtemp(tmp));
	assert(realpath(tmp, root));
	put_dir("/etc");
	put_file("/etc/shadow");
	put_link("/etc/link", "shadow");
	put_dir("/home");
	put_dir("/home/user");
	put_file("/home/user/file");
	put_link("/home/user/link", "../../etc/shadow");
	put_link("/home/user/project", "../../etc");
	put_contexts("/file_contexts");

	/* Canonical names are looked up and labeled as given. */
	check(0, "/etc/shadow", "/etc/shadow", SHADOW_T);
	check(0, "/home/user/file", "/home/user/file", HOME_T);

	/*
	 * A symlinked directory must not lend the context of its own
	 * location to the files that are reached through it.
	 */
	check(0, "/home/user/project/shadow", "/etc/shadow", SHADOW_T);
	check(0, "/home/user/project/", "/etc", ETC_T);
	check(0, "/home/user/../../etc/shadow", "/etc/shadow", SHADOW_T);

	/* A final symlink is labeled itself, at its canonical location. */
	check(0, "/home/user/project", "/home/user/project", HOME_T);
	check(0, "/home/user/link", "/home/user/link", HOME_T);
	check(0, "/home/user/project/link", "/etc/link", ETC_T);

	/* Relative names get the context of the file they name. */
	assert(chdir(in_root(path, "/etc")) == 0);
	check(1, "shadow", "/etc/shadow", SHADOW_T);
	check(1, "link", "/etc/link", ETC_T);
	check(1, "../home/user/project/shadow", "/etc/shadow", SHADOW_T);
	assert(chdir("/") == 0);

	/* A file without a configured context keeps the one it has. */
	check(0, "/home/user", "/home/user", NULL);

	/* A missing file is an error. */
	label_calls = 0;
	errno = 0;
	in_root(path, "/etc/missing");
	assert(selinux_lsetfilecon_default(path) == -1);
	assert(errno == ENOENT && label_calls == 0);
	cases++;

	matchpathcon_fini();
	remove_all(names, sizeof(names) / sizeof(names[0]));
	printf("PASS %u lsetfilecon-default cases\n", cases);
	return 0;
}

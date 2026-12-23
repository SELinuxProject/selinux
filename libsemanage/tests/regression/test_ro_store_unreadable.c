/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <ftw.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <semanage/semanage.h>

static char root[] = "/tmp/semanage-ro-unreadable-XXXXXX";

#define MODULES "/targeted/active/modules"
#define MODULE MODULES "/100/mod"

/* Prefix @path with the temporary root of this test. */
static const char *in_root(const char *path)
{
	static char buf[2][PATH_MAX];
	static int n;

	n = !n;
	assert(snprintf(buf[n], sizeof(buf[n]), "%s%s", root, path) <
	       (int)sizeof(buf[n]));
	return buf[n];
}

static void make_dirs(const char *path)
{
	char buf[PATH_MAX], *p;

	strcpy(buf, in_root(path));
	for (p = buf + strlen(root) + 1; (p = strchr(p, '/')); p++) {
		*p = '\0';
		assert(mkdir(buf, 0700) == 0 || access(buf, F_OK) == 0);
		*p = '/';
	}
	assert(mkdir(buf, 0700) == 0 || access(buf, F_OK) == 0);
}

static void write_file(const char *path, const char *text)
{
	FILE *fp = fopen(in_root(path), "w");

	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

static void move(const char *from, const char *to)
{
	assert(rename(in_root(from), in_root(to)) == 0);
}

static void remove_path(const char *path)
{
	assert(remove(in_root(path)) == 0);
}

/* 1 when the module list has mod, 0 when not, -1 when listing fails. */
static int listed(semanage_handle_t *sh)
{
	semanage_module_info_t *modinfos = NULL, *modinfo;
	const char *modname;
	int i, n = 0, found = 0;

	if (semanage_module_list_all(sh, &modinfos, &n) != 0)
		return -1;
	for (i = 0; i < n; i++) {
		modinfo = semanage_module_list_nth(modinfos, i);
		assert(!semanage_module_info_get_name(sh, modinfo, &modname));
		if (!strcmp(modname, "mod"))
			found = 1;
		semanage_module_info_destroy(sh, modinfo);
	}
	free(modinfos);
	return found;
}

/* States of the module in /second in which nobody can tell whether it is
 * still there: none of them is a module that was withdrawn. */
static void check_damaged(semanage_handle_t *sh)
{
	if (geteuid() != 0) {
		assert(chmod(in_root("/second" MODULE), 0) == 0);
		assert(listed(sh) == -1);
		assert(chmod(in_root("/second" MODULE), 0700) == 0);
	}

	/* the language file is gone, the source is not */
	move("/second" MODULE "/lang_ext", "/saved");
	assert(listed(sh) == -1);
	move("/saved", "/second" MODULE "/lang_ext");

	/* a link that leads nowhere, a link to itself, a file */
	move("/second" MODULE, "/saved");
	assert(symlink("gone", in_root("/second" MODULE)) == 0);
	assert(listed(sh) == -1);
	remove_path("/second" MODULE);
	assert(symlink("mod", in_root("/second" MODULE)) == 0);
	assert(listed(sh) == -1);
	remove_path("/second" MODULE);
	write_file("/second" MODULE, "");
	assert(listed(sh) == -1);
	remove_path("/second" MODULE);
	move("/saved", "/second" MODULE);

	assert(listed(sh) == 1);
}

static int remove_entry(const char *path,
			__attribute__((unused)) const struct stat *sb,
			__attribute__((unused)) int type,
			__attribute__((unused)) struct FTW *ftw)
{
	return remove(path);
}

int main(void)
{
	semanage_handle_t *sh;

	assert(mkdtemp(root));
	make_dirs("/etc/selinux");
	write_file("/etc/selinux/semanage.conf",
		   "ro-store-root = /first:/second\n");
	make_dirs("/writable" MODULES);
	make_dirs("/first" MODULES);

	/* mod is an HLL module of /second. */
	make_dirs("/second" MODULE);
	write_file("/second" MODULE "/hll", "source");
	write_file("/second" MODULE "/lang_ext", "pp");

	assert(semanage_set_root(root) == 0);
	sh = semanage_handle_create();
	assert(sh);
	semanage_msg_set_callback(sh, NULL, NULL);
	semanage_set_store_root(sh, "/writable");
	semanage_select_store(sh, "targeted", SEMANAGE_CON_DIRECT);
	assert(semanage_connect(sh) >= 0);

	/* Nothing has compiled it yet. */
	check_damaged(sh);

	/* A rebuild has left its CIL in the writable store. */
	make_dirs("/writable" MODULE);
	write_file("/writable" MODULE "/cil", "cache");
	check_damaged(sh);

	/* So has a commit on /first. */
	make_dirs("/first" MODULE);
	write_file("/first" MODULE "/cil", "cache");
	check_damaged(sh);

	/* Only a module that no root has any more is left out. */
	move("/second" MODULE, "/saved");
	assert(listed(sh) == 0);
	move("/saved", "/second" MODULE);
	assert(listed(sh) == 1);

	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("Unreadable module of a read-only store root: passed.\n");
	return 0;
}

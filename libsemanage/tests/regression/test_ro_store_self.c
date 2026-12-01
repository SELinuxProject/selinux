/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <ftw.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <semanage/semanage.h>
#include "semanage_store.h"

static char root[] = "/tmp/semanage-ro-store-XXXXXX";

/* @path below the test root. */
static const char *in_root(const char *path)
{
	static char buf[PATH_MAX];

	assert(snprintf(buf, sizeof(buf), "%s%s", root, path) <
	       (int)sizeof(buf));
	return buf;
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
	assert(mkdir(buf, 0700) == 0);
}

static void write_file(const char *path, const char *text)
{
	FILE *fp = fopen(in_root(path), "w");

	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

/* An installed CIL module at priority 100 in the ACTIVE tree of a store. */
static void make_module(const char *store_root, const char *name)
{
	char path[PATH_MAX];
	int len;

	len = snprintf(path, sizeof(path), "%s/targeted/active/modules/100/%s",
		       store_root, name);
	assert(len > 0 && len < (int)sizeof(path) - 16);
	make_dirs(path);
	strcpy(path + len, "/cil");
	write_file(path, "");
	strcpy(path + len, "/lang_ext");
	write_file(path, "cil");
}

static bool is_listed(semanage_handle_t *sh, const char *name)
{
	semanage_module_info_t *modinfos = NULL, *modinfo;
	const char *modname;
	bool found = false;
	int i, n = 0;

	assert(semanage_module_list_all(sh, &modinfos, &n) == 0);
	for (i = 0; i < n; i++) {
		modinfo = semanage_module_list_nth(modinfos, i);
		assert(!semanage_module_info_get_name(sh, modinfo, &modname));
		if (!strcmp(modname, name))
			found = true;
		semanage_module_info_destroy(sh, modinfo);
	}
	free(modinfos);
	return found;
}

static int remove_entry(const char *path,
			__attribute__((unused)) const struct stat *sb,
			__attribute__((unused)) int type,
			__attribute__((unused)) struct FTW *ftw)
{
	return remove(path);
}

static void check_new_store(int create_on_connect)
{
	const char *borrowed = NULL, *vendor = NULL;
	semanage_handle_t *sh;

	assert(mkdtemp(root));
	make_dirs("/etc/selinux");
	write_file("/etc/selinux/semanage.conf",
		   "ro-store-root = /alias:/first:/writable/:/second:/alias\n");
	make_module("/first", "first");
	make_module("/second", "second");
	assert(symlink("writable", in_root("/alias")) == 0);

	assert(semanage_set_root(root) == 0);
	sh = semanage_handle_create();
	assert(sh);
	semanage_set_store_root(sh, "/writable");
	semanage_select_store(sh, "targeted", SEMANAGE_CON_DIRECT);
	semanage_set_create_store(sh, create_on_connect);
	assert(semanage_set_default_priority(sh, 100) == 0);
	assert(semanage_connect(sh) >= 0);
	if (!create_on_connect) {
		assert(semanage_ro_root_count() == 5);
		borrowed = semanage_ro_active_path(0, SEMANAGE_MODULES);
		vendor = semanage_ro_active_path(1, SEMANAGE_MODULES);
	} else {
		assert(semanage_ro_root_count() == 2);
	}
	assert(semanage_begin_transaction(sh) >= 0);
	assert(semanage_ro_root_count() == 2);
	assert(!strcmp(semanage_ro_active_path(0, SEMANAGE_MODULES),
		       in_root("/first/targeted/active/modules")));
	assert(!strcmp(semanage_ro_active_path(1, SEMANAGE_MODULES),
		       in_root("/second/targeted/active/modules")));
	if (borrowed) {
		assert(!strcmp(borrowed,
			       in_root("/alias/targeted/active/modules")));
		assert(vendor == semanage_ro_active_path(0, SEMANAGE_MODULES));
	}
	assert(is_listed(sh, "first") && is_listed(sh, "second"));
	/* A module present only in the old active tree must not be listed
	 * after the transaction has taken its copy. */
	make_module("/writable", "local");
	assert(!is_listed(sh, "local"));
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
}

int main(void)
{
	semanage_handle_t *sh;

	/* Store paths are initialized once per process. */
	for (int create = 0; create <= 1; create++) {
		int status;
		pid_t pid = fork();
		assert(pid >= 0);
		if (!pid) {
			check_new_store(create);
			_exit(0);
		}
		assert(waitpid(pid, &status, 0) == pid);
		assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	}

	assert(mkdtemp(root));
	make_dirs("/etc/selinux");
	/*
	 * The writable store root under three names (as is, with a trailing
	 * slash, through a symbolic link), then a real read-only root.
	 */
	write_file("/etc/selinux/semanage.conf",
		   "ro-store-root = /writable:/writable/:/alias:/vendor\n");
	make_module("/writable", "local");
	make_module("/vendor", "vendor");
	assert(symlink("writable", in_root("/alias")) == 0);

	assert(semanage_set_root(root) == 0);
	sh = semanage_handle_create();
	assert(sh);
	semanage_set_store_root(sh, "/writable");
	semanage_select_store(sh, "targeted", SEMANAGE_CON_DIRECT);
	assert(semanage_set_default_priority(sh, 100) == 0);
	assert(semanage_connect(sh) >= 0);

	/* The writable store is not a fallback for itself. */
	assert(semanage_ro_root_count() == 1);
	assert(!strcmp(semanage_ro_active_path(0, SEMANAGE_MODULES),
		       in_root("/vendor/targeted/active/modules")));

	/*
	 * So a module removed in a transaction is gone from it and does not
	 * show through from the ACTIVE tree the sandbox is about to replace.
	 */
	assert(semanage_begin_transaction(sh) >= 0);
	assert(is_listed(sh, "local"));
	assert(is_listed(sh, "vendor"));
	assert(semanage_module_remove(sh, (char *)"local") >= 0);
	assert(!is_listed(sh, "local"));
	assert(is_listed(sh, "vendor"));

	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("Read-only store root naming the writable store: passed.\n");
	return 0;
}

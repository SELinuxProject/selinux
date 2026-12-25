/* SPDX-License-Identifier: CC0-1.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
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
#include <semanage/semanage.h>
#include "semanage_store.h"

#define MARKER "left behind by a previous commit\n"

static char root[] = "/tmp/semanage-final-stat-XXXXXX";

/* Prefix @path with the test root. The result is a static buffer. */
static const char *in_root(const char *path)
{
	static char buf[PATH_MAX];

	assert(snprintf(buf, sizeof(buf), "%s%s", root, path) <
	       (int)sizeof(buf));
	return buf;
}

static void write_file(const char *path, const char *text)
{
	FILE *fp = fopen(path, "w");

	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

static void mark_installed(enum semanage_final_path_defs file)
{
	write_file(semanage_final_path(SEMANAGE_FINAL_SELINUX, file), MARKER);
}

static bool is_marked(enum semanage_final_path_defs file)
{
	const char *path = semanage_final_path(SEMANAGE_FINAL_SELINUX, file);
	FILE *fp = fopen(path, "r");
	char buf[sizeof(MARKER)];
	size_t len;

	assert(fp);
	len = fread(buf, 1, sizeof(buf), fp);
	assert(fclose(fp) == 0);
	return len == strlen(MARKER) && !memcmp(buf, MARKER, len);
}

static void mute(__attribute__((unused)) void *arg,
		 __attribute__((unused)) semanage_handle_t *sh,
		 __attribute__((unused)) const char *fmt, ...)
{
}

static semanage_handle_t *connect_store(void)
{
	semanage_handle_t *sh = semanage_handle_create();

	assert(sh);
	semanage_msg_set_callback(sh, mute, NULL);
	semanage_select_store(sh, "targeted", SEMANAGE_CON_DIRECT);
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 0);
	assert(semanage_connect(sh) >= 0);
	return sh;
}

static void disconnect_store(semanage_handle_t *sh)
{
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
}

static int count_modules(void)
{
	semanage_handle_t *sh = connect_store();
	semanage_module_info_t *modinfos = NULL, *modinfo;
	int i, n = 0;

	assert(semanage_module_list_all(sh, &modinfos, &n) == 0);
	for (i = 0; i < n; i++) {
		modinfo = semanage_module_list_nth(modinfos, i);
		semanage_module_info_destroy(sh, modinfo);
	}
	free(modinfos);
	disconnect_store(sh);
	return n;
}

/* Add or drop the module "extra" and hand back what the commit returned. */
static int change_extra(bool install)
{
	semanage_handle_t *sh = connect_store();
	char name[] = "extra", cil[] = "(type extra_t)\n";
	int rc;

	assert(semanage_begin_transaction(sh) >= 0);
	if (install)
		rc = semanage_module_install(sh, cil, strlen(cil), name, "cil");
	else
		rc = semanage_module_remove(sh, name);
	assert(rc >= 0);
	rc = semanage_commit(sh);
	disconnect_store(sh);
	return rc;
}

/*
 * libsemanage calls the setfiles helper after writing the final files. Here
 * the helper replaces one of them with a symbolic link pointing at itself,
 * so that stat() on it fails with ELOOP. Such a commit has to fail with the
 * module list and the installed files unchanged, and succeed without the link.
 */
static void check_change(bool install)
{
	const enum semanage_final_path_defs files[] = {
		SEMANAGE_FC_BIN,
		SEMANAGE_KERNEL,
		SEMANAGE_NC,
		SEMANAGE_SEUSERS,
	};
	const int modules = count_modules();
	char script[PATH_MAX + 32];
	const char *path;
	struct stat sb;
	int len;

	mark_installed(SEMANAGE_FC);
	mark_installed(SEMANAGE_KERNEL);

	for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
		path = semanage_final_path(SEMANAGE_FINAL_TMP, files[i]);
		len = snprintf(script, sizeof(script),
			       "f=%s; rm -f $f && ln -s $f $f\n", path);
		assert(len > 0 && len < (int)sizeof(script));
		write_file(in_root("/setfiles.sh"), script);

		assert(change_extra(install) < 0);
		assert(lstat(path, &sb) == 0 && S_ISLNK(sb.st_mode));
		assert(unlink(path) == 0);
		assert(count_modules() == modules);
		assert(is_marked(SEMANAGE_FC));
		assert(is_marked(SEMANAGE_KERNEL));
	}

	write_file(in_root("/setfiles.sh"), "");
	assert(change_extra(install) >= 0);
	assert(count_modules() == modules + (install ? 1 : -1));
	assert(!is_marked(SEMANAGE_FC));
	assert(!is_marked(SEMANAGE_KERNEL));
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
	char conf[1024];
	semanage_handle_t *sh;
	const char *path;
	int len;

	assert(mkdtemp(root));
	assert(mkdir(in_root("/etc"), 0700) == 0);
	assert(mkdir(in_root("/etc/selinux"), 0700) == 0);
	len = snprintf(conf, sizeof(conf),
		       "store-root = /store\n"
		       "disable-genhomedircon = true\n"
		       "relabel_store = false\n"
		       "[setfiles]\npath = /bin/sh\n"
		       "args = %s/setfiles.sh\n[end]\n"
		       "[sefcontext_compile]\npath = /bin/sh\n"
		       "args = /dev/null\n[end]\n",
		       root);
	assert(len > 0 && len < (int)sizeof(conf));
	write_file(in_root("/etc/selinux/semanage.conf"), conf);
	write_file(in_root("/setfiles.sh"), "");
	assert(semanage_set_root(root) == 0);

	/* A final file that no commit writes is still left out quietly. */
	sh = connect_store();
	assert(semanage_begin_transaction(sh) >= 0);
	assert(semanage_module_install_file(sh, "test_bool.cil") >= 0);
	assert(semanage_commit(sh) >= 0);
	disconnect_store(sh);
	path = semanage_final_path(SEMANAGE_FINAL_SELINUX, SEMANAGE_NC);
	assert(access(path, F_OK) != 0);

	check_change(true);
	check_change(false);

	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	puts("Final file stat() errors abort the commit: passed.");
	return 0;
}

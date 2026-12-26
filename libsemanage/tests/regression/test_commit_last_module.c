/* SPDX-License-Identifier: CC0-1.0 */
/*
 * A policy cannot be built without modules, so a transaction that removes or
 * disables the last enabled module cannot be committed. semanage_commit() has
 * to report that instead of returning success and discarding the change.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include <ftw.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <selinux/selinux.h>
#include <semanage/semanage.h>

/* The smallest policy that builds on its own. */
static char base_cil[] =
	"(handleunknown allow)\n"
	"(mls true)\n"
	"(class file (read write))\n"
	"(classorder (file))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(user system_u)\n"
	"(role system_r)\n"
	"(type kernel_t)\n"
	"(userrole system_u system_r)\n"
	"(userlevel system_u (s0))\n"
	"(userrange system_u ((s0) (s0)))\n"
	"(roletype system_r kernel_t)\n"
	"(sidcontext kernel (system_u system_r kernel_t ((s0) (s0))))\n"
	"(allow kernel_t kernel_t (file (read)))\n";

static char extra_cil[] = "(type extra_t)\n"
			  "(allow kernel_t extra_t (file (read)))\n";

/* Keep the commits self-contained: no helper from the host is needed. */
static const char semanage_conf[] = "disable-genhomedircon = true\n"
				    "[sefcontext_compile]\n"
				    "path = /bin/true\n"
				    "args = $@\n"
				    "[end]\n";

static void quiet(void *arg, semanage_handle_t *handle, const char *fmt, ...)
{
	(void)arg;
	(void)handle;
	(void)fmt;
}

/* selinux_restorecon(3) complains on hosts without a file contexts file. */
static int quiet_selinux(int type, const char *fmt, ...)
{
	(void)type;
	(void)fmt;
	return 0;
}

static int remove_entry(const char *path, const struct stat *sb, int type,
			struct FTW *ftw)
{
	(void)sb;
	(void)type;
	(void)ftw;
	return remove(path);
}

static void create_root(char *root)
{
	char path[PATH_MAX];
	FILE *fp;

	assert(mkdtemp(root));
	snprintf(path, sizeof(path), "%s/etc", root);
	assert(mkdir(path, 0700) == 0);
	snprintf(path, sizeof(path), "%s/etc/selinux", root);
	assert(mkdir(path, 0700) == 0);
	snprintf(path, sizeof(path), "%s/etc/selinux/semanage.conf", root);
	fp = fopen(path, "w");
	assert(fp);
	assert(fputs(semanage_conf, fp) >= 0);
	assert(fclose(fp) == 0);
	assert(semanage_set_root(root) == 0);
}

static semanage_handle_t *connect_store(const char *name)
{
	semanage_handle_t *sh = semanage_handle_create();

	assert(sh);
	semanage_msg_set_callback(sh, quiet, NULL);
	semanage_select_store(sh, name, SEMANAGE_CON_DIRECT);
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 0);
	semanage_set_check_contexts(sh, 0);
	assert(semanage_connect(sh) >= 0);
	return sh;
}

static void disconnect_store(semanage_handle_t *sh)
{
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
}

/* Returns the number of enabled modules, which have to include @expect. */
static int enabled_modules(semanage_handle_t *sh, const char *expect)
{
	semanage_module_info_t *list = NULL, *info;
	int i, num = 0, found = 0;
	const char *name;

	assert(semanage_module_list(sh, &list, &num) >= 0);
	for (i = 0; i < num; i++) {
		info = semanage_module_list_nth(list, i);
		assert(semanage_module_info_get_name(sh, info, &name) == 0);
		found |= expect && !strcmp(name, expect);
		assert(semanage_module_info_destroy(sh, info) == 0);
	}
	free(list);
	assert(found || !expect);
	return num;
}

int main(void)
{
	char root[] = "/tmp/semanage-commit-XXXXXX";
	char base[] = "base", extra[] = "extra";
	semanage_module_key_t *key = NULL;
	union selinux_callback cb = { .func_log = quiet_selinux };
	semanage_handle_t *sh;
	int first;

	selinux_set_callback(SELINUX_CB_LOG, cb);
	create_root(root);
	sh = connect_store("regress");

	/* Rebuilding a store without any module still has nothing to do. */
	semanage_set_rebuild(sh, 1);
	assert(semanage_begin_transaction(sh) >= 0);
	assert(semanage_commit(sh) >= 0);
	assert(enabled_modules(sh, NULL) == 0);
	semanage_set_rebuild(sh, 0);

	/* With two modules the commit builds and installs a policy. */
	assert(semanage_module_install(sh, base_cil, strlen(base_cil), base,
				       "cil") == 0);
	assert(semanage_module_install(sh, extra_cil, strlen(extra_cil), extra,
				       "cil") == 0);
	first = semanage_commit(sh);
	assert(first > 0);
	assert(enabled_modules(sh, extra) == 2);

	/* Removing a module while another one stays enabled still works. */
	assert(semanage_module_remove(sh, extra) == 0);
	assert(semanage_commit(sh) > first);
	assert(enabled_modules(sh, base) == 1);

	/* Removing the last module fails and leaves it installed. */
	assert(semanage_module_remove(sh, base) == 0);
	assert(semanage_commit(sh) < 0);
	assert(enabled_modules(sh, base) == 1);

	/* Disabling the last module fails and leaves it enabled. */
	assert(semanage_module_key_create(sh, &key) == 0);
	assert(semanage_module_key_set_name(sh, key, base) == 0);
	assert(semanage_module_set_enabled(sh, key, 0) == 0);
	assert(semanage_commit(sh) < 0);
	assert(enabled_modules(sh, base) == 1);
	assert(semanage_module_key_destroy(sh, key) == 0);
	free(key);

	/* The failed commits did not break the store for later ones. */
	assert(semanage_module_install(sh, extra_cil, strlen(extra_cil), extra,
				       "cil") == 0);
	assert(semanage_commit(sh) > first);
	assert(enabled_modules(sh, extra) == 2);
	disconnect_store(sh);

	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("Commit without enabled modules: 6 cases passed.\n");
	return 0;
}

/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <ftw.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <semanage/semanage.h>

#define STORE "refresh"
#define PKG_CIL "var/lib/selinux/" STORE "/active/modules/400/pkg/cil"

/* Helpers are stubbed out: the test never labels files or loads policy. */
static const char semanage_conf[] = "module-store = direct\n"
				    "bzip-blocksize = 0\n"
				    "disable-genhomedircon = true\n"
				    "relabel_store = false\n"
				    "[setfiles]\n"
				    "path = /bin/true\n"
				    "[end]\n"
				    "[sefcontext_compile]\n"
				    "path = /bin/true\n"
				    "[end]\n";

static char base_cil[] =
	"(handleunknown allow)\n"
	"(mls true)\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(class file (read write))\n"
	"(classorder (file))\n"
	"(typeattribute cil_gen_require)\n"
	"(roleattribute cil_gen_require)\n"
	"(type kernel_t)\n"
	"(role object_r)\n"
	"(roletype object_r kernel_t)\n"
	"(user system_u)\n"
	"(userrole system_u object_r)\n"
	"(userlevel system_u (s0))\n"
	"(userrange system_u ((s0) (s0)))\n"
	"(userprefix system_u user)\n"
	"(selinuxuserdefault system_u ((s0) (s0)))\n"
	"(sidcontext kernel (system_u object_r kernel_t ((s0) (s0))))\n"
	"(allow kernel_t kernel_t (file (read)))\n";

/* The two versions of a packaged CIL module; each declares its own boolean. */
static char pkg_v1_cil[] = "(boolean pkg_v1 false)\n";
static char pkg_v2_cil[] = "(boolean pkg_v2 false)\n";

static char root[] = "/tmp/semanage-refresh-XXXXXX";
static char store[] = STORE;

static void write_file(const char *relpath, const char *text)
{
	char path[PATH_MAX];
	FILE *fp;

	snprintf(path, sizeof(path), "%s/%s", root, relpath);
	fp = fopen(path, "w");
	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

static void make_dir(const char *relpath)
{
	char path[PATH_MAX];

	snprintf(path, sizeof(path), "%s/%s", root, relpath);
	assert(mkdir(path, 0700) == 0);
}

static int remove_entry(const char *path, const struct stat *sb, int type,
			struct FTW *ftw)
{
	(void)sb;
	(void)type;
	(void)ftw;
	return remove(path);
}

/*
 * Every commit warns that genhomedircon is disabled and, unless run as root,
 * that the store files could not be given to root.
 */
static void __attribute__((format(printf, 3, 4)))
msg_handler(void *arg, semanage_handle_t *sh, const char *fmt, ...)
{
	(void)arg;
	(void)sh;
	(void)fmt;
}

static semanage_handle_t *open_store(int ignore_module_cache)
{
	semanage_handle_t *sh = semanage_handle_create();

	assert(sh);
	semanage_msg_set_callback(sh, msg_handler, NULL);
	semanage_select_store(sh, store, SEMANAGE_CON_DIRECT);
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 0);
	semanage_set_check_contexts(sh, 0);
	semanage_set_ignore_module_cache(sh, ignore_module_cache);
	assert(semanage_connect(sh) >= 0);
	return sh;
}

static void close_store(semanage_handle_t *sh)
{
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
}

static void install_cil(semanage_handle_t *sh, const char *name, char *cil)
{
	int rc = semanage_module_install(sh, cil, strlen(cil), name, "cil");

	assert(rc >= 0);
}

static int bool_exists(semanage_handle_t *sh, const char *name)
{
	semanage_bool_key_t *key = NULL;
	int exists = -1;

	assert(semanage_bool_key_create(sh, name, &key) >= 0);
	assert(semanage_bool_exists(sh, key, &exists) >= 0);
	semanage_bool_key_free(key);
	return exists;
}

/*
 * Install the base policy and version 1 of the package, let a package
 * manager replace the module's CIL file in the store, and refresh.
 */
static void test_refresh(int ignore_module_cache)
{
	semanage_handle_t *sh;

	sh = open_store(ignore_module_cache);
	assert(semanage_begin_transaction(sh) >= 0);
	install_cil(sh, "base", base_cil);
	install_cil(sh, "pkg", pkg_v1_cil);
	assert(semanage_commit(sh) >= 0);
	assert(bool_exists(sh, "pkg_v1") == 1);
	assert(bool_exists(sh, "pkg_v2") == 0);
	close_store(sh);

	/* A refresh of an unchanged store leaves version 1 in place. */
	sh = open_store(ignore_module_cache);
	semanage_set_check_ext_changes(sh, 1);
	assert(semanage_begin_transaction(sh) >= 0);
	assert(semanage_commit(sh) >= 0);
	assert(bool_exists(sh, "pkg_v1") == 1);
	assert(bool_exists(sh, "pkg_v2") == 0);
	close_store(sh);

	write_file(PKG_CIL, pkg_v2_cil);

	/* A refresh after the external change rebuilds it from version 2. */
	sh = open_store(ignore_module_cache);
	semanage_set_check_ext_changes(sh, 1);
	assert(semanage_begin_transaction(sh) >= 0);
	assert(semanage_commit(sh) >= 0);
	assert(bool_exists(sh, "pkg_v1") == 0);
	assert(bool_exists(sh, "pkg_v2") == 1);
	close_store(sh);

	printf("CIL module refresh, ignore-module-cache=%d: passed.\n",
	       ignore_module_cache);
}

int main(void)
{
	assert(mkdtemp(root));
	make_dir("etc");
	make_dir("etc/selinux");
	make_dir("var");
	make_dir("var/lib");
	make_dir("var/lib/selinux");
	write_file("etc/selinux/semanage.conf", semanage_conf);
	assert(semanage_set_root(root) == 0);

	/* Both cases share the store: installing version 1 starts each one. */
	test_refresh(0);
	test_refresh(1);

	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	return 0;
}

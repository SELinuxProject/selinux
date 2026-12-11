/* SPDX-License-Identifier: CC0-1.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include <ftw.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <semanage/semanage.h>

#define STORE "/store/targeted/active/modules"
#define RO_STORE "/vendor/targeted/active/modules"
#define MODULE_NAME "payroll"

static char root[] = "/tmp/semanage-stale-disabled-XXXXXX";
static char cil[] = "(type payroll_t)\n";

static int remove_entry(const char *path, const struct stat *sb, int flag,
			struct FTW *ftw)
{
	(void)sb;
	(void)flag;
	(void)ftw;
	return remove(path);
}

static void remove_tree(const char *relative)
{
	char path[PATH_MAX];
	struct stat sb;

	snprintf(path, sizeof(path), "%s%s", root, relative);
	if (lstat(path, &sb) == 0)
		assert(nftw(path, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
}

/* Create @relative below the test root, with every missing parent. */
static void write_file(const char *relative, const char *text)
{
	char path[PATH_MAX];
	FILE *fp;
	char *p;

	snprintf(path, sizeof(path), "%s%s", root, relative);
	for (p = path + strlen(root) + 1; (p = strchr(p, '/')); p++) {
		*p = '\0';
		assert(mkdir(path, 0700) == 0 || access(path, F_OK) == 0);
		*p = '/';
	}
	fp = fopen(path, "w");
	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

static int warned, inaccessible;

#ifdef __GNUC__
__attribute__((format(printf, 3, 4)))
#endif
static void check_message(void *arg, semanage_handle_t *sh, const char *fmt,
			  ...)
{
	char msg[512];
	va_list ap;

	(void)arg;
	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	if (semanage_msg_get_level(sh) == SEMANAGE_MSG_WARN &&
	    strstr(msg, MODULE_NAME " module will be disabled after install"))
		warned = 1;
	if (semanage_msg_get_level(sh) == SEMANAGE_MSG_ERR &&
	    strstr(msg, "Unable to access ") &&
	    strstr(msg, "/disabled/" MODULE_NAME))
		inaccessible = 1;
}

/* The transaction has the language file that the installation writes. */
static void check_lang_ext(uint16_t priority)
{
	char path[PATH_MAX], text[8] = "";
	FILE *fp;

	snprintf(path, sizeof(path),
		 "%s/store/targeted/tmp/modules/%u/" MODULE_NAME "/lang_ext",
		 root, priority);
	fp = fopen(path, "r");
	assert(fp);
	assert(fgets(text, sizeof(text), fp));
	assert(!strcmp(text, "cil"));
	assert(fclose(fp) == 0);
}

/* Begin a transaction on the stores as they are on disk. */
static semanage_handle_t *begin(void)
{
	semanage_handle_t *sh = semanage_handle_create();

	assert(sh);
	semanage_msg_set_callback(sh, check_message, NULL);
	warned = inaccessible = 0;
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 0);
	semanage_set_store_root(sh, "/store");
	semanage_select_store(sh, "targeted", SEMANAGE_CON_DIRECT);
	assert(semanage_connect(sh) >= 0);
	assert(semanage_begin_transaction(sh) >= 0);
	return sh;
}

/*
 * Install MODULE_NAME with the default enabled status at @priority on
 * top of the stores as they are on disk and return the status it ends
 * up with in the transaction, which is then dropped.
 */
static int install_default(uint16_t priority)
{
	semanage_module_key_t *modkey = NULL;
	semanage_handle_t *sh = begin();
	int enabled = -1;

	assert(semanage_set_default_priority(sh, priority) == 0);
	assert(semanage_module_install(sh, cil, strlen(cil), MODULE_NAME,
				       "cil") == 0);

	check_lang_ext(priority);

	assert(semanage_module_key_create(sh, &modkey) == 0);
	assert(semanage_module_key_set_name(sh, modkey, MODULE_NAME) == 0);
	assert(semanage_module_get_enabled(sh, modkey, &enabled) == 0);
	assert(semanage_module_key_destroy(sh, modkey) == 0);
	free(modkey);

	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);

	remove_tree("/store");
	remove_tree("/vendor");
	/* It is announced if the module ends up disabled. */
	assert(warned == !enabled);
	return enabled;
}

/*
 * Install MODULE_NAME twice in one transaction with this enabled status, or
 * the default one if it is -1. Both have to fail in the same way: the first
 * one must not leave anything behind that the second takes for a module.
 */
static void check_failed_install(int enabled, int expect_inaccessible)
{
	char path[PATH_MAX];
	semanage_module_info_t *modinfo = NULL;
	semanage_handle_t *sh = begin();

	assert(semanage_module_info_create(sh, &modinfo) == 0);
	assert(semanage_module_info_set_priority(sh, modinfo, 400) == 0);
	assert(semanage_module_info_set_name(sh, modinfo, MODULE_NAME) == 0);
	assert(semanage_module_info_set_lang_ext(sh, modinfo, "cil") == 0);
	assert(semanage_module_info_set_enabled(sh, modinfo, enabled) == 0);
	snprintf(path, sizeof(path),
		 "%s/store/targeted/tmp/modules/400/" MODULE_NAME, root);

	for (int i = 0; i < 2; i++) {
		inaccessible = 0;
		assert(semanage_module_install_info(sh, modinfo, cil,
						    strlen(cil)) < 0);
		assert(inaccessible == expect_inaccessible && !warned);
		assert(access(path, F_OK) != 0);
	}

	assert(semanage_module_info_destroy(sh, modinfo) == 0);
	free(modinfo);
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
}

/*
 * Whether a module is disabled is not known if its disabled file cannot be
 * accessed: neither installing nor enabling it may succeed.
 */
static void check_inaccessible(void)
{
	semanage_module_key_t *modkey = NULL;
	semanage_handle_t *sh;

	for (int enabled = -1; enabled <= 1; enabled++)
		check_failed_install(enabled, 1);

	sh = begin();
	assert(semanage_module_key_create(sh, &modkey) == 0);
	assert(semanage_module_key_set_name(sh, modkey, MODULE_NAME) == 0);
	assert(semanage_module_set_enabled(sh, modkey, 1) < 0);
	assert(inaccessible);
	assert(semanage_module_key_destroy(sh, modkey) == 0);
	free(modkey);
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
}

/* Make the disabled files of the read-only store inaccessible, or undo it. */
static void set_accessible(int accessible)
{
	char path[PATH_MAX], moved[PATH_MAX];

	snprintf(path, sizeof(path), "%s" RO_STORE "/disabled", root);
	snprintf(moved, sizeof(moved), "%s/moved", root);
	/* Permissions do not stop root, but a file in place of it does. */
	if (accessible) {
		assert(unlink(path) == 0);
		assert(rename(moved, path) == 0);
	} else {
		assert(rename(path, moved) == 0);
		write_file(RO_STORE "/disabled", "");
	}
}

static void expect_enabled(semanage_handle_t *sh, semanage_module_key_t *modkey,
			   int expected)
{
	int enabled = -1;

	inaccessible = 0;
	assert(semanage_module_get_enabled(sh, modkey, &enabled) ==
	       (expected < 0 ? -1 : 0));
	assert(enabled == expected);
	assert(inaccessible == (expected < 0));
}

/*
 * Enabling a module that is disabled in the writable store, the read-only
 * store or both must not change anything in the transaction if it fails.
 */
static void check_failed_enable(int rw_disabled, int ro_disabled)
{
	char marker[PATH_MAX];
	semanage_module_key_t *modkey = NULL;
	semanage_handle_t *sh;

	write_file(RO_STORE "/100/" MODULE_NAME "/cil", cil);
	write_file(RO_STORE "/100/" MODULE_NAME "/lang_ext", "cil");
	write_file(RO_STORE "/disabled/other", "");
	if (ro_disabled)
		write_file(RO_STORE "/disabled/" MODULE_NAME, "");
	if (rw_disabled)
		write_file(STORE "/disabled/" MODULE_NAME, "");
	snprintf(marker, sizeof(marker),
		 "%s/store/targeted/tmp/modules/disabled/" MODULE_NAME, root);

	sh = begin();
	assert(semanage_module_key_create(sh, &modkey) == 0);
	assert(semanage_module_key_set_name(sh, modkey, MODULE_NAME) == 0);
	expect_enabled(sh, modkey, 0);

	set_accessible(0);
	/* The status is known only if the writable store disables it. */
	expect_enabled(sh, modkey, rw_disabled ? 0 : -1);
	assert(semanage_module_set_enabled(sh, modkey, 1) < 0);
	assert(inaccessible);
	assert((access(marker, F_OK) == 0) == rw_disabled);
	expect_enabled(sh, modkey, rw_disabled ? 0 : -1);

	set_accessible(1);
	expect_enabled(sh, modkey, 0);
	if (ro_disabled) {
		assert(semanage_module_set_enabled(sh, modkey, 1) < 0);
		assert((access(marker, F_OK) == 0) == rw_disabled);
		expect_enabled(sh, modkey, 0);
	} else {
		assert(semanage_module_set_enabled(sh, modkey, 1) == 0);
		assert(access(marker, F_OK) != 0);
		expect_enabled(sh, modkey, 1);
	}

	assert(semanage_module_key_destroy(sh, modkey) == 0);
	free(modkey);
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	remove_tree("/store");
	remove_tree("/vendor");
}

int main(void)
{
	char path[PATH_MAX];

	assert(mkdtemp(root));
	write_file("/etc/selinux/semanage.conf", "ro-store-root = /vendor\n");
	assert(semanage_set_root(root) == 0);

	/* No module of that name anywhere: installed enabled. */
	assert(install_default(400) == 1);

	/*
	 * A read-only store module was disabled and the read-only store
	 * has since dropped it. Only the disabled file is left in the
	 * writable store, and it must not disable a newly installed module.
	 */
	write_file(STORE "/disabled/" MODULE_NAME, "");
	assert(install_default(400) == 1);

	/* A disabled read-only store module is overridden: stays disabled. */
	write_file(RO_STORE "/100/" MODULE_NAME "/cil", cil);
	write_file(RO_STORE "/100/" MODULE_NAME "/lang_ext", "cil");
	write_file(STORE "/disabled/" MODULE_NAME, "");
	assert(install_default(400) == 0);

	/* Likewise if it is the read-only store that disables it. */
	write_file(RO_STORE "/100/" MODULE_NAME "/cil", cil);
	write_file(RO_STORE "/100/" MODULE_NAME "/lang_ext", "cil");
	write_file(RO_STORE "/disabled/" MODULE_NAME, "");
	assert(install_default(400) == 0);

	/*
	 * The read-only store disables a module that is not in any store. It
	 * cannot be installed enabled, whether or not there is a stale disabled
	 * file in the writable store as well.
	 */
	for (int stale = 0; stale < 2; stale++) {
		write_file(RO_STORE "/disabled/" MODULE_NAME, "");
		if (stale)
			write_file(STORE "/disabled/" MODULE_NAME, "");
		check_failed_install(-1, 0);
		check_failed_install(1, 0);
		remove_tree("/store");
		remove_tree("/vendor");
	}

	/* The disabled file of the read-only store cannot be accessed. */
	write_file(RO_STORE "/100/" MODULE_NAME "/cil", cil);
	write_file(RO_STORE "/100/" MODULE_NAME "/lang_ext", "cil");
	write_file(RO_STORE "/disabled/" MODULE_NAME, "");
	snprintf(path, sizeof(path), "%s" RO_STORE "/disabled", root);
	/* Permissions do not stop root. */
	if (geteuid() != 0) {
		assert(chmod(path, 0) == 0);
		check_inaccessible();
		assert(chmod(path, 0700) == 0);
	}
	remove_tree(RO_STORE "/disabled");
	write_file(RO_STORE "/disabled", "");
	check_inaccessible();

	/* ... which does not matter if the writable store disables it. */
	write_file(STORE "/disabled/" MODULE_NAME, "");
	assert(install_default(400) == 0);

	check_failed_enable(1, 0);
	check_failed_enable(0, 1);
	check_failed_enable(1, 1);

	/* A disabled writable store module is replaced: stays disabled. */
	write_file(STORE "/400/" MODULE_NAME "/cil", cil);
	write_file(STORE "/400/" MODULE_NAME "/lang_ext", "cil");
	write_file(STORE "/disabled/" MODULE_NAME, "");
	assert(install_default(400) == 0);

	/* ... also when it is installed at another priority. */
	write_file(STORE "/400/" MODULE_NAME "/cil", cil);
	write_file(STORE "/400/" MODULE_NAME "/lang_ext", "cil");
	write_file(STORE "/disabled/" MODULE_NAME, "");
	assert(install_default(100) == 0);

	/*
	 * The same if the language file of the disabled module is missing or
	 * empty: the installation repairs it, but does not enable the module.
	 * With a read-only store root, a directory with nothing but a CIL file
	 * can also be the cache of a module that is gone from there. This
	 * cannot be told apart, so the module stays disabled there as well.
	 */
	for (int layered = 0; layered < 2; layered++) {
		write_file("/etc/selinux/semanage.conf",
			   layered ? "ro-store-root = /vendor\n" :
				     "module-store = direct\n");
		for (int lang_ext = 0; lang_ext < 3; lang_ext++) {
			write_file(STORE "/400/" MODULE_NAME "/cil", cil);
			if (lang_ext)
				write_file(STORE "/400/" MODULE_NAME
						 "/lang_ext",
					   lang_ext == 1 ? "" : "cil");
			write_file(STORE "/disabled/" MODULE_NAME, "");
			assert(install_default(400) == 0);

			/* Without the disabled file it stays enabled. */
			write_file(STORE "/400/" MODULE_NAME "/cil", cil);
			if (lang_ext)
				write_file(STORE "/400/" MODULE_NAME
						 "/lang_ext",
					   lang_ext == 1 ? "" : "cil");
			assert(install_default(400) == 1);
		}
		/* Only the disabled file is left. */
		write_file(STORE "/disabled/" MODULE_NAME, "");
		assert(install_default(400) == 1);
	}

	remove_tree("");
	printf("Stale disabled module files: %d cases passed.\n",
	       geteuid() != 0 ? 34 : 31);
	return 0;
}

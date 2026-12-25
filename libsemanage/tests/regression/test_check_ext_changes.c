/* SPDX-License-Identifier: CC0-1.0 */
/*
 * A commit made with semanage_set_check_ext_changes() (semodule --refresh)
 * has to relink the policy not only when a module changed, but also when a
 * semanage.conf setting that the linked policy depends on did.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include <endian.h>
#include <ftw.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>
#include "semanage/semanage.h"
#include "semanage_store.h"

/* The helpers have no part in linking the policy: true(1) stands in. */
#define CONF                             \
	"store-root = /store\n"          \
	"relabel_store = false\n"        \
	"disable-genhomedircon = true\n" \
	"[setfiles]\n"                   \
	"path = /bin/true\n"             \
	"args = $@ $<\n"                 \
	"[end]\n"                        \
	"[sefcontext_compile]\n"         \
	"path = /bin/true\n"             \
	"args = $@\n"                    \
	"[end]\n"

/*
 * The user prefix and the default seuser make a commit write
 * users_extra.linked and seusers.linked: as long as one of the linked files
 * is missing, every commit relinks.
 */
#define MODULE                                                           \
	"(handleunknown allow)\n"                                        \
	"(class file (read write))\n"                                    \
	"(classorder (file))\n"                                          \
	"(sid kernel)\n"                                                 \
	"(sidorder (kernel))\n"                                          \
	"(mls true)\n"                                                   \
	"(sensitivity s0)\n"                                             \
	"(sensitivityorder (s0))\n"                                      \
	"(role object_r)\n"                                              \
	"(type kernel_t)\n"                                              \
	"(user system_u)\n"                                              \
	"(userrole system_u object_r)\n"                                 \
	"(roletype object_r kernel_t)\n"                                 \
	"(userlevel system_u (s0))\n"                                    \
	"(userrange system_u ((s0) (s0)))\n"                             \
	"(sidcontext kernel (system_u object_r kernel_t ((s0) (s0))))\n" \
	"(allow kernel_t kernel_t (file (read)))\n"                      \
	"(userprefix system_u user)\n"                                   \
	"(selinuxuserdefault system_u ((s0) (s0)))\n"

#define NEVERALLOW                                        \
	"(neverallow kernel_t kernel_t (file (write)))\n" \
	"(allow kernel_t kernel_t (file (write)))\n"

static char module[] = MODULE;
static char module_neverallow[] = MODULE NEVERALLOW;
static char module_redeclared[] = MODULE "(type kernel_t)\n";

static char root[] = "/tmp/semanage-refresh-XXXXXX";
static char conf[PATH_MAX];
static char policy[PATH_MAX];

static void quiet(void *arg, semanage_handle_t *sh, const char *fmt, ...)
{
	(void)arg;
	(void)sh;
	(void)fmt;
}

static void quiet_cil(int lvl, const char *msg)
{
	(void)lvl;
	(void)msg;
}

static int rm(const char *path, const struct stat *sb, int type,
	      struct FTW *ftw)
{
	(void)sb;
	(void)type;
	(void)ftw;
	return remove(path);
}

/* Begins a transaction on the test store under the given setting. */
static semanage_handle_t *begin(const char *setting, int check_ext_changes)
{
	FILE *fp = fopen(conf, "w");
	assert(fp);
	assert(fputs(CONF, fp) >= 0 && fputs(setting, fp) >= 0);
	assert(fclose(fp) == 0);

	semanage_handle_t *sh = semanage_handle_create();
	assert(sh);
	semanage_msg_set_callback(sh, quiet, NULL);
	semanage_select_store(sh, "test", SEMANAGE_CON_DIRECT);
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 0);
	semanage_set_check_ext_changes(sh, check_ext_changes);
	assert(semanage_connect(sh) >= 0);

	/* The policy is installed below the test root, not in /etc/selinux. */
	const char *path =
		semanage_final_path(SEMANAGE_FINAL_SELINUX, SEMANAGE_KERNEL);
	assert(path && strlen(path) < sizeof(policy));
	assert(strncmp(path, root, strlen(root)) == 0);
	strcpy(policy, path);

	assert(semanage_begin_transaction(sh) >= 0);
	return sh;
}

static void end(semanage_handle_t *sh)
{
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
}

/* Makes the given module the only one of the test store. */
static void install(const char *setting, char *data)
{
	semanage_handle_t *sh = begin(setting, 0);
	assert(semanage_module_install(sh, data, strlen(data), "base", "cil") >=
	       0);
	assert(semanage_commit(sh) >= 0);
	end(sh);
}

/* Does what semodule --refresh does, returns what semanage_commit() did. */
static int refresh(const char *setting)
{
	semanage_handle_t *sh = begin(setting, 1);
	int ret = semanage_commit(sh);
	end(sh);
	return ret;
}

/* Returns the handle-unknown setting of the installed kernel policy. */
static int handle_unknown(void)
{
	uint32_t buf[2];
	FILE *fp = fopen(policy, "rb");
	assert(fp);
	/* magic number, length of the policy string, the string itself */
	assert(fread(buf, sizeof(buf[0]), 2, fp) == 2);
	assert(fseek(fp, le32toh(buf[1]), SEEK_CUR) == 0);
	/* policy version, configuration flags */
	assert(fread(buf, sizeof(buf[0]), 2, fp) == 2);
	assert(fclose(fp) == 0);
	return le32toh(buf[1]) & (SEPOL_REJECT_UNKNOWN | SEPOL_ALLOW_UNKNOWN);
}

static void make_dir(const char *name)
{
	char path[PATH_MAX];
	assert(snprintf(path, sizeof(path), "%s%s", root, name) > 0);
	assert(mkdir(path, 0700) == 0);
}

int main(void)
{
	unsigned cases = 0;

	assert(mkdtemp(root));
	make_dir("/etc");
	make_dir("/etc/selinux");
	make_dir("/store");
	assert(snprintf(conf, sizeof(conf), "%s/etc/selinux/semanage.conf",
			root) > 0);
	assert(semanage_set_root(root) == 0);
	cil_set_log_handler(quiet_cil);

	/* handle-unknown overrides the handleunknown statement of the module */
	install("", module);
	assert(handle_unknown() == SEPOL_ALLOW_UNKNOWN);
	assert(refresh("") >= 0);
	assert(handle_unknown() == SEPOL_ALLOW_UNKNOWN);
	assert(refresh("handle-unknown = deny\n") >= 0);
	assert(handle_unknown() == SEPOL_DENY_UNKNOWN);
	assert(refresh("handle-unknown = reject\n") >= 0);
	assert(handle_unknown() == SEPOL_REJECT_UNKNOWN);
	assert(refresh("") >= 0);
	assert(handle_unknown() == SEPOL_ALLOW_UNKNOWN);
	cases += 4;

	/* a neverallow violation is found once expand-check is enabled again */
	install("expand-check = 0\n", module_neverallow);
	assert(refresh("expand-check = 0\n") >= 0);
	assert(refresh("expand-check = 1\n") < 0);
	cases += 2;

	/* and a repeated declaration once multiple-decls is disabled again */
	install("multiple-decls = true\n", module_redeclared);
	assert(refresh("multiple-decls = true\n") >= 0);
	assert(refresh("multiple-decls = false\n") < 0);
	cases += 2;

	assert(nftw(root, rm, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("check_ext_changes settings: %u cases passed\n", cases);
	return 0;
}

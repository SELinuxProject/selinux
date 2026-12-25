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
#include <sys/stat.h>
#include <unistd.h>
#include <semanage/semanage.h>
#include <sepol/policydb.h>

#define STORE "test"

static const char base_cil[] =
	"(typeattribute cil_gen_require)\n"
	"(roleattribute cil_gen_require)\n"
	"(handleunknown allow)\n"
	"(mls true)\n"
	"(sid security)\n"
	"(sidorder (security))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(user system_u)\n"
	"(userrole system_u object_r)\n"
	"(userlevel system_u (s0))\n"
	"(userrange system_u ((s0) (s0)))\n"
	"(role object_r)\n"
	"(roletype object_r test_t)\n"
	"(type test_t)\n"
	"(sidcontext security (system_u object_r test_t ((s0) (s0))))\n"
	"(class test_class (test_perm))\n"
	"(classorder (test_class))\n"
	"(allow test_t self (test_class (test_perm)))\n";

static const char extra_cil[] =
	"(type extra_t)\n"
	"(roletype object_r extra_t)\n"
	"(allow test_t extra_t (test_class (test_perm)))\n";

static char root[] = "/tmp/semanage-verify-linked-XXXXXX";

static const char *in_root(const char *name)
{
	static char path[PATH_MAX];
	int len = snprintf(path, sizeof(path), "%s/%s", root, name);
	assert(len > 0 && (size_t)len < sizeof(path));
	return path;
}

static void write_file(const char *name, const char *text)
{
	FILE *fp = fopen(in_root(name), "w");
	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

static int remove_entry(const char *path, const struct stat *sb, int type,
			struct FTW *ftw)
{
	(void)sb;
	(void)type;
	(void)ftw;
	return remove(path);
}

/* A rejected commit and the disabled genhomedircon are both expected. */
static void quiet(void *arg, semanage_handle_t *sh, const char *fmt, ...)
{
	(void)arg;
	(void)sh;
	(void)fmt;
}

/* Install one CIL module and rebuild the policy; returns the commit status. */
static int install(const char *name, const char *cil)
{
	char *data = strdup(cil);
	semanage_handle_t *sh = semanage_handle_create();
	int rc;
	assert(data && sh);
	semanage_msg_set_callback(sh, quiet, NULL);
	semanage_select_store(sh, STORE, SEMANAGE_CON_DIRECT);
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 0);
	semanage_set_check_contexts(sh, 0);
	assert(semanage_connect(sh) >= 0);
	assert(semanage_begin_transaction(sh) >= 0);
	rc = semanage_module_install(sh, data, strlen(data), name, "cil");
	assert(rc == 0);
	rc = semanage_commit(sh);
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	free(data);
	return rc;
}

/* Number of verifier runs; each must have been given the linked policy. */
static unsigned verifier_runs(void)
{
	const char *linked = "/var/lib/selinux/" STORE "/tmp/policy.linked\n";
	char line[PATH_MAX + 2];
	unsigned runs = 0;
	FILE *fp = fopen(in_root("verify.log"), "r");
	if (!fp)
		return 0;
	while (fgets(line, sizeof(line), fp)) {
		size_t len = strlen(line);
		assert(len > strlen(linked));
		assert(!strcmp(line + len - strlen(linked), linked));
		runs++;
	}
	assert(fclose(fp) == 0);
	return runs;
}

static bool extra_installed(void)
{
	const char *cil = "var/lib/selinux/" STORE
			  "/active/modules/400/extra/cil";
	return access(in_root(cil), F_OK) == 0;
}

static off_t kernel_policy_size(void)
{
	char name[64];
	struct stat sb;
	snprintf(name, sizeof(name), "etc/selinux/" STORE "/policy/policy.%d",
		 sepol_policy_kern_vers_max());
	assert(stat(in_root(name), &sb) == 0 && sb.st_size > 0);
	return sb.st_size;
}

int main(void)
{
	char text[3 * PATH_MAX];
	off_t base_size;

	assert(mkdtemp(root));
	assert(mkdir(in_root("etc"), 0700) == 0);
	assert(mkdir(in_root("etc/selinux"), 0700) == 0);
	assert(mkdir(in_root("var"), 0700) == 0);
	assert(mkdir(in_root("var/lib"), 0700) == 0);
	assert(mkdir(in_root("var/lib/selinux"), 0700) == 0);

	/*
	 * The verifier insists on a non-empty policy file, records its
	 * argument and rejects the policy for as long as "reject" exists.
	 */
	snprintf(text, sizeof(text),
		 "test -s \"$1\" || exit 2\n"
		 "echo \"$1\" >> %s/verify.log\n"
		 "test ! -e %s/reject\n",
		 root, root);
	write_file("verify.sh", text);
	snprintf(text, sizeof(text),
		 "module-store = direct\n"
		 "disable-genhomedircon = true\n"
		 "relabel_store = false\n"
		 "[sefcontext_compile]\n"
		 "path = /bin/sh\n"
		 "args = -c :\n"
		 "[end]\n"
		 "[verify linked]\n"
		 "path = /bin/sh\n"
		 "args = %s/verify.sh $@\n"
		 "[end]\n",
		 root);
	write_file("etc/selinux/semanage.conf", text);
	assert(semanage_set_root(root) == 0);

	/* A policy that the verifier accepts is installed. */
	assert(install("base", base_cil) >= 0);
	assert(verifier_runs() == 1);
	base_size = kernel_policy_size();

	/* A policy that the verifier rejects must not be committed. */
	write_file("reject", "");
	assert(install("extra", extra_cil) < 0);
	assert(verifier_runs() == 2);
	assert(!extra_installed());
	assert(kernel_policy_size() == base_size);

	/* The same module goes in once the verifier no longer objects. */
	assert(unlink(in_root("reject")) == 0);
	assert(install("extra", extra_cil) >= 0);
	assert(verifier_runs() == 3);
	assert(extra_installed());
	assert(kernel_policy_size() > base_size);

	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("Linked policy verifier: 3 commits passed.\n");
	return 0;
}

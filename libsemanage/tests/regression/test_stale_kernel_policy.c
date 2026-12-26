/* SPDX-License-Identifier: CC0-1.0 */
/*
 * The kernel policy is installed as policy.N, with N the configured
 * policy-version, and policy loading takes the highest N that it finds.
 * After policy-version is lowered, the policy with the higher version must
 * not stay in the way of the ones installed from then on, and the installed
 * file has to hold a policy of the version in its name.
 */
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
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/selinux.h>
#include <sepol/policydb.h>
#include <semanage/semanage.h>

#define STORE "test"
#define POLICY_DIR "etc/selinux/" STORE "/policy"
#define LOADED "load.sh.loaded"
#define REFUSE "load.sh.refuse"
#define HIDDEN ".semanage-stale"

/*
 * Stands for load_policy: keep a copy of the policy.N with the highest N,
 * and fail while load.sh.refuse exists.  All paths are relative to the root
 * of the test store, which is the working directory.
 */
static const char loader[] =
	"PATH=/usr/bin:/bin\n"
	"best=\n"
	"for f in " POLICY_DIR "/policy.*; do\n"
	"	n=${f##*.}\n"
	"	case $n in ''|*[!0-9]*) continue;; esac\n"
	"	if [ -z \"$best\" ] || [ \"$n\" -gt \"${best##*.}\" ]; then\n"
	"		best=$f\n"
	"	fi\n"
	"done\n"
	"rm -f \"$0.loaded\"\n"
	"[ -n \"$best\" ] && cp \"$best\" \"$0.loaded\"\n"
	"test ! -e \"$0.refuse\"\n";

static const char conf[] =
	"module-store = direct\n"
	"disable-genhomedircon = true\n"
	"relabel_store = false\n"
	"[load_policy]\npath = /bin/sh\nargs = load.sh\n[end]\n"
	"[sefcontext_compile]\npath = /bin/true\nargs = $@\n[end]\n";

static char base[] =
	"(handleunknown allow)\n"
	"(mls true)\n"
	"(class file (read write))\n"
	"(classorder (file))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(user system_u)\n"
	"(role system_r)\n"
	"(type kernel_t)\n"
	"(userrole system_u system_r)\n"
	"(userlevel system_u (s0))\n"
	"(userrange system_u ((s0) (s0)))\n"
	"(roletype system_r kernel_t)\n"
	"(sidcontext kernel (system_u system_r kernel_t ((s0) (s0))))\n"
	"(boolean flag false)\n"
	"(allow kernel_t self (file (read)))\n";

static char extra[] = "(allow kernel_t self (file (write)))\n";

static void mute(void *arg, semanage_handle_t *sh, const char *fmt, ...)
{
	(void)arg;
	(void)sh;
	(void)fmt;
}

static int remove_entry(const char *path, const struct stat *sb, int type,
			struct FTW *ftw)
{
	(void)sb;
	(void)type;
	(void)ftw;
	return remove(path);
}

static void write_file(const char *path, const char *text)
{
	FILE *fp = fopen(path, "we");

	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

static char *read_file(const char *path, size_t *len)
{
	FILE *fp = fopen(path, "re");
	char *data;
	long size;

	if (!fp)
		return NULL;
	assert(fseek(fp, 0, SEEK_END) == 0);
	size = ftell(fp);
	assert(size >= 0);
	rewind(fp);
	data = malloc(size + 1);
	assert(data);
	assert(fread(data, 1, size, fp) == (size_t)size);
	assert(fclose(fp) == 0);
	*len = size;
	return data;
}

static bool same_file(const char *a, const char *b)
{
	size_t alen = 0, blen = 0;
	char *adata = read_file(a, &alen), *bdata = read_file(b, &blen);
	bool same = adata && bdata && alen == blen &&
		    !memcmp(adata, bdata, alen);

	free(adata);
	free(bdata);
	return same;
}

/* Path of a file in the policy directory that the test store installs into. */
static const char *policy_file(const char *suffix)
{
	static char path[PATH_MAX];

	snprintf(path, sizeof(path), POLICY_DIR "/policy.%s", suffix);
	return path;
}

static const char *policy_vers(int vers)
{
	char suffix[32];

	snprintf(suffix, sizeof(suffix), "%d", vers);
	return policy_file(suffix);
}

static const char *policy_hidden(int vers)
{
	char suffix[64];

	snprintf(suffix, sizeof(suffix), "%d" HIDDEN, vers);
	return policy_file(suffix);
}

static bool exists(const char *path)
{
	return access(path, F_OK) == 0;
}

/* The version that a binary policy says it has, 0 if it is none. */
static unsigned int image_vers(const char *path)
{
	size_t len = 0;
	unsigned char *data = (unsigned char *)read_file(path, &len);
	unsigned int vers = 0;
	size_t at;

	if (data && len >= 8) {
		at = 8 + (data[4] | data[5] << 8 | data[6] << 16 |
			  (size_t)data[7] << 24);
		if (at + 4 <= len)
			vers = data[at] | data[at + 1] << 8 |
			       data[at + 2] << 16 |
			       (unsigned int)data[at + 3] << 24;
	}
	free(data);
	return vers;
}

/* What a commit changes */
enum change {
	BASE, /* install the base module */
	MODULE, /* install another module */
	BOOLEAN_ON, /* set a boolean: the modules are not built again */
	BOOLEAN_OFF,
};

static void set_boolean(semanage_handle_t *sh, int value)
{
	semanage_bool_key_t *key;
	semanage_bool_t *boolean;

	assert(semanage_bool_key_create(sh, "flag", &key) >= 0);
	assert(semanage_bool_create(sh, &boolean) >= 0);
	assert(semanage_bool_set_name(sh, boolean, "flag") >= 0);
	semanage_bool_set_value(boolean, value);
	assert(semanage_bool_modify_local(sh, key, boolean) >= 0);
	semanage_bool_free(boolean);
	semanage_bool_key_free(key);
}

/*
 * Commit with policy-version set to vers in semanage.conf, or left at its
 * default if vers is 0.  Returns what semanage_commit() returns.
 */
static int commit(int vers, enum change change)
{
	semanage_handle_t *sh;
	FILE *fp;
	int rc;

	fp = fopen("etc/selinux/semanage.conf", "we");
	assert(fp);
	assert(fputs(conf, fp) >= 0);
	if (vers)
		assert(fprintf(fp, "policy-version = %d\n", vers) > 0);
	assert(fclose(fp) == 0);

	sh = semanage_handle_create();
	assert(sh);
	semanage_msg_set_callback(sh, mute, NULL);
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 1);
	semanage_set_check_contexts(sh, 0);
	semanage_select_store(sh, STORE, SEMANAGE_CON_DIRECT);
	assert(semanage_connect(sh) >= 0);
	assert(semanage_begin_transaction(sh) >= 0);
	switch (change) {
	case BASE:
		assert(semanage_module_install(sh, base, strlen(base), "base",
					       "cil") >= 0);
		break;
	case MODULE:
		assert(semanage_module_install(sh, extra, strlen(extra),
					       "extra", "cil") >= 0);
		break;
	case BOOLEAN_ON:
	case BOOLEAN_OFF:
		set_boolean(sh, change == BOOLEAN_ON);
		break;
	}
	rc = semanage_commit(sh);
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	return rc;
}

/*
 * Commit in a process of its own, as semodule does, first with first and
 * then, if it is not negative, with second as policy-version.  Returns
 * whether the last commit succeeded.
 */
static bool run(const char *root, int first, int second, enum change change)
{
	int status;
	pid_t pid = fork();

	assert(pid >= 0);
	if (pid == 0) {
		char path[PATH_MAX];
		int rc;

		assert(semanage_set_root(root) == 0);
		/* The store is the one whose policy is loaded. */
		snprintf(path, sizeof(path), "%s/etc/selinux/" STORE, root);
		assert(selinux_set_policy_root(path) == 0);
		rc = commit(first, change);
		if (second >= 0) {
			assert(rc >= 0);
			/* a file that the second commit could remove */
			write_file(
				policy_vers(sepol_policy_kern_vers_max() + 1),
				"");
			rc = commit(second, change == BOOLEAN_ON ? BOOLEAN_OFF :
								   BOOLEAN_ON);
		}
		_exit(rc >= 0 ? 0 : 1);
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) <= 1);
	return WEXITSTATUS(status) == 0;
}

int main(void)
{
	char root[] = "/tmp/semanage-stale-policy-XXXXXX";
	int max = sepol_policy_kern_vers_max();

	assert(max - 2 >= sepol_policy_kern_vers_min());
	assert(mkdtemp(root));
	assert(chdir(root) == 0);
	assert(mkdir("etc", 0700) == 0);
	assert(mkdir("etc/selinux", 0700) == 0);
	assert(mkdir("var", 0700) == 0);
	assert(mkdir("var/lib", 0700) == 0);
	assert(mkdir("var/lib/selinux", 0700) == 0);
	write_file("load.sh", loader);

	/* The default policy-version installs the highest version. */
	assert(run(root, 0, -1, BASE));
	assert(image_vers(policy_vers(max)) == (unsigned int)max);
	assert(same_file(LOADED, policy_vers(max)));

	/*
	 * policy-version is lowered and a boolean is set, which does not
	 * build the modules again.  The policy that is installed has the
	 * new version, and it is the one that is loaded: no policy with a
	 * higher version is left, nor a file that an interrupted commit left
	 * hidden.  Anything else in the directory is kept.
	 */
	write_file(policy_vers(max + 1), "");
	write_file(policy_hidden(max + 2), "");
	write_file(policy_vers(max - 2), "");
	write_file(policy_file("bak"), "");
	write_file(policy_file("1000.bak"), "");
	assert(run(root, max - 1, -1, BOOLEAN_ON));
	assert(image_vers(policy_vers(max - 1)) == (unsigned int)max - 1);
	assert(!exists(policy_vers(max)));
	assert(!exists(policy_vers(max + 1)));
	assert(!exists(policy_hidden(max)));
	assert(!exists(policy_hidden(max + 1)));
	assert(!exists(policy_hidden(max + 2)));
	assert(exists(policy_vers(max - 2)));
	assert(exists(policy_file("bak")));
	assert(exists(policy_file("1000.bak")));
	assert(same_file(LOADED, policy_vers(max - 1)));

	/*
	 * A commit that fails when its policy is loaded leaves the policy
	 * directory as it was, with the policy of the higher version.  A
	 * file that an interrupted commit left hidden does not come back.
	 */
	assert(unlink(policy_vers(max - 2)) == 0);
	assert(link(policy_vers(max - 1), "saved") == 0);
	write_file(REFUSE, "");
	write_file(policy_hidden(max + 3), "");
	assert(!run(root, max - 2, -1, MODULE));
	assert(!exists(policy_vers(max + 3)));
	assert(!exists(policy_hidden(max + 3)));
	assert(!exists(policy_vers(max - 2)));
	assert(same_file("saved", policy_vers(max - 1)));
	assert(!exists(policy_hidden(max - 1)));
	assert(unlink(REFUSE) == 0);
	assert(unlink("saved") == 0);

	/* The same commit goes through when the policy can be loaded. */
	assert(run(root, max - 2, -1, MODULE));
	assert(image_vers(policy_vers(max - 2)) == (unsigned int)max - 2);
	assert(!exists(policy_vers(max - 1)));
	assert(!exists(policy_hidden(max - 1)));
	assert(same_file(LOADED, policy_vers(max - 2)));

	/*
	 * Raising it again builds a policy of the higher version and keeps
	 * the lower one, which is not used as long as the new one is there.
	 */
	assert(run(root, 0, -1, BOOLEAN_OFF));
	assert(image_vers(policy_vers(max)) == (unsigned int)max);
	assert(exists(policy_vers(max - 2)));
	assert(same_file(LOADED, policy_vers(max)));

	/*
	 * A process keeps the paths of its first handle, so a second handle
	 * with a lower policy-version installs a policy of that version
	 * under the name of the first.  That file is not removed, and no
	 * other one is on its account.
	 */
	assert(run(root, 0, max - 1, BOOLEAN_ON));
	assert(image_vers(policy_vers(max)) == (unsigned int)max - 1);
	assert(exists(policy_vers(max + 1)));
	assert(!exists(policy_hidden(max + 1)));

	assert(chdir("/") == 0);
	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("Stale kernel policies: passed.\n");
	return 0;
}

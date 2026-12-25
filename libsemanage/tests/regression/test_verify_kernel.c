/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <ftw.h>
#include <glob.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <semanage/semanage.h>

/*
 * A [verify kernel] program has to be handed the kernel policy that the
 * commit is about to install.  The verifier used here keeps a copy of the
 * file it is given, so that each commit can be compared with what ends up
 * under etc/selinux.  All paths are relative to the root of the test store,
 * which is the working directory.
 */

#define STORE "test"

/* Keep what is handed over; refuse it while verify.sh.refuse exists. */
static const char verifier[] = "PATH=/usr/bin:/bin\n"
			       "cp \"$1\" \"$0.seen\" || exit 2\n"
			       "test ! -e \"$0.refuse\"\n";

static const char conf[] =
	"module-store = direct\n"
	"relabel_store = false\n"
	"[sefcontext_compile]\npath = /bin/sh\nargs = -c :\n[end]\n"
	"[verify kernel]\npath = /bin/sh\nargs = verify.sh $@\n[end]\n";

static const char base[] =
	"(mls true)"
	"(class file (read write))"
	"(classorder (file))"
	"(sid kernel)"
	"(sidorder (kernel))"
	"(sensitivity s0)"
	"(sensitivityorder (s0))"
	"(level low (s0))"
	"(levelrange low_range (low low))"
	"(user system_u)"
	"(role object_r)"
	"(role system_r)"
	"(userrole system_u system_r)"
	"(userrole system_u object_r)"
	"(userlevel system_u low)"
	"(userrange system_u low_range)"
	"(type kernel_t)"
	"(type first_t)"
	"(type second_t)"
	"(roletype system_r kernel_t)"
	"(roletype object_r first_t)"
	"(roletype object_r second_t)"
	"(sidcontext kernel (system_u system_r kernel_t low_range))"
	"(allow kernel_t self (file (read)))";
static const char accepted[] = "(allow kernel_t first_t (file (read)))";
static const char refused[] = "(allow kernel_t second_t (file (write)))";

struct blob {
	char *data;
	size_t len;
};

static bool same(struct blob a, struct blob b)
{
	return a.len == b.len && !memcmp(a.data, b.data, a.len);
}

static void write_file(const char *name, const char *text)
{
	FILE *fp = fopen(name, "w");

	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

static struct blob read_file(const char *name)
{
	FILE *fp = fopen(name, "r");
	struct stat sb;
	struct blob b;

	assert(fp);
	assert(fstat(fileno(fp), &sb) == 0 && sb.st_size > 0);
	b.len = sb.st_size;
	b.data = malloc(b.len);
	assert(b.data);
	assert(fread(b.data, 1, b.len, fp) == b.len);
	assert(fclose(fp) == 0);
	return b;
}

/* The kernel policy installed under etc/selinux. */
static struct blob read_installed(void)
{
	struct blob b;
	glob_t g;

	assert(glob("etc/selinux/" STORE "/policy/policy.*", 0, NULL, &g) == 0);
	assert(g.gl_pathc == 1);
	b = read_file(g.gl_pathv[0]);
	globfree(&g);
	return b;
}

/* The kernel policy the verifier was run on during the last commit. */
static struct blob read_verified(void)
{
	return read_file("verify.sh.seen");
}

static int commit(const char *name, const char *cil)
{
	semanage_handle_t *sh = semanage_handle_create();
	int rc;

	assert(sh);
	/* Not run as root: no warnings about the ownership of the store. */
	semanage_msg_set_callback(sh, NULL, NULL);
	semanage_select_store(sh, STORE, SEMANAGE_CON_DIRECT);
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 0);
	semanage_set_check_contexts(sh, 0);
	assert(semanage_connect(sh) >= 0);
	assert(semanage_begin_transaction(sh) >= 0);
	rc = semanage_module_install(sh, (char *)cil, strlen(cil), name, "cil");
	assert(rc >= 0);
	assert(unlink("verify.sh.seen") == 0 || errno == ENOENT);
	rc = semanage_commit(sh);
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	return rc;
}

static int remove_entry(const char *name, const struct stat *sb, int flag,
			struct FTW *ftw)
{
	(void)sb;
	(void)flag;
	(void)ftw;
	return remove(name);
}

int main(void)
{
	char root[] = "/tmp/semanage-verify-kernel-XXXXXX";
	struct blob first, second, verified, installed;

	assert(mkdtemp(root));
	assert(chdir(root) == 0);
	assert(mkdir("etc", 0700) == 0);
	assert(mkdir("etc/selinux", 0700) == 0);
	assert(mkdir("var", 0700) == 0);
	assert(mkdir("var/lib", 0700) == 0);
	assert(mkdir("var/lib/selinux", 0700) == 0);
	write_file("verify.sh", verifier);
	write_file("etc/selinux/semanage.conf", conf);
	assert(semanage_set_root(root) == 0);

	/* The verifier sees the policy of the commit that creates the store. */
	assert(commit("base", base) >= 0);
	first = read_installed();
	verified = read_verified();
	assert(same(verified, first));
	free(verified.data);

	/* It sees the new policy, not the one that is already installed. */
	assert(commit("accepted", accepted) >= 0);
	second = read_installed();
	verified = read_verified();
	assert(same(verified, second));
	assert(!same(second, first));
	free(verified.data);
	free(first.data);

	/* A policy it refuses is not installed. */
	write_file("verify.sh.refuse", "\n");
	assert(commit("refused", refused) < 0);
	installed = read_installed();
	verified = read_verified();
	assert(same(installed, second));
	assert(!same(verified, second));
	free(verified.data);
	free(installed.data);
	free(second.data);

	assert(chdir("/") == 0);
	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("Kernel policy verifier: 3 commits passed.\n");
	return 0;
}

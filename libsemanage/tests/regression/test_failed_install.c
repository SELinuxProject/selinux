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
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/selinux.h>
#include <semanage/semanage.h>

/*
 * A commit that fails while its files are installed or loaded has to leave
 * the files under etc/selinux as they were, like the module store.  The
 * load_policy program used here keeps a copy of the policy that it is asked
 * to load.  All paths are relative to the root of the test store, which is
 * the working directory.
 */

#define STORE "test"
#define INSTALLED "etc/selinux/" STORE
#define POLICY INSTALLED "/policy/policy.*"
#define FC_LOCAL INSTALLED "/contexts/files/file_contexts.local"
#define LOADED "load.sh.loaded"
#define CONTEXT "system_u:object_r:test_t:s0"

/* Keep what is to be loaded; fail while load.sh.refuse exists. */
static const char loader[] = "PATH=/usr/bin:/bin\n"
			     "rm -f \"$0.loaded\"\n"
			     "cp " POLICY " \"$0.loaded\" 2>/dev/null\n"
			     "test ! -e \"$0.refuse\"\n";

/* Have compiled file contexts as well: a copy stands for them. */
static const char conf[] =
	"module-store = direct\n"
	"relabel_store = false\n"
	"usepasswd = false\n"
	"[load_policy]\npath = /bin/sh\nargs = load.sh\n[end]\n"
	"[sefcontext_compile]\npath = /bin/cp\nargs = $@ $@.bin\n[end]\n";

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
	"(type test_t)"
	"(roletype system_r kernel_t)"
	"(roletype object_r test_t)"
	"(sidcontext kernel (system_u system_r kernel_t low_range))"
	"(allow kernel_t self (file (read)))"
	"(filecon \"/base\" any (system_u object_r test_t low_range))";

/* The module of the commit that fails. */
static const char rejected[] =
	"(allow kernel_t test_t (file (write)))"
	"(filecon \"/rejected\" any (system_u object_r test_t low_range))";

/* How the commit fails. */
enum failure {
	LOAD, /* the files are installed, load_policy fails */
	COPY, /* the last file cannot be installed */
	FIRST, /* load_policy fails for the first policy of the store */
};

static const char *const names[] = {
	"load_policy fails",
	"a file cannot be installed",
	"load_policy fails for the first policy",
};

/* A file under etc/selinux before the commit that fails. */
struct file {
	char *name;
	char *data;
	size_t len;
	bool found;
};

static struct file files[16];
static unsigned int num_files;
static bool saving;
static int failures;

static void check(bool ok, const char *what, const char *name)
{
	if (ok)
		return;
	printf("  %s%s\n", what, name);
	failures++;
}

static void write_file(const char *name, const char *text)
{
	FILE *fp = fopen(name, "w");

	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

/* The contents of a file, NULL if it does not exist. */
static char *read_file(const char *name, size_t *len)
{
	FILE *fp = fopen(name, "r");
	struct stat sb;
	char *data;

	if (!fp) {
		assert(errno == ENOENT);
		return NULL;
	}
	assert(fstat(fileno(fp), &sb) == 0);
	*len = sb.st_size;
	data = malloc(*len + 1);
	assert(data);
	assert(fread(data, 1, *len, fp) == *len);
	assert(fclose(fp) == 0);
	return data;
}

/* Save an installed file, or compare it with the one that was saved. */
static int visit(const char *name, const struct stat *sb, int flag,
		 struct FTW *ftw)
{
	struct file *f;
	char *data;
	size_t len;

	(void)sb;
	(void)ftw;
	if (flag != FTW_F)
		return 0;
	data = read_file(name, &len);
	assert(data);
	if (saving) {
		assert(num_files < sizeof(files) / sizeof(files[0]));
		f = &files[num_files++];
		f->name = strdup(name);
		assert(f->name);
		f->data = data;
		f->len = len;
		return 0;
	}
	for (f = files; f < files + num_files; f++)
		if (!strcmp(f->name, name))
			break;
	if (f == files + num_files) {
		check(false, "added: ", name);
	} else {
		f->found = true;
		check(f->len == len && !memcmp(f->data, data, len),
		      "changed: ", name);
	}
	free(data);
	return 0;
}

static void save_installed(void)
{
	saving = true;
	assert(nftw(INSTALLED, visit, 16, FTW_PHYS) == 0 || errno == ENOENT);
}

static void check_installed(void)
{
	struct file *f;

	saving = false;
	assert(nftw(INSTALLED, visit, 16, FTW_PHYS) == 0 || errno == ENOENT);
	for (f = files; f < files + num_files; f++)
		check(f->found, "removed: ", f->name);
}

/* The policy that load_policy was last run on is the installed one. */
static void check_loaded(void)
{
	char *loaded, *installed = NULL;
	size_t loaded_len, installed_len;
	glob_t g;
	bool ok;

	loaded = read_file(LOADED, &loaded_len);
	if (glob(POLICY, 0, NULL, &g) == 0) {
		assert(g.gl_pathc == 1);
		installed = read_file(g.gl_pathv[0], &installed_len);
		globfree(&g);
	}
	if (!loaded || !installed)
		ok = !loaded && !installed;
	else
		ok = loaded_len == installed_len &&
		     !memcmp(loaded, installed, loaded_len);
	check(ok, "loaded: ", "a policy that is not the installed one");
	free(loaded);
	free(installed);
}

static semanage_handle_t *connect_store(void)
{
	semanage_handle_t *sh = semanage_handle_create();

	assert(sh);
	/* The commits that fail report it; the test says what it finds. */
	semanage_msg_set_callback(sh, NULL, NULL);
	semanage_select_store(sh, STORE, SEMANAGE_CON_DIRECT);
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 1);
	semanage_set_check_contexts(sh, 0);
	assert(semanage_connect(sh) >= 0);
	return sh;
}

static semanage_handle_t *begin(void)
{
	semanage_handle_t *sh = connect_store();

	assert(semanage_begin_transaction(sh) >= 0);
	return sh;
}

static int commit(semanage_handle_t *sh)
{
	int rc = semanage_commit(sh);

	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	return rc;
}

static void install(semanage_handle_t *sh, const char *name, const char *cil)
{
	assert(semanage_module_install(sh, (char *)cil, strlen(cil), name,
				       "cil") >= 0);
}

/* A login and a file context: seusers and a new file_contexts.local. */
static void add_records(semanage_handle_t *sh)
{
	semanage_seuser_key_t *skey;
	semanage_seuser_t *seuser;
	semanage_fcontext_key_t *fkey;
	semanage_fcontext_t *fcontext;
	semanage_context_t *con;

	assert(semanage_seuser_key_create(sh, "rejected", &skey) >= 0);
	assert(semanage_seuser_create(sh, &seuser) >= 0);
	assert(semanage_seuser_set_name(sh, seuser, "rejected") >= 0);
	assert(semanage_seuser_set_sename(sh, seuser, "system_u") >= 0);
	assert(semanage_seuser_set_mlsrange(sh, seuser, "s0") >= 0);
	assert(semanage_seuser_modify_local(sh, skey, seuser) >= 0);
	semanage_seuser_free(seuser);
	semanage_seuser_key_free(skey);

	assert(semanage_fcontext_key_create(sh, "/local", SEMANAGE_FCONTEXT_ALL,
					    &fkey) >= 0);
	assert(semanage_fcontext_create(sh, &fcontext) >= 0);
	assert(semanage_fcontext_set_expr(sh, fcontext, "/local") >= 0);
	semanage_fcontext_set_type(fcontext, SEMANAGE_FCONTEXT_ALL);
	assert(semanage_context_from_string(sh, CONTEXT, &con) >= 0);
	assert(semanage_fcontext_set_con(sh, fcontext, con) >= 0);
	assert(semanage_fcontext_modify_local(sh, fkey, fcontext) >= 0);
	semanage_context_free(con);
	semanage_fcontext_free(fcontext);
	semanage_fcontext_key_free(fkey);
}

/* The number of modules in the store. */
static int count_modules(void)
{
	semanage_handle_t *sh = connect_store();
	semanage_module_info_t *modules = NULL;
	int i, num = -1;

	assert(semanage_module_list(sh, &modules, &num) >= 0);
	for (i = 0; i < num; i++)
		semanage_module_info_datum_destroy(
			semanage_module_list_nth(modules, i));
	free(modules);
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	return num;
}

static void test_failed_install(enum failure how)
{
	semanage_handle_t *sh;
	int num = 0;

	if (how != FIRST) {
		sh = begin();
		install(sh, "base", base);
		assert(commit(sh) >= 0);
		num = 1;
	}
	save_installed();
	check_loaded();

	/* The name that the copy of the last file is written to is taken. */
	if (how == COPY)
		assert(mkdir(INSTALLED "/seusers.tmp", 0700) == 0);
	else
		write_file("load.sh.refuse", "\n");

	sh = begin();
	if (how == FIRST)
		install(sh, "base", base);
	install(sh, "rejected", rejected);
	add_records(sh);
	assert(commit(sh) < 0);

	if (how == COPY)
		assert(rmdir(INSTALLED "/seusers.tmp") == 0);
	else
		assert(unlink("load.sh.refuse") == 0);

	/* Nothing of it is in the store, installed or loaded. */
	check(count_modules() == num, "the store: ", "its modules changed");
	check_installed();
	check_loaded();

	/* The same commit goes through without the failure. */
	sh = begin();
	if (how == FIRST)
		install(sh, "base", base);
	install(sh, "rejected", rejected);
	add_records(sh);
	check(commit(sh) >= 0, "the next commit: ", "fails");
	check(count_modules() == 2, "the next commit: ", "stores no module");
	check(access(FC_LOCAL, F_OK) == 0,
	      "the next commit: ", "installs no file");
	check_loaded();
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
	unsigned int i;
	int status, failed = 0;
	pid_t pid;

	setvbuf(stdout, NULL, _IOLBF, 0);
	for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		/* Each case in a process and in a store of its own. */
		fflush(stdout);
		pid = fork();
		assert(pid >= 0);
		if (!pid) {
			char root[] = "/tmp/semanage-failed-install-XXXXXX";
			char path[sizeof(root) + sizeof(INSTALLED) + 1];

			printf("Failed install, %s:\n", names[i]);
			assert(mkdtemp(root));
			assert(chdir(root) == 0);
			assert(mkdir("etc", 0700) == 0);
			assert(mkdir("etc/selinux", 0700) == 0);
			assert(mkdir("var", 0700) == 0);
			assert(mkdir("var/lib", 0700) == 0);
			assert(mkdir("var/lib/selinux", 0700) == 0);
			write_file("load.sh", loader);
			write_file("etc/selinux/semanage.conf", conf);
			assert(semanage_set_root(root) == 0);
			/* The store is the one whose policy is loaded. */
			snprintf(path, sizeof(path), "%s/" INSTALLED, root);
			assert(selinux_set_policy_root(path) == 0);

			test_failed_install(i);

			assert(chdir("/") == 0);
			assert(nftw(root, remove_entry, 16,
				    FTW_DEPTH | FTW_PHYS) == 0);
			fflush(stdout);
			_exit(failures ? 1 : 0);
		}
		assert(waitpid(pid, &status, 0) == pid);
		if (!WIFEXITED(status) || WEXITSTATUS(status))
			failed = 1;
	}

	if (failed) {
		printf("Failed install: FAILED.\n");
		return 1;
	}
	printf("Failed install: passed.\n");
	return 0;
}

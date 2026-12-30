/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <ftw.h>
#include <glob.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <selinux/selinux.h>
#include <semanage/semanage.h>

/*
 * A commit that fails while its files are installed or loaded has to leave
 * the files under etc/selinux as they were, like the module store.  The
 * load_policy program used here keeps a copy of the policy that it is asked
 * to load.  All paths are relative to the root of the test store, which is
 * the working directory.
 *
 * The files are the ones of before, not copies of them: a symbolic link is
 * one again, and a file has its ACL.  A file that the commit does not
 * install is not touched.
 *
 * Where the files cannot all be put back, the policy is not loaded once
 * more and the files of before the commit stay where they are kept.  The
 * next transaction puts them back when it begins, or does not begin: it
 * does not take a file that is missing for one that was not there, nor go
 * by a record that it cannot read.  The same holds for the store of before
 * the commit, where that could not be made the active one again.
 *
 * While the store of a commit that failed is the active one, a connection
 * can read it.  The store that is put back gets a commit number that is
 * higher than the one of the commit, so that no later commit has the number
 * under which such a connection has the records that were not committed.
 *
 * With a read-only store, the first commit to the writable one continues
 * from the commit number of the read-only store, which the writable store
 * of before does not have: it is found again all the same.
 *
 * The path substitutions that a transaction sets are one of these files.
 * A transaction that sets none leaves the installed ones alone, also when
 * its commit fails, and none begins while the files that an earlier one has
 * made to be installed cannot be removed.
 */

#define STORE "test"
#define INSTALLED "etc/selinux/" STORE
#define POLICY INSTALLED "/policy/policy.*"
#define FC INSTALLED "/contexts/files/file_contexts"
#define FC_LOCAL INSTALLED "/contexts/files/file_contexts.local"
#define FC_BIN FC ".bin"
#define SEUSERS INSTALLED "/seusers"
#define OTHER INSTALLED "/contexts/netfilter_contexts"
#define SAVED INSTALLED "/.semanage-prev"
#define RECORD SAVED "/record"
#define LINK SAVED "/link.tmp"
#define RELOAD INSTALLED "/.semanage-reload"
#define STORES "var/lib/selinux/" STORE
#define ACL "system.posix_acl_access"
#define SUBS INSTALLED "/contexts/files/file_contexts.subs"
#define OLD_SUBS "/old /srv/old\n"
#define NEW_SUBS "/new /srv/new\n"
#define STAGED "var/lib/selinux/final/" STORE
#define STAGED_SUBS \
	"var/lib/selinux/final/" STORE "/contexts/files/file_contexts.subs"
#define LOADED "load.sh.loaded"
#define RUNS "load.sh.runs"
#define HOOK "load.sh.hook"
#define CONTEXT "system_u:object_r:test_t:s0"
#define VENDOR_ROOT "/usr/lib/selinux"

/* Keep what is to be loaded and count the runs; run load.sh.hook if there
 * is one; fail while load.sh.refuse exists. */
static const char loader[] = "PATH=/usr/bin:/bin\n"
			     "echo run >> \"$0.runs\"\n"
			     "rm -f \"$0.loaded\"\n"
			     "cp " POLICY " \"$0.loaded\" 2>/dev/null\n"
			     "test ! -e \"$0.hook\" || . \"./$0.hook\"\n"
			     "test ! -e \"$0.refuse\"\n";

/* Have compiled file contexts as well: a copy stands for them. */
static const char conf[] =
	"module-store = direct\n"
	"relabel_store = false\n"
	"usepasswd = false\n"
	"[load_policy]\npath = /bin/sh\nargs = load.sh\n[end]\n"
	"[sefcontext_compile]\npath = /bin/cp\nargs = $@ $@.bin\n[end]\n";

static const char vendor_conf[] = "ro-store-root = " VENDOR_ROOT "\n";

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
	LOST, /* load_policy fails, a file of before is gone */
	BLOCKED, /* load_policy fails, a file cannot be put back */
	UNREADABLE, /* as BLOCKED, then the record cannot be read */
	STORE_STAYS, /* load_policy fails, the store cannot be moved back */
	NO_STORE, /* load_policy fails, the store of before is not there */
	READER, /* as STORE_STAYS, and a connection reads that store */
	FIRST_READER, /* as READER, for the first commit of the store */
	VENDOR, /* as BLOCKED, for the first commit after a read-only store */
	VENDOR_STORE, /* as STORE_STAYS, for that commit */
	VENDOR_OLD, /* as VENDOR, with the record that 3.12.2 has written */
	VENDOR_STORE_OLD, /* as VENDOR_STORE, with that record */
	VENDOR_CHANGED, /* as VENDOR_OLD, the read-only store has changed */
	VENDOR_STORE_CHANGED, /* as VENDOR_STORE_OLD, with that change */
	SUBS_ONLY, /* the path substitutions without another change */
	REFUSED, /* every load fails, also that of the policy of before */
	SIGNAL, /* the caller handles a signal while the policy is loaded */
	PENDING, /* as REFUSED, then a commit takes the record and loads none */
};

static const char *const names[] = {
	"load_policy fails",
	"a file cannot be installed",
	"load_policy fails for the first policy",
	"load_policy fails and a file of before is lost",
	"load_policy fails and a file cannot be put back",
	"the record of the files of before cannot be read",
	"load_policy fails and the store of the commit stays",
	"load_policy fails and the store of before is not put back",
	"the store of the commit stays and is read",
	"the store of the first commit stays and is read",
	"the files are not put back after the first commit to a writable store",
	"the store of the first commit to a writable store stays",
	"the files are not put back and the record is one of 3.12.2",
	"the store stays and the record is one of 3.12.2",
	"the record is one of 3.12.2 for another read-only store",
	"the store stays and the record is for another read-only store",
	"only the path substitutions are set",
	"load_policy refuses every load",
	"a signal arrives while load_policy runs",
	"a load is left when the record of the files of before is gone",
};

/* A file under etc/selinux before the commit that fails. */
struct file {
	char *name;
	char *data;
	size_t len;
	ino_t ino;
	bool found;
};

/* user::rw-, user:12345:---, group::r--, mask::r--, other::r-- */
static const unsigned char acl[] = {
	2,    0,    0,	  0,	1,    0,    6,	  0,	0xff, 0xff, 0xff,
	0xff, 2,    0,	  0,	0,    0x39, 0x30, 0,	0,    4,    0,
	4,    0,    0xff, 0xff, 0xff, 0xff, 0x10, 0,	4,    0,    0xff,
	0xff, 0xff, 0xff, 0x20, 0,    4,    0,	  0xff, 0xff, 0xff, 0xff,
};

static struct file files[16];
static unsigned int num_files;
static bool saving;
static const char *replaced;
static bool have_acl;
static int failures;
static const char *store_root;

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

/* The contents of a file, or where a symbolic link leads to; NULL if it
 * does not exist. */
static char *read_file(const char *name, size_t *len)
{
	FILE *fp;
	struct stat sb;
	char *data;
	ssize_t n;

	if (lstat(name, &sb) == 0 && S_ISLNK(sb.st_mode)) {
		data = malloc(sb.st_size + 1);
		assert(data);
		n = readlink(name, data, sb.st_size + 1);
		assert(n == sb.st_size);
		data[n] = '\0';
		*len = n;
		return data;
	}
	fp = fopen(name, "r");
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
	data[*len] = '\0';
	return data;
}

/* Save an installed file, or compare it with the one that was saved. */
static int visit(const char *name, const struct stat *sb, int flag,
		 struct FTW *ftw)
{
	struct file *f;
	char *data;
	size_t len;

	(void)ftw;
	if (flag != FTW_F && flag != FTW_SL)
		return 0;
	/* what a commit keeps until the policy of before is loaded again,
	 * and the note of a load that is still to be made */
	if (!strncmp(name, SAVED "/", sizeof(SAVED)) || !strcmp(name, RELOAD))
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
		f->ino = sb->st_ino;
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
		/* the file itself, unless the test has made another */
		if (!replaced || strcmp(name, replaced) != 0)
			check(f->ino == sb->st_ino, "a copy: ", name);
	}
	free(data);
	return 0;
}

static void save_installed(void)
{
	saving = true;
	assert(nftw(INSTALLED, visit, 16, FTW_PHYS) == 0 || errno == ENOENT);
}

/* Commits were made since: the files to compare with are the ones now. */
static void save_installed_again(void)
{
	struct file *f;

	for (f = files; f < files + num_files; f++) {
		free(f->name);
		free(f->data);
	}
	num_files = 0;
	save_installed();
}

static void check_installed(void)
{
	struct file *f;

	saving = false;
	for (f = files; f < files + num_files; f++)
		f->found = false;
	assert(nftw(INSTALLED, visit, 16, FTW_PHYS) == 0 || errno == ENOENT);
	for (f = files; f < files + num_files; f++)
		check(f->found, "removed: ", f->name);
}

/* How often load_policy was run. */
static unsigned int runs(void)
{
	size_t len;
	char *data = read_file(RUNS, &len);
	unsigned int num = 0;
	size_t i;

	for (i = 0; data && i < len; i++)
		if (data[i] == '\n')
			num++;
	free(data);
	return num;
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

/* The messages of the library while the test wants to look at them. */
static char told[8192];
static bool listening;

__attribute__((format(printf, 3, 4))) static void
listen(void *arg, semanage_handle_t *sh, const char *fmt, ...)
{
	size_t len = strlen(told);
	va_list ap;

	(void)arg;
	(void)sh;
	va_start(ap, fmt);
	vsnprintf(told + len, sizeof(told) - len, fmt, ap);
	va_end(ap);
	len = strlen(told);
	snprintf(told + len, sizeof(told) - len, "\n");
}

static semanage_handle_t *connect_store(void)
{
	semanage_handle_t *sh = semanage_handle_create();

	assert(sh);
	/* The commits that fail report it; the test says what it finds. */
	if (listening)
		semanage_msg_set_callback(sh, listen, NULL);
	else if (!getenv("VERBOSE"))
		semanage_msg_set_callback(sh, NULL, NULL);
	semanage_select_store(sh, STORE, SEMANAGE_CON_DIRECT);
	if (store_root)
		semanage_set_store_root(sh, store_root);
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

/* Whether a transaction can begin. */
static bool can_begin(void)
{
	semanage_handle_t *sh = connect_store();
	bool ok = semanage_begin_transaction(sh) >= 0;

	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	return ok;
}

/* Whether a file has the ACL that the test gives one. */
static bool acl_of(const char *name)
{
	unsigned char value[sizeof(acl) + 1];

	return getxattr(name, ACL, value, sizeof(value)) == sizeof(acl) &&
	       !memcmp(value, acl, sizeof(acl));
}

/* The number of the commit that the active store is of. */
static int serial(void)
{
	size_t len;
	char *data = read_file(STORES "/active/commit_num", &len);
	int number = data ? atoi(data) : -1;

	free(data);
	return number;
}

static mode_t mode_of(const char *name)
{
	struct stat sb;

	assert(stat(name, &sb) == 0);
	return sb.st_mode & 07777;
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

static void add_fcontext(semanage_handle_t *sh, const char *expr)
{
	semanage_fcontext_key_t *fkey;
	semanage_fcontext_t *fcontext;
	semanage_context_t *con;

	assert(semanage_fcontext_key_create(sh, expr, SEMANAGE_FCONTEXT_ALL,
					    &fkey) >= 0);
	assert(semanage_fcontext_create(sh, &fcontext) >= 0);
	assert(semanage_fcontext_set_expr(sh, fcontext, expr) >= 0);
	semanage_fcontext_set_type(fcontext, SEMANAGE_FCONTEXT_ALL);
	assert(semanage_context_from_string(sh, CONTEXT, &con) >= 0);
	assert(semanage_fcontext_set_con(sh, fcontext, con) >= 0);
	assert(semanage_fcontext_modify_local(sh, fkey, fcontext) >= 0);
	semanage_context_free(con);
	semanage_fcontext_free(fcontext);
	semanage_fcontext_key_free(fkey);
}

/* Whether a connection finds a local file context. */
static bool has_fcontext(semanage_handle_t *sh, const char *expr)
{
	semanage_fcontext_t **list = NULL;
	unsigned int i, count = 0;
	bool found = false;

	assert(semanage_fcontext_list_local(sh, &list, &count) >= 0);
	for (i = 0; i < count; i++) {
		if (!strcmp(semanage_fcontext_get_expr(list[i]), expr))
			found = true;
		semanage_fcontext_free(list[i]);
	}
	free(list);
	return found;
}

/* A login and a file context: seusers and a new file_contexts.local. */
static void add_records(semanage_handle_t *sh)
{
	semanage_seuser_key_t *skey;
	semanage_seuser_t *seuser;

	assert(semanage_seuser_key_create(sh, "rejected", &skey) >= 0);
	assert(semanage_seuser_create(sh, &seuser) >= 0);
	assert(semanage_seuser_set_name(sh, seuser, "rejected") >= 0);
	assert(semanage_seuser_set_sename(sh, seuser, "system_u") >= 0);
	assert(semanage_seuser_set_mlsrange(sh, seuser, "s0") >= 0);
	assert(semanage_seuser_modify_local(sh, skey, seuser) >= 0);
	semanage_seuser_free(seuser);
	semanage_seuser_key_free(skey);

	add_fcontext(sh, "/local");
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

static void check_subs(const char *text)
{
	size_t len = 0;
	char *data = read_file(SUBS, &len);

	check(data && len == strlen(text) && !memcmp(data, text, len),
	      "not as they were set: ", SUBS);
	free(data);
}

static void test_failed_install(enum failure how)
{
	semanage_handle_t *sh;
	int num = 0;

	if (how != FIRST) {
		sh = begin();
		install(sh, "base", base);
		assert(semanage_fcontext_set_subs(sh, OLD_SUBS) >= 0);
		assert(commit(sh) >= 0);
		num = 1;
		/* not the mode that a commit gives the files */
		assert(chmod(FC, 0600) == 0);
		/* nor are these what it makes: an ACL that keeps a user out
		 * where the file system has ACLs, a symbolic link for a
		 * file that the commit installs, and one for a file that
		 * it does not install */
		have_acl = setxattr(FC_BIN, ACL, acl, sizeof(acl), 0) == 0;
		assert(rename(SEUSERS, SEUSERS ".real") == 0);
		assert(symlink("seusers.real", SEUSERS) == 0);
		write_file(OTHER ".real", "# none\n");
		assert(symlink("netfilter_contexts.real", OTHER) == 0);
		/* and a file that has another name beside one of them */
		write_file(FC "~prev", "# not of a commit\n");
	}
	save_installed();
	check_loaded();

	/* The name that the copy of the last file is written to is taken. */
	if (how == COPY)
		assert(mkdir(INSTALLED "/seusers~tmp", 0700) == 0);
	else
		write_file("load.sh.refuse", "\n");

	sh = begin();
	if (how == FIRST)
		install(sh, "base", base);
	install(sh, "rejected", rejected);
	add_records(sh);
	assert(semanage_fcontext_set_subs(sh, NEW_SUBS) >= 0);
	assert(commit(sh) < 0);

	if (how == COPY)
		assert(rmdir(INSTALLED "/seusers~tmp") == 0);
	else
		assert(unlink("load.sh.refuse") == 0);

	/* Nothing of it is in the store, installed or loaded. */
	check(count_modules() == num, "the store: ", "its modules changed");
	check_installed();
	/* A first commit has no policy to load again: nothing is left to
	 * do for the next transaction, which could not load one either. */
	if (how == FIRST)
		check(runs() == 1 && access(SAVED, F_OK) != 0,
		      "the first commit: ", "has a policy to load again");
	else
		check_loaded();
	if (how != FIRST)
		check(mode_of(FC) == 0600, "another mode: ", FC);
	if (have_acl)
		check(acl_of(FC_BIN), "another ACL: ", FC_BIN);

	/* The same commit goes through without the failure. */
	sh = begin();
	if (how == FIRST)
		install(sh, "base", base);
	install(sh, "rejected", rejected);
	add_records(sh);
	assert(semanage_fcontext_set_subs(sh, NEW_SUBS) >= 0);
	check(commit(sh) >= 0, "the next commit: ", "fails");
	check(count_modules() == 2, "the next commit: ", "stores no module");
	check(access(FC_LOCAL, F_OK) == 0,
	      "the next commit: ", "installs no file");
	check_subs(NEW_SUBS);
	check_loaded();
	check(access(SAVED, F_OK) != 0 && errno == ENOENT,
	      "the next commit: ", "leaves the files of before");
}

/* The installed path substitutions are a link to a file that the test has
 * made, with the first ones that it has set. */
static void check_same_subs(const struct stat *link, const struct stat *real)
{
	struct stat sb;
	size_t len = 0;
	char *data = read_file(SUBS ".real", &len);

	check(lstat(SUBS, &sb) == 0 && S_ISLNK(sb.st_mode) &&
		      sb.st_ino == link->st_ino,
	      "not the link that it was: ", SUBS);
	check(stat(SUBS, &sb) == 0 && sb.st_ino == real->st_ino,
	      "not the file that it was: ", SUBS ".real");
	check(data && len == strlen(OLD_SUBS) && !memcmp(data, OLD_SUBS, len),
	      "not as they were set: ", SUBS ".real");
	free(data);
	if (have_acl)
		check(acl_of(SUBS ".real"), "another ACL: ", SUBS ".real");
}

/* The path substitutions go with the transaction that sets them. */
static void test_subs(void)
{
	semanage_handle_t *sh;
	unsigned int before;
	struct rlimit limit, small;
	struct stat link, real;

	sh = begin();
	install(sh, "base", base);
	assert(semanage_fcontext_set_subs(sh, OLD_SUBS) >= 0);
	check(access(SUBS, F_OK) != 0, "installed before the commit: ", SUBS);
	assert(commit(sh) >= 0);
	check_subs(OLD_SUBS);
	before = runs();

	/* Not those of a transaction that is abandoned. */
	sh = begin();
	assert(semanage_fcontext_set_subs(sh, NEW_SUBS) >= 0);
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	check_subs(OLD_SUBS);
	sh = begin();
	assert(commit(sh) >= 0);
	check_subs(OLD_SUBS);

	/* Alone, they are installed, and there is no policy to load. */
	sh = begin();
	assert(semanage_fcontext_set_subs(sh, NEW_SUBS) >= 0);
	assert(commit(sh) >= 0);
	check_subs(NEW_SUBS);
	check(runs() == before, "loaded: ", "the policy, which is the same");

	/* The commit works with the ones of its transaction: it fails for
	 * a rule that it does not take, and leaves the installed ones. */
	sh = begin();
	assert(semanage_fcontext_set_subs(sh, "/a*b /srv/new\n") >= 0);
	check(commit(sh) < 0, "the commit: ", "does not read what was set");
	check_subs(NEW_SUBS);

	/* A call that cannot write all of them leaves what was set before
	 * it, which is what the commit then installs. */
	sh = begin();
	assert(semanage_fcontext_set_subs(sh, OLD_SUBS) >= 0);
	assert(signal(SIGXFSZ, SIG_IGN) != SIG_ERR);
	assert(getrlimit(RLIMIT_FSIZE, &limit) == 0);
	small = limit;
	small.rlim_cur = 1;
	assert(setrlimit(RLIMIT_FSIZE, &small) == 0);
	errno = 0;
	check(semanage_fcontext_set_subs(sh, NEW_SUBS) < 0 && errno == EFBIG,
	      "set: ", "path substitutions that could not be written");
	assert(setrlimit(RLIMIT_FSIZE, &limit) == 0);
	assert(signal(SIGXFSZ, SIG_DFL) != SIG_ERR);
	check(access(STAGED_SUBS "~new", F_OK) != 0 && errno == ENOENT,
	      "left behind: ", STAGED_SUBS "~new");
	assert(commit(sh) >= 0);
	check_subs(OLD_SUBS);
	check(access(SUBS "~new", F_OK) != 0, "installed: ", SUBS "~new");

	/* A commit that sets none and fails after the files are installed
	 * does not put back what it has not installed: the installed ones
	 * are the same symbolic link and the same file with its ACL, and
	 * still are when the next transaction has begun. */
	assert(rename(SUBS, SUBS ".real") == 0);
	assert(symlink("file_contexts.subs.real", SUBS) == 0);
	have_acl = setxattr(SUBS ".real", ACL, acl, sizeof(acl), 0) == 0;
	assert(lstat(SUBS, &link) == 0 && stat(SUBS, &real) == 0);
	write_file("load.sh.refuse", "\n");
	sh = begin();
	install(sh, "rejected", rejected);
	assert(commit(sh) < 0);
	assert(unlink("load.sh.refuse") == 0);
	check_same_subs(&link, &real);
	sh = begin();
	check_same_subs(&link, &real);
	assert(commit(sh) >= 0);
	check_same_subs(&link, &real);

	/* The files that a commit which failed has made stay until the
	 * next transaction begins, and that does not begin with them: not
	 * where a directory beside them cannot be read, which root can. */
	if (geteuid() == 0)
		return;
	write_file("load.sh.refuse", "\n");
	sh = begin();
	install(sh, "rejected", rejected);
	assert(semanage_fcontext_set_subs(sh, NEW_SUBS) >= 0);
	assert(commit(sh) < 0);
	assert(unlink("load.sh.refuse") == 0);
	assert(access(STAGED_SUBS, F_OK) == 0);
	assert(mkdir(STAGED "/unreadable", 0) == 0);
	check(!can_begin(), "a transaction begins: ",
	      "the files of an earlier one cannot be removed");
	assert(rmdir(STAGED "/unreadable") == 0);
	sh = begin();
	install(sh, "other", "(type other_t)");
	check(commit(sh) >= 0, "the next commit: ", "fails");
	check_same_subs(&link, &real);
}

/* The commit that fails. */
static void rejected_commit(void)
{
	semanage_handle_t *sh = begin();

	install(sh, "rejected", rejected);
	add_records(sh);
	assert(semanage_fcontext_set_subs(sh, NEW_SUBS) >= 0);
	assert(commit(sh) < 0);
}

/* What is told about a record that cannot be read or that is none: to keep
 * what is there, and nothing that goes by the lines of that record. */
static void check_no_record_told(const char *name)
{
	check(strstr(told, "could not be read or is not valid") &&
		      strstr(told, "Nothing has been restored") &&
		      strstr(told, "Keep the directory") &&
		      strstr(told, SAVED " and all of its files"),
	      "the messages do not say to keep the files of before: ", name);
	check(!strstr(told, "by hand") && !strstr(told, "lists them") &&
		      !strstr(told, "\"kept\"") &&
		      !strstr(told, "\"absent\"") &&
		      !strstr(told, "semodule -B"),
	      "the messages say to go by a record that is none: ", name);
}

/* The files cannot all be put back after the commit has failed. */
static void test_incomplete(enum failure how)
{
	semanage_handle_t *sh;
	unsigned int before;
	struct file *f;
	char *data;
	size_t len;

	sh = begin();
	install(sh, "base", base);
	assert(semanage_fcontext_set_subs(sh, OLD_SUBS) >= 0);
	assert(commit(sh) >= 0);
	save_installed();
	check_loaded();
	before = runs();

	/* load_policy runs when the files are installed: have it remove a
	 * file of before, or take the name that a file is put back by,
	 * before it fails. */
	write_file("load.sh.refuse", "\n");
	if (how == LOST)
		write_file(HOOK, "rm " SAVED "/contexts/files/file_contexts\n");
	else
		write_file(HOOK, "mkdir " LINK "\n");
	rejected_commit();
	assert(unlink(HOOK) == 0);
	assert(unlink("load.sh.refuse") == 0);

	check(count_modules() == 1, "the store: ", "its modules changed");
	check(runs() == before + 1,
	      "loaded: ", "a policy, after files could not be put back");
	check(access(RECORD, F_OK) == 0,
	      "the record of the files of before: ", "removed");
	data = read_file(FC, &len);
	check(data && memmem(data, len, "/rejected", 9),
	      "put back, with others that were not: ", FC);
	free(data);

	if (how == LOST) {
		/* The file is not taken for one that was not there, the
		 * other files are not put back without it, and nothing is
		 * loaded. */
		check(!can_begin(),
		      "a transaction begins: ", "a file of before is missing");
		check(runs() == before + 1,
		      "loaded: ", "a policy, with a file that is not known");
		check(access(FC_LOCAL, F_OK) == 0,
		      "put back, with a file that is not known: ", FC_LOCAL);

		/* Nor is something else taken for the file. */
		assert(mkdir(SAVED "/contexts/files/file_contexts", 0700) == 0);
		check(!can_begin(), "a transaction begins: ",
		      "a file of before is a directory");
		assert(rmdir(SAVED "/contexts/files/file_contexts") == 0);
		check(access(FC_LOCAL, F_OK) == 0,
		      "put back, with a file that is none: ", FC_LOCAL);

		/* The administrator has the file from elsewhere. */
		for (f = files; f < files + num_files; f++)
			if (!strcmp(f->name, FC))
				break;
		assert(f < files + num_files);
		write_file(SAVED "/contexts/files/file_contexts", f->data);
		replaced = FC;
	} else if (how == UNREADABLE) {
		assert(rmdir(LINK) == 0);
		data = read_file(RECORD, &len);
		assert(data);

		/* What cannot be read is not taken for nothing. */
		write_file(RECORD, "");
		check(!can_begin(),
		      "a transaction begins: ", "the record is empty");
		write_file(RECORD, "commit 1x 2\nend\n");
		check(!can_begin(), "a transaction begins: ",
		      "the record has no commit numbers");
		write_file(RECORD, "commit 1 2\nkept /nothing\nend\n");
		check(!can_begin(), "a transaction begins: ",
		      "the record names a file that is not installed");
		write_file(RECORD, "commit 1 2\n"
				   "kept /contexts/files/file_contexts\n"
				   "absent /contexts/files/file_contexts\n"
				   "end\n");
		check(!can_begin(), "a transaction begins: ",
		      "the record names a file twice");
		/* cut short: the files that it names would be put back
		 * and the others left as the commit has made them */
		assert(len > 4 && !strcmp(data + len - 4, "end\n"));
		data[len - 4] = '\0';
		write_file(RECORD, data);
		told[0] = '\0';
		listening = true;
		check(!can_begin(),
		      "a transaction begins: ", "the record has no end");
		listening = false;
		check_no_record_told("is not valid");
		strcpy(data + len - 4, "end\n");
		assert(unlink(RECORD) == 0);
		assert(mkdir(RECORD, 0700) == 0);
		told[0] = '\0';
		listening = true;
		check(!can_begin(),
		      "a transaction begins: ", "the record cannot be read");
		listening = false;
		check_no_record_told("cannot be read");
		assert(rmdir(RECORD) == 0);

		/* Nor are files that cannot be looked at. */
		write_file(RECORD, data);
		free(data);
		assert(rename(SAVED "/contexts", SAVED "/contexts.away") == 0);
		write_file(SAVED "/contexts", "");
		told[0] = '\0';
		listening = true;
		check(!can_begin(), "a transaction begins: ",
		      "the files of before cannot be looked at");
		listening = false;
		/* this record is one to go by */
		check(strstr(told, "by hand") &&
			      strstr(told, RECORD " lists them") &&
			      !strstr(told, "is not valid"),
		      "the messages for files that cannot be put back: ",
		      "do not say what to do by hand");
		assert(unlink(SAVED "/contexts") == 0);
		assert(rename(SAVED "/contexts.away", SAVED "/contexts") == 0);

		check(runs() == before + 1, "loaded: ",
		      "a policy, with a record that cannot be read");
		data = read_file(FC, &len);
		check(data && memmem(data, len, "/rejected", 9),
		      "put back, with a record that cannot be read: ", FC);
		free(data);
	} else {
		assert(rmdir(LINK) == 0);
	}

	/* The next transaction puts the files back before it does anything
	 * else, also those that it has no file for itself. */
	sh = begin();
	check_installed();
	check_loaded();
	check(runs() == before + 2, "not loaded: ", "the policy of before");
	check(access(SAVED, F_OK) != 0 && errno == ENOENT,
	      "the next transaction: ", "leaves the files of before");
	install(sh, "other", "(type other_t)");
	check(commit(sh) >= 0, "the next commit: ", "fails");
	check(count_modules() == 2, "the next commit: ", "stores no module");
	check(access(FC_LOCAL, F_OK) != 0 && errno == ENOENT,
	      "left from the commit that failed: ", FC_LOCAL);
	/* It sets no path substitutions: those of the commit that failed
	 * are put back all the same. */
	check_subs(OLD_SUBS);
	check_loaded();

	/* The same commit goes through without the failure. */
	sh = begin();
	install(sh, "rejected", rejected);
	add_records(sh);
	check(commit(sh) >= 0, "the same commit: ", "fails");
	check(count_modules() == 3, "the same commit: ", "stores no module");
	check_loaded();
	check(access(SAVED, F_OK) != 0 && errno == ENOENT,
	      "the same commit: ", "leaves the files of before");
}

/* The store of before cannot be made the active one again after the commit
 * has failed: the active one is that of the commit, with its number, or
 * there is none. */
static void test_store(enum failure how)
{
	semanage_handle_t *sh;
	unsigned int before;
	char *data;
	size_t len;

	sh = begin();
	install(sh, "base", base);
	assert(commit(sh) >= 0);
	save_installed();
	check_loaded();
	before = runs();
	assert(serial() == 1);

	/* load_policy runs when the store of the commit is the active one:
	 * have it take the store of before away, and where the store of
	 * the commit is to stay, also take the name that it goes back to. */
	write_file("load.sh.refuse", "\n");
	if (how == STORE_STAYS)
		write_file(HOOK, "mkdir -p " STORES "/tmp/taken\n"
				 "mv " STORES "/previous " STORES "/away\n");
	else
		write_file(HOOK, "mv " STORES "/previous " STORES "/away\n");
	rejected_commit();
	assert(unlink(HOOK) == 0);
	assert(unlink("load.sh.refuse") == 0);

	if (how == STORE_STAYS)
		check(serial() == 2, "the active store: ",
		      "is not the one of the commit that failed");
	else
		check(access(STORES "/active", F_OK) != 0 && errno == ENOENT,
		      "the active store: ", "is there");
	check(access(RECORD, F_OK) == 0,
	      "the record of the files of before: ", "removed");

	/* The commit was not made, whatever the number of the active store
	 * says: no transaction begins on it, or on a new store, with the
	 * files that it has installed. */
	check(!can_begin(),
	      "a transaction begins: ", "the store of before is not there");
	check(runs() == before + 1,
	      "loaded: ", "a policy, without the store of before");
	data = read_file(FC, &len);
	check(data && memmem(data, len, "/rejected", 9),
	      "put back, without the store of before: ", FC);
	free(data);
	check(access(RECORD, F_OK) == 0, "the record of the files of before: ",
	      "removed by a transaction that did not begin");

	/* The next transaction puts the store and the files back before it
	 * does anything else. */
	assert(rename(STORES "/away", STORES "/previous") == 0);
	/* One that was stopped when it had given the store of before its
	 * new number is done again from there. */
	if (how == STORE_STAYS)
		write_file(STORES "/previous/commit_num", "3");
	sh = begin();
	check_installed();
	check_loaded();
	check(runs() == before + 2, "not loaded: ", "the policy of before");
	check(access(SAVED, F_OK) != 0 && errno == ENOENT,
	      "the next transaction: ", "leaves the files of before");
	install(sh, "other", "(type other_t)");
	check(commit(sh) >= 0, "the next commit: ", "fails");
	check(count_modules() == 2,
	      "the next commit: ", "is not made on the store of before");
	/* The number of the commit that failed is not used again where its
	 * store could be read. */
	check(serial() == (how == STORE_STAYS ? 4 : 2),
	      "the next commit: ", "has another number");
	check(access(FC_LOCAL, F_OK) != 0 && errno == ENOENT,
	      "left from the commit that failed: ", FC_LOCAL);
	check_loaded();
}

/* The store of the commit that failed is the active one until the next
 * transaction begins, and connections read it. */
static void test_reader(void)
{
	semanage_handle_t *sh, *reader, *writer;

	sh = begin();
	install(sh, "base", base);
	add_fcontext(sh, "/prior");
	assert(commit(sh) >= 0);
	assert(serial() == 1);

	write_file("load.sh.refuse", "\n");
	write_file(HOOK, "mkdir -p " STORES "/tmp/taken\n");
	rejected_commit();
	assert(unlink(HOOK) == 0);
	assert(unlink("load.sh.refuse") == 0);
	assert(serial() == 2);

	/* What they find there is the store of that commit. */
	reader = connect_store();
	writer = connect_store();
	assert(has_fcontext(reader, "/local"));
	assert(has_fcontext(writer, "/local"));

	/* The next transaction is made on the store of before. */
	sh = begin();
	add_fcontext(sh, "/good");
	check(commit(sh) >= 0, "the next commit: ", "fails");
	check(serial() == 4, "the next commit: ", "has another number");

	/* A connection that has read the other store finds its records. */
	check(has_fcontext(reader, "/good") && has_fcontext(reader, "/prior"),
	      "a connection that has read the commit that failed: ",
	      "does not find the records of the next commit");
	check(!has_fcontext(reader, "/local"),
	      "a connection that has read the commit that failed: ",
	      "still finds its records");
	assert(semanage_disconnect(reader) >= 0);
	semanage_handle_destroy(reader);

	/* Nor does a transaction of such a connection write what it has
	 * read then, in the place of what was committed since. */
	assert(semanage_begin_transaction(writer) >= 0);
	add_fcontext(writer, "/mine");
	check(commit(writer) >= 0, "the commit of that connection: ", "fails");
	reader = connect_store();
	check(has_fcontext(reader, "/prior") && has_fcontext(reader, "/mine"),
	      "the commit of that connection: ", "loses its records");
	check(has_fcontext(reader, "/good"), "the commit of that connection: ",
	      "loses the records of the commit before it");
	check(!has_fcontext(reader, "/local"),
	      "the commit of that connection: ",
	      "writes the records of the commit that failed");
	assert(semanage_disconnect(reader) >= 0);
	semanage_handle_destroy(reader);
}

/* Whether SELinux is enabled, as the library is told: where it is not, a
 * handle loads no policy unless the caller says so. */
static int enabled = 1;

int __wrap_is_selinux_enabled(void);
int __wrap_is_selinux_enabled(void)
{
	return enabled;
}

/* Fail the next move of the store of before to its place, once. */
static bool fail_back;
/* Fail the next move of a record of kept files to its place, once. */
static bool fail_record;

int __real_rename(const char *from, const char *to);
int __wrap_rename(const char *from, const char *to);
int __wrap_rename(const char *from, const char *to)
{
	size_t len = strlen(from), suffix = strlen("/previous");

	if (fail_back && len > suffix &&
	    !strcmp(from + len - suffix, "/previous")) {
		fail_back = false;
		errno = EIO;
		return -1;
	}
	suffix = strlen("/record.tmp");
	if (fail_record && len > suffix &&
	    !strcmp(from + len - suffix, "/record.tmp")) {
		fail_record = false;
		errno = EIO;
		return -1;
	}
	return __real_rename(from, to);
}

/* The first commit of a store is the one that fails and stays, and the store
 * of before it has no commit number.  The transaction that puts it back is
 * stopped when it has given that store its new number and has moved the
 * store of the commit away. */
static void test_first_reader(void)
{
	semanage_handle_t *sh, *reader, *writer;

	write_file("load.sh.refuse", "\n");
	write_file(HOOK, "mkdir -p " STORES "/tmp/taken\n");
	sh = begin();
	install(sh, "base", base);
	add_fcontext(sh, "/local");
	assert(commit(sh) < 0);
	assert(unlink(HOOK) == 0);
	assert(unlink("load.sh.refuse") == 0);
	assert(serial() == 1);

	reader = connect_store();
	writer = connect_store();
	assert(has_fcontext(reader, "/local"));
	assert(has_fcontext(writer, "/local"));

	fail_back = true;
	check(!can_begin(),
	      "a transaction begins: ", "the store of before is not put back");
	assert(!fail_back);
	check(access(STORES "/previous", F_OK) == 0,
	      "the store of before: ", "is gone");

	/* The next one takes that store, and not the empty one that is
	 * made where there is no active store. */
	sh = begin();
	install(sh, "base", base);
	add_fcontext(sh, "/good");
	check(commit(sh) >= 0, "the next commit: ", "fails");
	check(serial() == 3,
	      "the next commit: ", "has the number of the one that failed");
	check(access(STORES "/previous", F_OK) != 0 && errno == ENOENT,
	      "the store of before: ", "is left where it was moved");

	check(has_fcontext(reader, "/good"),
	      "a connection that has read the commit that failed: ",
	      "does not find the records of the next commit");
	check(!has_fcontext(reader, "/local"),
	      "a connection that has read the commit that failed: ",
	      "still finds its records");
	assert(semanage_disconnect(reader) >= 0);
	semanage_handle_destroy(reader);

	assert(semanage_begin_transaction(writer) >= 0);
	add_fcontext(writer, "/mine");
	check(commit(writer) >= 0, "the commit of that connection: ", "fails");
	reader = connect_store();
	check(has_fcontext(reader, "/mine"),
	      "the commit of that connection: ", "loses its records");
	check(has_fcontext(reader, "/good"), "the commit of that connection: ",
	      "loses the records of the commit before it");
	check(!has_fcontext(reader, "/local"),
	      "the commit of that connection: ",
	      "writes the records of the commit that failed");
	assert(semanage_disconnect(reader) >= 0);
	semanage_handle_destroy(reader);
}

/* The vendor: one commit to the store that becomes the read-only one.  The
 * paths of a store are set once in a process, so this is one of its own. */
static void commit_vendor_store(void)
{
	semanage_handle_t *sh;
	int status;
	pid_t pid;

	fflush(stdout);
	pid = fork();
	assert(pid >= 0);
	if (!pid) {
		store_root = VENDOR_ROOT;
		sh = begin();
		install(sh, "base", base);
		assert(semanage_fcontext_set_subs(sh, OLD_SUBS) >= 0);
		assert(commit(sh) >= 0);
		_exit(0);
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/* Make the record of a commit that failed the one that 3.12.2 has written
 * for it: the store of before is named by the number of the read-only store,
 * which the commit has counted from, and has none itself. */
static void write_old_record(void)
{
	size_t len;
	char *data = read_file(RECORD, &len);
	FILE *fp;

	assert(data && !strncmp(data, "commit 0 2\n", 11));
	data[7] = '1';
	fp = fopen(RECORD, "w");
	assert(fp);
	assert(fwrite(data, 1, len, fp) == len);
	assert(fclose(fp) == 0);
	free(data);
}

static int remove_entry(const char *name, const struct stat *sb, int flag,
			struct FTW *ftw)
{
	(void)sb;
	(void)flag;
	(void)ftw;
	return remove(name);
}

/* What the message says to do for the installed files, to go on with the
 * store of before the commit: the record names them. */
static void put_back_by_hand(void)
{
	size_t len;
	char *data = read_file(RECORD, &len);
	char *line, *next = NULL;
	char from[PATH_MAX], to[PATH_MAX];

	assert(data);
	for (line = strtok_r(data, "\n", &next); line;
	     line = strtok_r(NULL, "\n", &next)) {
		if (!strncmp(line, "kept ", 5) ||
		    !strncmp(line, "higher ", 7)) {
			line = strchr(line, ' ') + 1;
			snprintf(from, sizeof(from), SAVED "%s", line);
			snprintf(to, sizeof(to), INSTALLED "%s", line);
			assert(rename(from, to) == 0);
		} else if (!strncmp(line, "absent ", 7)) {
			snprintf(to, sizeof(to), INSTALLED "%s", line + 7);
			assert(unlink(to) == 0 || errno == ENOENT);
		}
	}
	free(data);
}

/* The record names a store that is not found, and the library cannot tell
 * that it is one of 3.12.2: no transaction begins, the messages say what
 * is there and what to do, and doing that works.  The store of before is
 * the one to go on with.  With @stays, the store of the commit is still the
 * active one and its files are the installed ones. */
static void test_by_hand(bool stays)
{
	semanage_handle_t *sh;
	bool begins;

	told[0] = '\0';
	listening = true;
	begins = can_begin();
	listening = false;
	check(!begins,
	      "a transaction begins: ", "the store of before is not known");
	check(strstr(told, "commit number 1 by the one with number 2") &&
		      strstr(told,
			     stays ? STORES "/active has commit number 2" :
				     STORES "/active has no commit number") &&
		      strstr(told, stays ? STORES
					   "/previous has no commit number" :
					   STORES "/previous is not there"),
	      "the messages: ", "do not say what the stores are");
	check(strstr(told, "by hand") && strstr(told, SAVED) &&
		      strstr(told, STORES
			     "/active: if another directory is there, move it away first") &&
		      strstr(told, "semodule -B") &&
		      strstr(told, "semodule -n -B"),
	      "the messages: ", "do not say what to do");
	check(strstr(told, RECORD " lists them") && strstr(told, "\"kept\"") &&
		      strstr(told, "\"higher\"") && strstr(told, "\"absent\""),
	      "the messages: ", "do not say how to put the files back");
	check(access(RECORD, F_OK) == 0,
	      "the record of the files of before: ", "removed");
	if (failures)
		return;

	/* The store of before is the one to go on with: its files are the
	 * installed ones again, the files themselves, before anything is
	 * built. */
	if (stays) {
		assert(rename(STORES "/active", STORES "/failed") == 0);
		assert(rename(STORES "/previous", STORES "/active") == 0);
	}
	put_back_by_hand();
	assert(nftw(SAVED, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	check_installed();
	sh = begin();
	semanage_set_rebuild(sh, 1);
	check(commit(sh) >= 0,
	      "the commit that builds the policy again: ", "fails");
	check(serial() == 6, "that commit: ", "has another number");
	check(count_modules() == 1, "the store: ", "its modules changed");
	check_subs(OLD_SUBS);
	check(access(FC_LOCAL, F_OK) != 0 && errno == ENOENT,
	      "left from the commit that failed: ", FC_LOCAL);
	check_loaded();
}

/* load_policy refuses every load, as the kernel does once
 * secure_mode_policyload is set.  The commit fails, the store and the files
 * of before are back, and the policy of before cannot be loaded again: that
 * is all that is left.  The commit and the next transaction say so, and
 * nothing of what is done by hand where the files are not back.  That
 * transaction begins all the same.  Its commit fails as the first one if it
 * loads the policy, and is made if it does not, whether the caller has said
 * so before the transaction began or only after it. */
static void test_refused(void)
{
	semanage_handle_t *sh;
	unsigned int before;
	bool begins;

	sh = begin();
	install(sh, "base", base);
	assert(semanage_fcontext_set_subs(sh, OLD_SUBS) >= 0);
	assert(commit(sh) >= 0);
	save_installed();

	write_file("load.sh.refuse", "\n");
	told[0] = '\0';
	listening = true;
	rejected_commit();
	listening = false;
	check(strstr(told, "but the previous policy could not be reloaded") &&
		      !strstr(told, "Could not put back"),
	      "the commit: ", "does not say that only the policy is left");
	check(count_modules() == 1, "the store: ", "its modules changed");
	check_installed();

	/* The next transaction begins all the same, as it did before the
	 * files were put back: it tries the load again and says what is
	 * left.  It is not committed, so the record stays for the next one. */
	before = runs();
	told[0] = '\0';
	listening = true;
	begins = can_begin();
	listening = false;
	check(begins, "a transaction: ",
	      "does not begin while only the policy of before is not loaded");
	check(runs() == before + 1,
	      "that transaction: ", "does not try the load once");
	check(strstr(told, "but the previous policy could not be reloaded") &&
		      strstr(told, "Continuing with this transaction") &&
		      !strstr(told, "could not be put back") &&
		      !strstr(told, "was not reloaded") &&
		      !strstr(told, "by hand"),
	      "the messages: ", "do not say that only the policy is left");
	check(strstr(told, "commit without reloading it") &&
		      strstr(told, "semodule -n"),
	      "the messages: ", "do not name a commit without a load");
	check(access(RECORD, F_OK) == 0,
	      "the record of the files of before: ", "removed");
	check_installed();
	if (failures)
		return;

	/* A commit that loads the policy fails as the first one did, and
	 * the files of before are still the installed ones. */
	rejected_commit();
	check(count_modules() == 1, "the store: ", "its modules changed");
	check(access(RECORD, F_OK) == 0,
	      "the record of the files of before: ", "removed");
	check_installed();

	/* The load is turned off when the transaction has begun, as
	 * semodule -n and others have always done it: the commit is made,
	 * and it loads nothing. */
	before = runs();
	sh = begin();
	semanage_set_reload(sh, 0);
	semanage_set_rebuild(sh, 1);
	check(commit(sh) >= 0,
	      "the commit without a load, said after it began: ", "fails");
	check(runs() == before + 1,
	      "the commit without a load, said after it began: ", "loads");
	check(access(SAVED, F_OK) != 0 && errno == ENOENT,
	      "that commit: ", "leaves the files of before");
	check(access(RELOAD, F_OK) != 0 && errno == ENOENT, "that commit: ",
	      "leaves a load to be made that it has turned off");
	check(count_modules() == 1, "the store: ", "its modules changed");
	check_subs(OLD_SUBS);
	if (failures)
		return;

	/* And turned off before it begins: that transaction has nothing to
	 * load when it begins either.  Nothing is left for the next one
	 * then, so it is told that the policy of before was not loaded
	 * again. */
	rejected_commit();
	before = runs();
	told[0] = '\0';
	listening = true;
	sh = connect_store();
	listening = false;
	semanage_set_reload(sh, 0);
	begins = semanage_begin_transaction(sh) >= 0;
	check(begins, "a transaction without a load: ", "does not begin");
	if (!begins) {
		assert(semanage_disconnect(sh) >= 0);
		semanage_handle_destroy(sh);
		return;
	}
	check(access(SAVED, F_OK) != 0 && errno == ENOENT,
	      "that transaction: ", "leaves the files of before");
	check(strstr(told, "The previous policy was not reloaded") &&
		      strstr(told, "load_policy") &&
		      !strstr(told, "could not be reloaded") &&
		      !strstr(told, "by hand"),
	      "the messages: ",
	      "do not say that the policy of before was not loaded");
	semanage_set_rebuild(sh, 1);
	check(commit(sh) >= 0, "the commit without a load: ", "fails");
	check(runs() == before, "the commit without a load: ", "loads");
	check(count_modules() == 1, "the store: ", "its modules changed");
	check_subs(OLD_SUBS);

	/* Where SELinux is disabled no policy is loaded that could be
	 * another one than the installed one, and a handle loads none
	 * unless it is told to: nothing is said then. */
	rejected_commit();
	before = runs();
	enabled = 0;
	told[0] = '\0';
	listening = true;
	sh = connect_store();
	listening = false;
	semanage_set_reload(sh, 0);
	begins = semanage_begin_transaction(sh) >= 0;
	enabled = 1;
	check(begins,
	      "a transaction where SELinux is disabled: ", "does not begin");
	check(access(SAVED, F_OK) != 0 && errno == ENOENT,
	      "that transaction: ", "leaves the files of before");
	check(runs() == before, "that transaction: ", "loads");
	check(!strstr(told, "was not reloaded"),
	      "the messages: ", "name a policy where none is loaded");
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);

	/* Loads work again, as after the next boot. */
	assert(unlink("load.sh.refuse") == 0);
	sh = begin();
	semanage_set_rebuild(sh, 1);
	check(commit(sh) >= 0, "the next commit: ", "fails");
	check_loaded();
}

/* A transaction that begins without a record: what it loads and says. */
static bool begin_and_listen(bool reload)
{
	semanage_handle_t *sh;
	bool begins;

	told[0] = '\0';
	listening = true;
	sh = connect_store();
	listening = false;
	semanage_set_reload(sh, reload);
	begins = semanage_begin_transaction(sh) >= 0;
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	return begins;
}

/* The policy of before could not be loaded again when its files were put
 * back, and the record of these files says so for the next transaction.
 * The commit of that transaction takes the record before it keeps files of
 * its own.  The load is still to be made if that commit loads no policy,
 * or does not get as far as a record of its own: it is made by the first
 * transaction that can, unless one that loads no policy has begun. */
static void test_pending(void)
{
	semanage_handle_t *sh;
	unsigned int before;

	sh = begin();
	install(sh, "base", base);
	assert(semanage_fcontext_set_subs(sh, OLD_SUBS) >= 0);
	assert(commit(sh) >= 0);
	save_installed();

	/* A commit that only sets the path substitutions installs no policy
	 * and loads none. */
	write_file("load.sh.refuse", "\n");
	rejected_commit();
	check(access(RECORD, F_OK) == 0 && access(RELOAD, F_OK) != 0,
	      "the commit that failed: ", "does not leave the record alone");
	before = runs();
	sh = begin();
	assert(semanage_fcontext_set_subs(sh, NEW_SUBS) >= 0);
	check(commit(sh) >= 0,
	      "the commit of the path substitutions: ", "fails");
	check(runs() == before + 1,
	      "the commit of the path substitutions: ", "loads");
	check(access(SAVED, F_OK) != 0 && errno == ENOENT,
	      "that commit: ", "leaves the files of before");
	check(access(RELOAD, F_OK) == 0,
	      "that commit: ", "forgets the load that is still to be made");
	check_subs(NEW_SUBS);

	/* while every load is refused it stays, and that is said */
	before = runs();
	check(begin_and_listen(true),
	      "a transaction while the load is left: ", "does not begin");
	check(runs() == before + 1,
	      "that transaction: ", "does not try the load once");
	check(strstr(told, "but the previous policy could not be reloaded") &&
		      strstr(told, "Continuing with this transaction") &&
		      !strstr(told, "by hand"),
	      "the messages: ", "do not say that the policy is not loaded");
	check(access(RELOAD, F_OK) == 0, "that transaction: ",
	      "forgets the load that is still to be made");

	/* the first transaction that can load makes it, once */
	assert(unlink("load.sh.refuse") == 0);
	before = runs();
	check(begin_and_listen(true),
	      "a transaction when loads work again: ", "does not begin");
	check(runs() == before + 1,
	      "that transaction: ", "does not load the policy that is left");
	check(!strstr(told, "An earlier commit failed"),
	      "that transaction: ", "says that a load is left");
	check(access(RELOAD, F_OK) != 0 && errno == ENOENT,
	      "that transaction: ", "leaves the load to be made again");
	check_loaded();
	check(begin_and_listen(true) && runs() == before + 1,
	      "the transaction after it: ", "loads again");
	if (failures)
		return;

	/* A commit that fails when it has taken the record, before it has
	 * one of its own: nothing is changed, and nothing says that a commit
	 * is to be undone. */
	sh = begin();
	assert(semanage_fcontext_set_subs(sh, OLD_SUBS) >= 0);
	assert(commit(sh) >= 0);
	save_installed_again();
	write_file("load.sh.refuse", "\n");
	rejected_commit();
	before = runs();
	sh = begin();
	install(sh, "other", "(type other_t)");
	fail_record = true;
	check(commit(sh) < 0, "the commit without a record: ", "is made");
	check(!fail_record, "the commit without a record: ",
	      "does not get as far as its record");
	check(runs() == before + 1, "the commit without a record: ", "loads");
	check(count_modules() == 1, "the store: ", "its modules changed");
	check(access(SAVED, F_OK) != 0 && errno == ENOENT,
	      "that commit: ", "leaves the files of before");
	check(access(RELOAD, F_OK) == 0,
	      "that commit: ", "forgets the load that is still to be made");
	check_installed();
	assert(unlink("load.sh.refuse") == 0);
	before = runs();
	check(begin_and_listen(true) && runs() == before + 1,
	      "the transaction after it: ",
	      "does not load the policy that is left");
	check(access(RELOAD, F_OK) != 0 && errno == ENOENT,
	      "that transaction: ", "leaves the load to be made again");
	check_loaded();
	if (failures)
		return;

	/* A transaction that loads no policy leaves the load out for good,
	 * and says that it does. */
	write_file("load.sh.refuse", "\n");
	rejected_commit();
	sh = begin();
	assert(semanage_fcontext_set_subs(sh, NEW_SUBS) >= 0);
	assert(commit(sh) >= 0);
	assert(access(RELOAD, F_OK) == 0);
	assert(unlink("load.sh.refuse") == 0);
	before = runs();
	check(begin_and_listen(false),
	      "a transaction without a load: ", "does not begin");
	check(runs() == before, "that transaction: ", "loads");
	check(strstr(told, "The previous policy was not reloaded") &&
		      strstr(told, "load_policy") &&
		      !strstr(told, "could not be reloaded"),
	      "the messages: ",
	      "do not say that the policy of before was not loaded");
	check(access(RELOAD, F_OK) != 0 && errno == ENOENT,
	      "that transaction: ", "leaves the load to be made");
	check(begin_and_listen(true) && runs() == before &&
		      !strstr(told, "An earlier commit failed"),
	      "the transaction after it: ",
	      "loads or says that a load is left");

	/* So does a commit that installs a policy and does not load it. */
	write_file("load.sh.refuse", "\n");
	rejected_commit();
	sh = begin();
	assert(semanage_fcontext_set_subs(sh, OLD_SUBS) >= 0);
	assert(commit(sh) >= 0);
	assert(access(RELOAD, F_OK) == 0);
	before = runs();
	sh = begin();
	semanage_set_reload(sh, 0);
	semanage_set_rebuild(sh, 1);
	check(commit(sh) >= 0, "the commit without a load: ", "fails");
	check(runs() == before + 1, "the commit without a load: ", "loads");
	check(access(RELOAD, F_OK) != 0 && errno == ENOENT, "that commit: ",
	      "leaves a load to be made that it has turned off");
	assert(unlink("load.sh.refuse") == 0);
}

/* The signals that the test has handled. */
static volatile sig_atomic_t signals;

static void note_signal(int signum)
{
	(void)signum;
	signals++;
}

/* The caller of the library handles a signal that arrives while the commit
 * waits for load_policy, and its handler does not have the wait started
 * again, as it is with the interrupt handler of Python.  The signal ends
 * the wait and not the program.  The commit waits for it all the same: it
 * is made when the program is done, and nothing is put back beside a
 * program that still loads the policy of the commit. */
static void test_signal(void)
{
	struct sigaction act = { .sa_handler = note_signal };
	semanage_handle_t *sh;
	unsigned int before;
	int made;

	sh = begin();
	install(sh, "base", base);
	assert(commit(sh) >= 0);

	assert(sigemptyset(&act.sa_mask) == 0);
	assert(sigaction(SIGUSR1, &act, NULL) == 0);
	/* The program is still at work for a while after the signal. */
	write_file(HOOK, "kill -USR1 $PPID\nsleep 0.3\n: > load.sh.done\n");
	before = runs();
	sh = begin();
	install(sh, "other", "(type other_t)");
	made = commit(sh);
	assert(unlink(HOOK) == 0);
	check(signals == 1, "the signal: ", "is not handled once");
	check(made >= 0, "the commit: ", "fails for the signal");
	check(access("load.sh.done", F_OK) == 0,
	      "the commit: ", "returns before load_policy is done");
	check(runs() == before + 1, "load_policy: ", "does not run once");
	check(count_modules() == 2,
	      "the store: ", "is not the one of the commit");
	check(access(SAVED, F_OK) != 0 && errno == ENOENT,
	      "the commit: ", "leaves the files of before");
	check_loaded();
}

/* The first commit to the writable store, where the policy is that of a
 * read-only store, has the number after the one of that store.  The
 * writable store of before the commit has none. */
static void test_vendor(enum failure how)
{
	semanage_handle_t *sh;
	unsigned int before;
	char text[sizeof(conf) + sizeof(vendor_conf)];
	bool stays = how == VENDOR_STORE || how == VENDOR_STORE_OLD ||
		     how == VENDOR_STORE_CHANGED;

	commit_vendor_store();
	snprintf(text, sizeof(text), "%s%s", conf, vendor_conf);
	write_file("etc/selinux/semanage.conf", text);
	check(count_modules() == 1, "the read-only store: ", "is not read");
	check(serial() == -1, "the writable store: ", "has a commit number");
	save_installed();
	check_loaded();
	before = runs();

	/* Neither the policy of the commit nor the one of before is loaded,
	 * so the files of before stay where they are kept; or the store of
	 * the commit cannot be moved out of the way again. */
	write_file("load.sh.refuse", "\n");
	if (stays)
		write_file(HOOK, "mkdir -p " STORES "/tmp/taken\n");
	rejected_commit();
	if (stays)
		assert(unlink(HOOK) == 0);
	assert(unlink("load.sh.refuse") == 0);
	check(access(RECORD, F_OK) == 0,
	      "the record of the files of before: ", "removed");
	if (stays)
		check(serial() == 2, "the active store: ",
		      "is not the one of the commit that failed");
	else
		check(serial() == -1 && runs() == before + 2,
		      "the active store: ", "is not the one of before");
	if (failures)
		return;

	/* The record of 3.12.2 is known by the number of the read-only
	 * store, unless that store has another one by now. */
	if (how >= VENDOR_OLD)
		write_old_record();
	if (how == VENDOR_CHANGED || how == VENDOR_STORE_CHANGED) {
		write_file("usr/lib/selinux/" STORE "/active/commit_num", "5");
		test_by_hand(stays);
		return;
	}

	/* The next transaction puts the store and the files back. */
	check(can_begin(), "no transaction begins: ",
	      "the store of before has no commit number");
	if (failures)
		return;
	check_installed();
	check_loaded();
	check(access(SAVED, F_OK) != 0 && errno == ENOENT,
	      "the next transaction: ", "leaves the files of before");
	check(count_modules() == 1, "the store: ", "its modules changed");
	sh = begin();
	install(sh, "other", "(type other_t)");
	check(commit(sh) >= 0, "the next commit: ", "fails");
	check(count_modules() == 2, "the next commit: ", "stores no module");
	check(serial() == (stays ? 4 : 2),
	      "the next commit: ", "has another number");
	check(access(FC_LOCAL, F_OK) != 0 && errno == ENOENT,
	      "left from the commit that failed: ", FC_LOCAL);
	check_loaded();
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

			if (i == PENDING)
				test_pending();
			else if (i == SIGNAL)
				test_signal();
			else if (i == REFUSED)
				test_refused();
			else if (i == SUBS_ONLY)
				test_subs();
			else if (i >= VENDOR)
				test_vendor(i);
			else if (i == READER)
				test_reader();
			else if (i == FIRST_READER)
				test_first_reader();
			else if (i >= STORE_STAYS)
				test_store(i);
			else if (i >= LOST)
				test_incomplete(i);
			else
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

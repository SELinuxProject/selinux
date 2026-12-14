/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>
#include <selinux/selinux.h>

/* What file_contexts specifies, and that type with the level of the file. */
#define DEFAULT_CONTEXT "system_u:object_r:default_t:s0"
#define RESET_CONTEXT "system_u:object_r:default_t:s0:c1,c2"
#define CUSTOM_CONTEXT "system_u:object_r:custom_t:s0:c1,c2"
#define OTHER_CONTEXT "system_u:object_r:other_t:s0:c1,c2"

/* When the open of the customizable_types file fails with EMFILE. */
enum open_fault {
	NEVER,
	/* Once the tree walk has read a label: descriptors ran out. */
	IN_WALK,
	/* Only the first open, before the walk: a transient failure. */
	FIRST,
	ALWAYS
};

static enum open_fault open_fault;
static const char *file_context;
static bool walking;
static unsigned int attempts, opens, failed_opens, warnings;
static char last_context[128];

int __wrap_getfilecon_raw(const char *path, char **context);
int __wrap_lgetfilecon_raw(const char *path, char **context);
int __wrap_setfilecon_raw(const char *path, const char *context);
int __wrap_lsetfilecon_raw(const char *path, const char *context);
FILE *__real_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode);
FILE *__real_fopen64(const char *path, const char *mode);
FILE *__wrap_fopen64(const char *path, const char *mode);

/* The directory is labeled as specified, the file as the case asks. */
int __wrap_getfilecon_raw(const char *path, char **context)
{
	struct stat sb;

	assert(stat(path, &sb) == 0);
	*context = strdup(S_ISREG(sb.st_mode) ? file_context : DEFAULT_CONTEXT);
	assert(*context);
	__atomic_store_n(&walking, true, __ATOMIC_RELAXED);
	return strlen(*context) + 1;
}

int __wrap_lgetfilecon_raw(const char *path, char **context)
{
	return __wrap_getfilecon_raw(path, context);
}

int __wrap_setfilecon_raw(const char *path, const char *context)
{
	struct stat sb;

	assert(stat(path, &sb) == 0);
	assert(S_ISREG(sb.st_mode));
	assert(strlen(context) < sizeof(last_context));
	strcpy(last_context, context);
	__atomic_add_fetch(&attempts, 1, __ATOMIC_RELAXED);
	return 0;
}

int __wrap_lsetfilecon_raw(const char *path, const char *context)
{
	return __wrap_setfilecon_raw(path, context);
}

static bool fail_open(const char *path, const char *mode)
{
	const char *name = strrchr(path, '/');

	/* Only the library's loads, not this test writing the file. */
	if (!name || strcmp(name, "/customizable_types") != 0 || mode[0] != 'r')
		return false;
	if (__atomic_add_fetch(&opens, 1, __ATOMIC_RELAXED) > 1 &&
	    open_fault == FIRST)
		return false;
	if (open_fault == NEVER ||
	    (open_fault == IN_WALK &&
	     !__atomic_load_n(&walking, __ATOMIC_RELAXED)))
		return false;
	__atomic_add_fetch(&failed_opens, 1, __ATOMIC_RELAXED);
	errno = EMFILE;
	return true;
}

FILE *__wrap_fopen(const char *path, const char *mode)
{
	return fail_open(path, mode) ? NULL : __real_fopen(path, mode);
}

FILE *__wrap_fopen64(const char *path, const char *mode)
{
	return fail_open(path, mode) ? NULL : __real_fopen64(path, mode);
}

static int __attribute__((format(printf, 2, 3)))
log_callback(int type, const char *fmt, ...)
{
	char msg[512];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	if (type == SELINUX_WARNING && strstr(msg, "customizable_types") &&
	    strstr(msg, strerror(EMFILE)))
		__atomic_add_fetch(&warnings, 1, __ATOMIC_RELAXED);
	return 0;
}

static const struct test_case {
	/* Content of customizable_types, NULL for no such file. */
	const char *types;
	enum open_fault open_fault;
	const char *file_context;
	/* NULL if the file must keep its context. */
	const char *relabeled_to;
	/* Whether the load before the walk fails, with a warning. */
	bool warning;
} cases[] = {
	/* A listed type is kept, any other type is reset. */
	{ "shared_t\ncustom_t\n", NEVER, CUSTOM_CONTEXT, NULL, false },
	{ "shared_t\ncustom_t\n", NEVER, OTHER_CONTEXT, RESET_CONTEXT, false },
	/* Without customizable types every type is reset. */
	{ NULL, NEVER, CUSTOM_CONTEXT, RESET_CONTEXT, false },
	{ "", NEVER, CUSTOM_CONTEXT, RESET_CONTEXT, false },
	/* The list is read before the walk can use up the descriptors. */
	{ "custom_t\n", IN_WALK, CUSTOM_CONTEXT, NULL, false },
	{ "custom_t\n", IN_WALK, OTHER_CONTEXT, RESET_CONTEXT, false },
	/* A failed load is retried when a file needs the list. */
	{ "custom_t\n", FIRST, CUSTOM_CONTEXT, NULL, true },
	{ "custom_t\n", FIRST, OTHER_CONTEXT, RESET_CONTEXT, true },
	/* A list that cannot be read does not stop the relabel. */
	{ "custom_t\n", ALWAYS, CUSTOM_CONTEXT, RESET_CONTEXT, true },
	{ "custom_t\n", ALWAYS, OTHER_CONTEXT, RESET_CONTEXT, true },
};

static void run_case(size_t threads, const struct test_case *test)
{
	char top[] = "/tmp/restorecon-customizable-XXXXXX";
	char tree[256], file[256], fc[256], policy[256], contexts[256];
	char types[256];
	unsigned int flags = SELINUX_RESTORECON_RECURSE |
			     SELINUX_RESTORECON_IGNORE_MOUNTS |
			     SELINUX_RESTORECON_SKIP_DIGEST;
	FILE *fp;
	int rc;

	alarm(15);
	assert(mkdtemp(top));
	assert(snprintf(tree, sizeof(tree), "%s/tree", top) > 0);
	assert(snprintf(file, sizeof(file), "%s/child", tree) > 0);
	assert(snprintf(fc, sizeof(fc), "%s/file_contexts", top) > 0);
	assert(snprintf(policy, sizeof(policy), "%s/policy", top) > 0);
	assert(snprintf(contexts, sizeof(contexts), "%s/contexts", policy) > 0);
	assert(snprintf(types, sizeof(types), "%s/customizable_types",
			contexts) > 0);
	assert(mkdir(tree, 0700) == 0 && mkdir(policy, 0700) == 0 &&
	       mkdir(contexts, 0700) == 0);
	fp = fopen(file, "w");
	assert(fp && fclose(fp) == 0);
	fp = fopen(fc, "w");
	assert(fp);
	assert(fprintf(fp, "%s(/.*)? %s\n", tree, DEFAULT_CONTEXT) > 0);
	assert(fclose(fp) == 0);
	if (test->types) {
		fp = fopen(types, "w");
		assert(fp && fputs(test->types, fp) >= 0 && fclose(fp) == 0);
	}
	assert(selinux_set_policy_root(policy) == 0);
	assert(!strcmp(selinux_customizable_types_path(), types));

	struct selinux_opt option = { SELABEL_OPT_PATH, fc };
	struct selabel_handle *handle =
		selabel_open(SELABEL_CTX_FILE, &option, 1);
	assert(handle);
	selinux_restorecon_set_sehandle(handle);

	open_fault = test->open_fault;
	file_context = test->file_context;
	selinux_set_callback(SELINUX_CB_LOG,
			     (union selinux_callback){ .func_log =
							       log_callback });
	if (threads == 1)
		rc = selinux_restorecon(tree, flags);
	else
		rc = selinux_restorecon_parallel(tree, flags, threads);
	assert(rc == 0);
	assert(warnings == (test->warning ? 1 : 0));
	if (test->open_fault == FIRST)
		assert(failed_opens == 1 && opens == 2);
	if (test->open_fault == ALWAYS)
		assert(failed_opens == opens && opens >= 2);
	if (test->relabeled_to) {
		assert(attempts == 1);
		assert(!strcmp(last_context, test->relabeled_to));
	} else {
		assert(attempts == 0);
	}

	open_fault = NEVER;
	if (test->types)
		assert(unlink(types) == 0);
	assert(unlink(file) == 0 && unlink(fc) == 0);
	assert(rmdir(tree) == 0 && rmdir(contexts) == 0);
	assert(rmdir(policy) == 0 && rmdir(top) == 0);
	selinux_restorecon_set_sehandle(NULL);
}

/* Only a list that does not exist is not looked for again. */
static void check_retry(const char *types, int expected_errno)
{
	char policy[] = "/tmp/customizable-retry-XXXXXX";
	char contexts[256], path[256];
	FILE *fp;

	assert(mkdtemp(policy));
	assert(snprintf(contexts, sizeof(contexts), "%s/contexts", policy) > 0);
	assert(snprintf(path, sizeof(path), "%s/customizable_types", contexts) >
	       0);
	assert(mkdir(contexts, 0700) == 0);
	if (types) {
		fp = fopen(path, "w");
		assert(fp && fputs(types, fp) >= 0 && fclose(fp) == 0);
	}
	assert(selinux_set_policy_root(policy) == 0);
	open_fault = expected_errno == EMFILE ? ALWAYS : NEVER;
	for (int i = 0; i < 3; i++) {
		errno = 0;
		assert(is_context_customizable(CUSTOM_CONTEXT) == -1);
		assert(errno == expected_errno);
	}
	assert(opens == (expected_errno == EMFILE ? 3 : 1));
	/* Once it can be read, the list is used. */
	if (expected_errno == EMFILE) {
		open_fault = NEVER;
		assert(is_context_customizable(CUSTOM_CONTEXT) == 1);
		assert(is_context_customizable(OTHER_CONTEXT) == 0);
		assert(opens == 4);
	}
	if (types)
		assert(unlink(path) == 0);
	assert(rmdir(contexts) == 0 && rmdir(policy) == 0);
}

int main(void)
{
	const size_t threads[] = { 1, 2 };
	unsigned int passed = 0;

	/* The list is read once per process: one process per case. */
	for (size_t i = 0; i < sizeof(threads) / sizeof(threads[0]); i++) {
		for (size_t j = 0; j < sizeof(cases) / sizeof(cases[0]); j++) {
			pid_t pid = fork();
			int status;

			assert(pid >= 0);
			if (!pid) {
				run_case(threads[i], &cases[j]);
				_exit(0);
			}
			assert(waitpid(pid, &status, 0) == pid);
			assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
			passed++;
		}
	}
	/* No file, an empty file, and one that cannot be opened. */
	const struct {
		const char *types;
		int expected_errno;
	} retries[] = { { NULL, ENOENT },
			{ "", ENOENT },
			{ "custom_t\n", EMFILE } };
	for (size_t i = 0; i < sizeof(retries) / sizeof(retries[0]); i++) {
		pid_t pid = fork();
		int status;

		assert(pid >= 0);
		if (!pid) {
			check_retry(retries[i].types,
				    retries[i].expected_errno);
			_exit(0);
		}
		assert(waitpid(pid, &status, 0) == pid);
		assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		passed++;
	}
	printf("Restorecon customizable types: %u cases passed.\n", passed);
	return 0;
}

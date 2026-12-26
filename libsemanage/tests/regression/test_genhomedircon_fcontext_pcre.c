/* SPDX-License-Identifier: CC0-1.0 */
/*
 * File context expressions are PCRE.  When genhomedircon checks whether the
 * parent of a passwd home is already labeled by the policy, it has to read
 * them the way libselinux does, or a labeled directory becomes a home root.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include <stdarg.h>
#include "../../src/genhomedircon.c"

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

static semanage_handle_t sh;
static char messages[4096];

static void record_message(void *varg, semanage_handle_t *handle,
			   const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));
static void record_message(void *varg, semanage_handle_t *handle,
			   const char *fmt, ...)
{
	size_t len = strlen(messages);
	va_list ap;

	(void)varg;
	(void)handle;
	va_start(ap, fmt);
	vsnprintf(messages + len, sizeof(messages) - len, fmt, ap);
	va_end(ap);
}

static semanage_fcontext_t *fcontext(const char *expr, int type)
{
	semanage_fcontext_t *fc = NULL;

	assert(semanage_fcontext_create(&sh, &fc) == 0);
	assert(semanage_fcontext_set_expr(&sh, fc, expr) == 0);
	semanage_fcontext_set_type(fc, type);
	return fc;
}

/* The file contexts of the policy, as seen by get_home_dirs() */
static const struct {
	const char *expr;
	int type;
} policy[] = {
	{ "/.*", SEMANAGE_FCONTEXT_ALL },
	{ "/srv/part[0-9]+(/.*)?", SEMANAGE_FCONTEXT_ALL },
	{ "/srv/shard\\d+(/.*)?", SEMANAGE_FCONTEXT_ALL },
	{ "/srv/(?:www|ftp)(/.*)?", SEMANAGE_FCONTEXT_ALL },
	{ "/srv/\\Qa.b\\E/.*", SEMANAGE_FCONTEXT_ALL },
};

/* The accounts of the system, and whether the policy labels their parent */
static const struct {
	const char *name, *home, *parent;
	bool labeled;
} accounts[] = {
	{ "alice", "/export/users/alice", "/export/users", false },
	{ "part", "/srv/part1/upload", "/srv/part1", true },
	{ "shard", "/srv/shard1/upload", "/srv/shard1", true },
	{ "ftp", "/srv/ftp/incoming", "/srv/ftp", true },
	{ "quoted", "/srv/a.b/upload", "/srv/a.b", true },
	{ "bob", "/srv/shardd/bob", "/srv/shardd", false },
	{ "carol", "/srv/axb/carol", "/srv/axb", false },
};

static unsigned next_account;

void __wrap_setpwent(void);
void __wrap_endpwent(void);
struct passwd *__wrap_getpwent(void);
void __wrap_setpwent(void)
{
	next_account = 0;
}
void __wrap_endpwent(void)
{
}
struct passwd *__wrap_getpwent(void)
{
	static char name[64], directory[256], shell[] = "/bin/bash";
	static struct passwd pw = { .pw_name = name,
				    .pw_uid = 1000,
				    .pw_gid = 1000,
				    .pw_shell = shell,
				    .pw_dir = directory };

	if (next_account == ARRAY_SIZE(accounts))
		return NULL;
	snprintf(name, sizeof(name), "%s", accounts[next_account].name);
	snprintf(directory, sizeof(directory), "%s",
		 accounts[next_account].home);
	next_account++;
	return &pw;
}

/* No useradd, libuser or login.defs settings: the defaults apply */
char *__wrap_semanage_findval(const char *file, const char *key,
			      const char *sep);
char *__wrap_semanage_findval(const char *file, const char *key,
			      const char *sep)
{
	(void)file;
	(void)key;
	(void)sep;
	return NULL;
}

char *__wrap_semanage_findval_last(const char *file, const char *key,
				   const char *sep);
char *__wrap_semanage_findval_last(const char *file, const char *key,
				   const char *sep)
{
	(void)file;
	(void)key;
	(void)sep;
	return NULL;
}

/* No /etc/shells: the default list of shells applies */
FILE *__real_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode)
{
	if (!strcmp(path, PATH_SHELLS_FILE)) {
		errno = ENOENT;
		return NULL;
	}
	return __real_fopen(path, mode);
}

int __real_stat(const char *path, struct stat *sb);
int __wrap_stat(const char *path, struct stat *sb);
int __wrap_stat(const char *path, struct stat *sb)
{
	if (!strcmp(path, PATH_EXPORT_HOME)) {
		errno = ENOENT;
		return -1;
	}
	return __real_stat(path, sb);
}

int __wrap_semanage_fcontext_iterate(semanage_handle_t *handle,
				     int (*fn)(const semanage_fcontext_t *,
					       void *),
				     void *arg);
int __wrap_semanage_fcontext_iterate(semanage_handle_t *handle,
				     int (*fn)(const semanage_fcontext_t *,
					       void *),
				     void *arg)
{
	int rc = 0;

	(void)handle;
	for (unsigned i = 0; rc == 0 && i < ARRAY_SIZE(policy); i++) {
		semanage_fcontext_t *fc;

		fc = fcontext(policy[i].expr, policy[i].type);
		rc = fn(fc, arg);
		semanage_fcontext_free(fc);
	}
	return rc < 0 ? STATUS_ERR : STATUS_SUCCESS;
}

static int matches(const char *expr, int type, const char *dir, int *matched)
{
	fc_match_handle_t hand = { .h_semanage = &sh, .dir = dir };
	semanage_fcontext_t *fc = fcontext(expr, type);
	int rc;

	messages[0] = '\0';
	rc = fcontext_matches(fc, &hand);
	semanage_fcontext_free(fc);
	*matched = hand.matched;
	return rc;
}

static void test_fcontext_matches(void)
{
	const struct {
		const char *expr, *dir;
		int matched;
	} tests[] = {
		/* read alike by POSIX regcomp() and PCRE */
		{ "/srv/part[0-9]+(/.*)?", "/srv/part1", 1 },
		{ "/srv/part[0-9]+(/.*)?", "/srv/party", 0 },
		{ "/srv/www/.+", "/srv/www", 1 },
		{ "/srv/www/.*", "/srv/www//", 1 },
		{ "/srv/www/", "/srv/www", 1 },
		{ "/srv/www(/.*)?", "/srv/www2", 0 },
		{ "/.*", "/srv/www", 0 },
		/* escape sequences of PCRE */
		{ "/srv/shard\\d+(/.*)?", "/srv/shard1", 1 },
		{ "/srv/shard\\d+(/.*)?", "/srv/shard42", 1 },
		{ "/srv/shard\\d+(/.*)?", "/srv/shardd", 0 },
		{ "/srv/a\\x2db(/.*)?", "/srv/a-b", 1 },
		{ "/srv/\\Qa.b\\E/.*", "/srv/a.b", 1 },
		{ "/srv/\\Qa.b\\E/.*", "/srv/axb", 0 },
		/* an escaped character is not the start of what is stripped */
		{ "/srv/dots\\.*", "/srv/dots..", 1 },
		{ "/srv/dots\\.*", "/srv/dots", 1 },
		{ "/srv/dots\\.*", "/srv/dotsx", 0 },
		{ "/srv/dots\\.+", "/srv/dots", 0 },
		{ "/srv/a\\\\.*", "/srv/a\\", 1 },
		/* groups and options of PCRE, rejected by POSIX regcomp() */
		{ "/srv/(?:www|ftp)(/.*)?", "/srv/ftp", 1 },
		{ "/srv/(?:www|ftp)(/.*)?", "/data/x", 0 },
		{ "/srv/(?i)web(/.*)?", "/srv/WEB", 1 },
		{ "/srv/(?!tmp)[^/]+(/.*)?", "/srv/tmp", 0 },
		/* the whole expression is anchored, as in libselinux */
		{ "/opt/a|/opt/b", "/opt/b", 1 },
		{ "/opt/a|/opt/b", "/opt/a", 1 },
		{ "/opt/a|/opt/b", "/opt/a/", 1 },
		{ "/opt/a|/opt/b", "/opt/b//", 1 },
		{ "/opt/a|/opt/b", "/opt/a/c", 0 },
		{ "/opt/a|/opt/b", "/mnt/opt/b", 0 },
	};
	const char *invalid = "/srv/(shard(/.*)?";
	int matched;

	for (unsigned i = 0; i < ARRAY_SIZE(tests); i++) {
		assert(matches(tests[i].expr, SEMANAGE_FCONTEXT_ALL,
			       tests[i].dir, &matched) == 0);
		assert(matched == tests[i].matched);
		assert(messages[0] == '\0');
	}

	/* only expressions that can label a directory are checked */
	assert(matches("/srv/shard\\d+", SEMANAGE_FCONTEXT_DIR, "/srv/shard1",
		       &matched) == 0);
	assert(matched);
	assert(matches("/srv/shard\\d+", SEMANAGE_FCONTEXT_REG, "/srv/shard1",
		       &matched) == 0);
	assert(!matched);

	/* an expression that libselinux rejects is an error, and is named */
	assert(matches(invalid, SEMANAGE_FCONTEXT_ALL, "/srv/shard",
		       &matched) == -1);
	assert(!matched);
	assert(strstr(messages, invalid));

	printf("genhomedircon fcontext PCRE: %zu expressions passed\n",
	       ARRAY_SIZE(tests) + 3);
}

static void test_get_home_dirs(void)
{
	genhomedircon_settings_t s = { .usepasswd = 1, .h_semanage = &sh };
	semanage_list_t *homes = NULL;
	char warning[512];

	messages[0] = '\0';
	assert(get_home_dirs(&s, &homes) == STATUS_SUCCESS && homes);
	assert(semanage_list_find(homes, PATH_DEFAULT_HOME));
	for (unsigned i = 0; i < ARRAY_SIZE(accounts); i++) {
		snprintf(warning, sizeof(warning),
			 "%s homedir %s or its parent directory conflicts",
			 accounts[i].name, accounts[i].home);
		/* a directory labeled by the policy is not a home root */
		assert(!semanage_list_find(homes, accounts[i].parent) ==
		       accounts[i].labeled);
		assert(!!strstr(messages, warning) == accounts[i].labeled);
	}
	semanage_list_destroy(&homes);
	printf("genhomedircon fcontext PCRE: %zu accounts passed\n",
	       ARRAY_SIZE(accounts));
}

int main(void)
{
	semanage_msg_set_callback(&sh, record_message, NULL);
	test_fcontext_matches();
	test_get_home_dirs();
	return 0;
}

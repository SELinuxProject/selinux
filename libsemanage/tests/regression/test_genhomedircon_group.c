/* SPDX-License-Identifier: CC0-1.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include <stdarg.h>
#include "../../src/genhomedircon.c"

#define LARGE_GROUP_BUFLEN 8192

/* bob is a member of interns and of engineers; zed is a member of interns
 * and has staff as its primary group; dave's primary group is contractors;
 * doubles lists its member twice; www is the account of a service, with
 * www-data as its primary group, listed in webteam, and with a home
 * directory that the policy labels */
static char bob[] = "bob", carol[] = "carol", dave[] = "dave", zed[] = "zed";
static char twice[] = "twice", www[] = "www", www_home[] = "/var/www";
/* The homes of erin and frank are in and below the home root /export/home,
 * which is in a tree that the policy labels; svc is the account of a
 * service whose home in the home root /home the policy labels by itself. */
static char erin[] = "erin", erin_home[] = "/export/home/erin";
static char frank[] = "frank", frank_home[] = "/export/home/lab/frank";
static char svc[] = "svc", svc_home[] = "/home/svc";

static const struct passwd users[] = {
	{ .pw_name = bob, .pw_uid = 2001, .pw_gid = 2001 },
	{ .pw_name = carol, .pw_uid = 2002, .pw_gid = 2002 },
	{ .pw_name = dave, .pw_uid = 2003, .pw_gid = 2504 },
	{ .pw_name = zed, .pw_uid = 2004, .pw_gid = 2502 },
	{ .pw_name = twice, .pw_uid = 2005, .pw_gid = 2005 },
	{ .pw_name = www, .pw_uid = 33, .pw_gid = 33, .pw_dir = www_home },
	{ .pw_name = erin, .pw_uid = 2006, .pw_gid = 2006, .pw_dir = erin_home },
	{ .pw_name = frank,
	  .pw_uid = 2007,
	  .pw_gid = 2007,
	  .pw_dir = frank_home },
	{ .pw_name = svc, .pw_uid = 34, .pw_gid = 34, .pw_dir = svc_home },
};

static struct {
	const char *name;
	gid_t gid;
	char *members[4];
} groups[] = {
	{ "interns", 2500, { bob, zed } },
	{ "engineers", 2501, { bob, carol } },
	{ "staff", 2502, { NULL } },
	{ "admins", 2503, { carol, dave } },
	{ "contractors", 2504, { NULL } },
	{ "doubles", 2505, { twice, twice } },
	{ "www-data", 33, { NULL } },
	{ "webteam", 2506, { bob, www } },
	{ "remote", 2507, { erin, frank, svc } },
};

/* The file contexts of the policy */
static const struct {
	const char *expr;
	int type;
} contexts[] = {
	{ "/.*", SEMANAGE_FCONTEXT_ALL },
	{ "/home", SEMANAGE_FCONTEXT_DIR },
	{ "/home/lost\\+found(/.*)?", SEMANAGE_FCONTEXT_ALL },
	{ "/home/[^/]+", SEMANAGE_FCONTEXT_REG },
	{ "/var/www(/.*)?", SEMANAGE_FCONTEXT_ALL },
	{ "/var/www/cgi-bin(/.*)?", SEMANAGE_FCONTEXT_ALL },
	{ "/srv/([^/]*/)?www(/.*)?", SEMANAGE_FCONTEXT_ALL },
	{ "/export(/.*)?", SEMANAGE_FCONTEXT_ALL },
	{ "/home/svc(/.*)?", SEMANAGE_FCONTEXT_ALL },
};

static genhomedircon_settings_t s;
static genhomedircon_user_entry_t *head;
static semanage_user_t *user;
static unsigned next_user, group_lookups, conflicts, missing_groups, labeled;
static unsigned uncompiled;
/* A file context of the policy that is no expression, if set */
static const char *bad_context;
static unsigned skipped_groups, skipped_users;
static bool contexts_error;
static int lookup_error, member_error, enum_error, enum_end;
static bool range_error, fail_malloc;
static const char *fail_user;

static void fill_passwd(struct passwd *pw, const struct passwd *entry,
			char *buf, size_t buflen)
{
	static char shell[] = "/bin/bash";
	int len = entry->pw_dir ?
			  snprintf(buf, buflen, "%s", entry->pw_dir) :
			  snprintf(buf, buflen, "/home/%s", entry->pw_name);

	assert(len > 0 && (size_t)len < buflen);
	*pw = *entry;
	pw->pw_shell = shell;
	pw->pw_dir = buf;
}

int __wrap_getpwnam_r(const char *name, struct passwd *pw, char *buf,
		      size_t buflen, struct passwd **result);
int __wrap_getpwnam_r(const char *name, struct passwd *pw, char *buf,
		      size_t buflen, struct passwd **result)
{
	*result = NULL;
	/* the lookup of one user fails */
	if (member_error && strcmp(name, "bob") == 0)
		return member_error;
	/* or needs a larger buffer, which there is no memory for */
	if (range_error && strcmp(name, "bob") == 0) {
		range_error = false;
		fail_malloc = true;
		return ERANGE;
	}
	for (size_t i = 0; i < sizeof(users) / sizeof(users[0]); i++) {
		if (strcmp(users[i].pw_name, name) != 0)
			continue;
		fill_passwd(pw, &users[i], buf, buflen);
		*result = pw;
		break;
	}
	return 0;
}

/* The home directory of one user cannot be worked out. */
int __real_semanage_path_subs_canonicalize(const semanage_path_subs_t *local,
					   const semanage_path_subs_t *dist,
					   const char *path, char **result);
int __wrap_semanage_path_subs_canonicalize(const semanage_path_subs_t *local,
					   const semanage_path_subs_t *dist,
					   const char *path, char **result);
int __wrap_semanage_path_subs_canonicalize(const semanage_path_subs_t *local,
					   const semanage_path_subs_t *dist,
					   const char *path, char **result)
{
	if (fail_user && strcmp(path + strlen("/home/"), fail_user) == 0)
		return -1;
	return __real_semanage_path_subs_canonicalize(local, dist, path,
						      result);
}

void *__real_malloc(size_t size);
void *__wrap_malloc(size_t size);
void *__wrap_malloc(size_t size)
{
	if (fail_malloc) {
		fail_malloc = false;
		errno = ENOMEM;
		return NULL;
	}
	return __real_malloc(size);
}

void __wrap_setpwent(void);
void __wrap_endpwent(void);
struct passwd *__wrap_getpwent(void);
void __wrap_setpwent(void)
{
	next_user = 0;
}
void __wrap_endpwent(void)
{
}
struct passwd *__wrap_getpwent(void)
{
	static struct passwd pw;
	static char directory[64];

	/* the enumeration fails at its second entry */
	if (enum_error && next_user == 1) {
		errno = enum_error;
		return NULL;
	}
	/* or ends, with what an NSS service that is not there leaves */
	if (next_user >= sizeof(users) / sizeof(users[0])) {
		errno = enum_end;
		return NULL;
	}
	fill_passwd(&pw, &users[next_user++], directory, sizeof(directory));
	return &pw;
}

int __wrap_getgrnam_r(const char *name, struct group *gr, char *buf,
		      size_t buflen, struct group **result);
int __wrap_getgrnam_r(const char *name, struct group *gr, char *buf,
		      size_t buflen, struct group **result)
{
	group_lookups++;
	*result = NULL;
	if (lookup_error) {
		errno = lookup_error;
		return lookup_error;
	}
	/* as for a group with many members: the caller has to retry with
	 * a larger buffer */
	if (strcmp(name, "admins") == 0 && buflen < LARGE_GROUP_BUFLEN) {
		errno = ERANGE;
		return ERANGE;
	}
	for (size_t i = 0; i < sizeof(groups) / sizeof(groups[0]); i++) {
		if (strcmp(groups[i].name, name) != 0)
			continue;
		assert(strlen(name) < buflen);
		strcpy(buf, name);
		gr->gr_name = buf;
		gr->gr_passwd = buf + strlen(buf);
		gr->gr_gid = groups[i].gid;
		gr->gr_mem = groups[i].members;
		*result = gr;
		break;
	}
	return 0;
}

static semanage_fcontext_t *make_context(semanage_handle_t *sh,
					 const char *expr, int type)
{
	semanage_fcontext_t *fcontext;

	assert(semanage_fcontext_create(sh, &fcontext) == 0);
	assert(semanage_fcontext_set_expr(sh, fcontext, expr) == 0);
	semanage_fcontext_set_type(fcontext, type);
	return fcontext;
}

int __wrap_semanage_fcontext_iterate(semanage_handle_t *sh,
				     int (*fn)(const semanage_fcontext_t *,
					       void *),
				     void *arg);
int __wrap_semanage_fcontext_iterate(semanage_handle_t *sh,
				     int (*fn)(const semanage_fcontext_t *,
					       void *),
				     void *arg)
{
	if (contexts_error)
		return STATUS_ERR;
	for (size_t i = 0; i < sizeof(contexts) / sizeof(contexts[0]); i++) {
		semanage_fcontext_t *fcontext =
			make_context(sh, contexts[i].expr, contexts[i].type);
		int rc = fn(fcontext, arg);

		semanage_fcontext_free(fcontext);
		assert(rc == 0);
	}
	if (bad_context) {
		semanage_fcontext_t *fcontext =
			make_context(sh, bad_context, SEMANAGE_FCONTEXT_ALL);
		int rc = fn(fcontext, arg);

		semanage_fcontext_free(fcontext);
		if (rc < 0)
			return STATUS_ERR;
	}
	return STATUS_SUCCESS;
}

/* What fcontext_matches() has to find: the expression, less what it may
 * end with, matches all of the directory.  An expression that ends in
 * "(/.*)?" keeps that, and so matches what is below its directory, too. */
static bool expected_match(const char *expr, const char *dir)
{
	static const char *const tails[] = { ".+", ".*", "/" };
	size_t len = strlen(expr);
	char pattern[128];
	pcre2_match_data *match_data;
	pcre2_code *re;
	PCRE2_SIZE erroffset;
	int errcode;
	bool matched;

	for (size_t i = 0; i < sizeof(tails) / sizeof(tails[0]); i++) {
		size_t tlen = strlen(tails[i]);

		if (len >= tlen && !strncmp(expr + len - tlen, tails[i], tlen))
			len -= tlen;
	}
	/* as libselinux reads it: all of the expression is anchored */
	snprintf(pattern, sizeof(pattern), "^(?:(?:%.*s)/*)$", (int)len, expr);
	re = pcre2_compile((PCRE2_SPTR)pattern, PCRE2_ZERO_TERMINATED,
			   PCRE2_DOTALL | PCRE2_DOLLAR_ENDONLY, &errcode,
			   &erroffset, NULL);
	assert(re);
	match_data = pcre2_match_data_create_from_pattern(re, NULL);
	assert(match_data);
	matched = pcre2_match(re, (PCRE2_SPTR)dir, PCRE2_ZERO_TERMINATED, 0, 0,
			      match_data, NULL) >= 0;
	pcre2_match_data_free(match_data);
	pcre2_code_free(re);
	return matched;
}

/* The check for a file context of a directory finds the same ones with
 * and without looking at the start of the expression first. */
static void test_fcontext_matches(semanage_handle_t *sh)
{
	static const char *const exprs[] = {
		"/var/www(/.*)?",
		"/var/www/cgi-bin(/.*)?",
		"/var/www",
		"/var/www/",
		"/var/wwwx?",
		"/var/wwwx*",
		"/var/wwwx{0,1}",
		"/var/ww+",
		"/var/www+",
		"/var/wwww+",
		"/var/w.w",
		"/var/[a-z]+",
		"/var/(www|ftp)",
		"/srv/web|/var/www",
		"/var/www|/srv/web",
		"/srv/([^/]*/)?www(/.*)?",
		"/home/lost\\+found(/.*)?",
		"/var/lib\\.d/.*",
		"/.*",
		"/",
		"/var/.+",
		"/var/www.*",
		"(/var)?/www",
		"x?/var/www",
		"/v?ar/www",
		"",
	};
	static const char *const dirs[] = {
		"/var/www",
		"/var/www/",
		"/var/wwww",
		"/var/ww",
		"/var/wwwx",
		"/var/ftp",
		"/srv/web",
		"/srv/www",
		"/srv/a/www",
		"/home/bob",
		"/var",
		"/www",
		"/ar/www",
		"/var/lib.d",
		"/var/libxd",
		"/home/lost+found",
		"/var/www/cgi-bin",
	};
	unsigned matches = 0;

	for (size_t i = 0; i < sizeof(exprs) / sizeof(exprs[0]); i++) {
		for (size_t j = 0; j < sizeof(dirs) / sizeof(dirs[0]); j++) {
			fc_match_handle_t hand = { .dir = dirs[j] };
			semanage_fcontext_t *fcontext = make_context(
				sh, exprs[i], SEMANAGE_FCONTEXT_ALL);
			bool expected = expected_match(exprs[i], dirs[j]);

			assert(fcontext_matches(fcontext, &hand) == 0);
			if (!!hand.matched != expected) {
				fprintf(stderr, "%s on %s: %d, expected %d\n",
					exprs[i], dirs[j], hand.matched,
					expected);
				assert(0);
			}
			matches += expected;
			semanage_fcontext_free(fcontext);
		}
	}
	/* the table has both kinds */
	assert(matches > 20 && matches < 200);
}

/* A file context for a tree that holds the home root of a directory does
 * not count as one for the directory.  Only an expression that is known to
 * label the whole tree is such a file context: the path of the home root or
 * of a directory above it, and "(/.*)?". */
static void test_fcontext_of_tree(semanage_handle_t *sh)
{
	static const struct {
		const char *expr;
		const char *dir;
		const char *within;
		int matched;
	} cases[] = {
		{ "/export(/.*)?", "/export/home/erin", "/export/home", 0 },
		{ "/export/home(/.*)?", "/export/home/erin", "/export/home",
		  0 },
		{ "/export(/.*)?", "/export/home/lab/frank", "/export/home",
		  0 },
		{ "/home(/.*)?", "/home/svc", "/home", 0 },
		/* without a home root, and for the home or a directory in
		 * the home root */
		{ "/export(/.*)?", "/export/home/erin", NULL, 1 },
		{ "/export/home/erin(/.*)?", "/export/home/erin",
		  "/export/home", 1 },
		{ "/export/home/lab(/.*)?", "/export/home/lab/frank",
		  "/export/home", 1 },
		{ "/home/svc(/.*)?", "/home/svc", "/home", 1 },
		/* matches the home root and this home, and no other home */
		{ "/home(/svc(/.*)?)?", "/home/svc", "/home", 1 },
		{ "/home(/svc)?", "/home/svc", "/home", 1 },
		{ "/home|/home/svc(/.*)?", "/home/svc", "/home", 1 },
		{ "/home(/s[^/]*)?(/.*)?", "/home/svc", "/home", 1 },
		/* labels the tree, but is not known to: more than a path */
		{ "/(export|srv)(/.*)?", "/export/home/erin", "/export/home",
		  1 },
		{ "/exp.rt(/.*)?", "/export/home/erin", "/export/home", 1 },
		{ "/export(/home)?(/.*)?", "/export/home/erin", "/export/home",
		  1 },
		/* a path that is no directory above the home root */
		{ "/export/hom(/.*)?", "/export/home/erin", "/export/home", 0 },
		{ "/exp(/.*)?", "/export/home/erin", "/export/home", 0 },
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		fc_match_handle_t hand = { .dir = cases[i].dir,
					   .within = cases[i].within };
		semanage_fcontext_t *fcontext =
			make_context(sh, cases[i].expr, SEMANAGE_FCONTEXT_ALL);

		assert(fcontext_matches(fcontext, &hand) == 0);
		if (hand.matched != cases[i].matched) {
			fprintf(stderr, "%s on %s in %s: %d, expected %d\n",
				cases[i].expr, cases[i].dir,
				cases[i].within ? cases[i].within : "no root",
				hand.matched, cases[i].matched);
			assert(0);
		}
		semanage_fcontext_free(fcontext);
	}
}

static void count_msg(void *arg, semanage_handle_t *sh, const char *fmt, ...)
{
	(void)arg;
	(void)sh;
	if (strstr(fmt, "has a file context in the policy"))
		labeled++;
	if (strstr(fmt, "Could not compile file context expression"))
		uncompiled++;
	if (strstr(fmt, "is already mapped to"))
		conflicts++;
	if (strstr(fmt, "Can't find group named"))
		missing_groups++;
	if (strstr(fmt, "could not look up group %s, ignoring"))
		skipped_groups++;
	if (strstr(fmt, "could not look up user %s, ignoring"))
		skipped_users++;
}

static int map_group(const char *sename, const char *selogin)
{
	return get_group_users(&s, &head, user, sename, selogin);
}

static const char *login_of(const char *name)
{
	genhomedircon_user_entry_t *entry = find_user(head, name);

	return entry ? entry->login : "";
}

static unsigned count_users(void)
{
	genhomedircon_user_entry_t *entry;
	unsigned n = 0;

	for (entry = head; entry; entry = entry->next)
		n++;
	return n;
}

static void reset(void)
{
	while (head)
		pop_user_entry(&head);
	conflicts = missing_groups = group_lookups = labeled = uncompiled = 0;
	skipped_groups = skipped_users = 0;
	lookup_error = member_error = 0;
}

int main(void)
{
	semanage_handle_t sh = { .msg_callback = count_msg };

	sh.sepolh = sepol_handle_create();
	assert(sh.sepolh);
	assert(semanage_user_create(&sh, &user) == 0);
	s.h_semanage = &sh;

	/* each member of a mapped group gets an entry */
	assert(map_group("intern_u", "%interns") == STATUS_SUCCESS);
	assert(count_users() == 2);
	assert(!strcmp(login_of("bob"), "%interns"));
	assert(!strcmp(login_of("zed"), "%interns"));

	/*
	 * bob is reached through a second group mapping: he keeps the first
	 * one, a message says so, and the rest of the group gets its entries
	 */
	assert(map_group("staff_u", "%engineers") == STATUS_SUCCESS);
	assert(conflicts == 1 && count_users() == 3);
	assert(!strcmp(login_of("bob"), "%interns"));
	assert(!strcmp(login_of("carol"), "%engineers"));
	reset();

	/* the same with the two mappings in the other order */
	assert(map_group("staff_u", "%engineers") == STATUS_SUCCESS);
	assert(map_group("intern_u", "%interns") == STATUS_SUCCESS);
	assert(conflicts == 1 && count_users() == 3);
	assert(!strcmp(login_of("bob"), "%engineers"));
	assert(!strcmp(login_of("carol"), "%engineers"));
	assert(!strcmp(login_of("zed"), "%interns"));
	reset();

	/* the same for a user that has the group as its primary group */
	assert(map_group("intern_u", "%interns") == STATUS_SUCCESS);
	assert(map_group("staff_u", "%staff") == STATUS_SUCCESS);
	assert(conflicts == 1 && count_users() == 2);
	assert(!strcmp(login_of("zed"), "%interns"));
	reset();

	/* a member that its group lists twice is no conflict */
	assert(map_group("staff_u", "%doubles") == STATUS_SUCCESS);
	assert(conflicts == 0 && count_users() == 1);
	assert(!strcmp(login_of("twice"), "%doubles"));
	reset();

	/* a mapping for a group that does not exist is left out with a
	 * message, and the mappings after it are used */
	assert(map_group("staff_u", "%nosuchgroup") == STATUS_SUCCESS);
	assert(missing_groups == 1 && count_users() == 0);
	assert(map_group("intern_u", "%interns") == STATUS_SUCCESS);
	assert(count_users() == 2);
	reset();

	/* a group that cannot be looked up is an error: nothing says that
	 * it does not exist */
	lookup_error = EIO;
	assert(map_group("intern_u", "%interns") != STATUS_SUCCESS);
	assert(missing_groups == 0 && count_users() == 0);
	reset();

	/* a group that an NSS service would have to look up that is not
	 * available may not exist: its mapping is left out with a message,
	 * and the mappings after it are used */
	lookup_error = ECONNREFUSED;
	assert(map_group("staff_u", "%engineers") == STATUS_SUCCESS);
	assert(skipped_groups == 1 && missing_groups == 0);
	assert(count_users() == 0);
	lookup_error = 0;
	assert(map_group("intern_u", "%interns") == STATUS_SUCCESS);
	assert(count_users() == 2);
	reset();

	/* some services report a group that does not exist like this */
	lookup_error = ENOENT;
	assert(map_group("staff_u", "%nosuchgroup") == STATUS_SUCCESS);
	assert(missing_groups == 1 && skipped_groups == 0);
	reset();

	/* the same for a member: the others get their entries */
	member_error = ECONNREFUSED;
	assert(map_group("intern_u", "%interns") == STATUS_SUCCESS);
	assert(skipped_users == 1 && count_users() == 1);
	assert(!strcmp(login_of("zed"), "%interns"));
	reset();

	/* but a lookup of a member that really fails is an error */
	member_error = EIO;
	assert(map_group("intern_u", "%interns") < 0);
	assert(skipped_users == 0);
	reset();

	/* so is a member that cannot be added, whether the group lists it
	 * or has it by its primary group */
	fail_user = "zed";
	assert(map_group("intern_u", "%interns") != STATUS_SUCCESS);
	reset();
	fail_user = "dave";
	assert(map_group("staff_u", "%contractors") != STATUS_SUCCESS);
	fail_user = NULL;
	reset();

	/* and one whose lookup has no memory for the buffer that it needs */
	range_error = true;
	assert(add_user(&s, &head, user, "bob", "user_u", "bob") == STATUS_ERR);
	assert(!range_error && !fail_malloc && count_users() == 0);
	reset();
	range_error = true;
	assert(map_group("intern_u", "%interns") != STATUS_SUCCESS);
	assert(!range_error && !fail_malloc);
	reset();

	/* The users cannot all be read: the ones that have the group as
	 * their primary group are not known.  The end of the list is no
	 * error, whatever it leaves in errno. */
	enum_error = EIO;
	assert(map_group("staff_u", "%contractors") != STATUS_SUCCESS);
	enum_error = 0;
	reset();
	enum_end = ENOENT;
	assert(map_group("staff_u", "%contractors") == STATUS_SUCCESS);
	assert(count_users() == 1);
	enum_end = 0;
	reset();

	/* a mapping for the user itself takes precedence: no conflict */
	assert(add_user(&s, &head, user, "bob", "user_u", "bob") ==
	       STATUS_SUCCESS);
	assert(map_group("intern_u", "%interns") == STATUS_SUCCESS);
	assert(map_group("staff_u", "%engineers") == STATUS_SUCCESS);
	assert(conflicts == 0 && count_users() == 3);
	assert(!strcmp(login_of("bob"), "bob"));
	assert(!strcmp(login_of("zed"), "%interns"));
	assert(!strcmp(login_of("carol"), "%engineers"));
	reset();

	/* users with the group as their primary group are members, too */
	assert(map_group("staff_u", "%contractors") == STATUS_SUCCESS);
	assert(count_users() == 1);
	assert(!strcmp(login_of("dave"), "%contractors"));
	reset();

	/* a lookup that had to be retried with a larger buffer succeeds */
	assert(map_group("staff_u", "%admins") == STATUS_SUCCESS);
	assert(group_lookups > 1 && count_users() == 2);
	assert(!strcmp(login_of("carol"), "%admins"));
	assert(!strcmp(login_of("dave"), "%admins"));
	reset();

	/*
	 * A directory that the policy labels is not made a home directory
	 * through a group, whether its account has the group as its
	 * primary group or is listed in it: a message says so, and the
	 * other members get their entries.
	 */
	assert(map_group("user_u", "%www-data") == STATUS_SUCCESS);
	assert(labeled == 1 && count_users() == 0);
	assert(map_group("user_u", "%webteam") == STATUS_SUCCESS);
	assert(labeled == 2 && count_users() == 1);
	assert(!strcmp(login_of("bob"), "%webteam"));
	reset();

	/* a mapping for the account itself is used as it is */
	assert(add_user(&s, &head, user, "www", "user_u", "www") ==
	       STATUS_SUCCESS);
	assert(labeled == 0 && count_users() == 1);
	assert(!strcmp(find_user(head, "www")->home, "/var/www"));
	assert(map_group("user_u", "%www-data") == STATUS_SUCCESS);
	assert(labeled == 0 && count_users() == 1);
	reset();

	/*
	 * A file context for a tree that a home root is in does not keep a
	 * member whose home is in or below that home root from its entry:
	 * the entries for the home root take the place of that file context.
	 * One for a directory in the home root does, as before.  Without
	 * the home root the file context for the tree counts.
	 */
	assert(map_group("user_u", "%remote") == STATUS_SUCCESS);
	assert(labeled == 3 && count_users() == 0);
	reset();
	assert(semanage_list_push(&s.home_roots, "/home") == 0);
	assert(semanage_list_push(&s.home_roots, "/export/home") == 0);
	assert(map_group("user_u", "%remote") == STATUS_SUCCESS);
	assert(labeled == 1 && count_users() == 2);
	assert(!strcmp(find_user(head, "erin")->home, "/export/home/erin"));
	assert(!strcmp(find_user(head, "frank")->home,
		       "/export/home/lab/frank"));
	assert(!find_user(head, "svc"));
	/* the account of a service outside of the home roots, as before */
	assert(map_group("user_u", "%www-data") == STATUS_SUCCESS);
	assert(labeled == 2 && count_users() == 2);
	reset();
	semanage_list_destroy(&s.home_roots);

	/*
	 * A file context that cannot be compiled is an error with a message
	 * that names it, for the home of a member as for a home root.  It
	 * is only compiled for a home that it could match.
	 */
	bad_context = "/var/www(";
	assert(map_group("user_u", "%www-data") != STATUS_SUCCESS);
	assert(uncompiled == 1 && count_users() == 0);
	reset();
	assert(map_group("intern_u", "%interns") == STATUS_SUCCESS);
	assert(uncompiled == 0 && count_users() == 2);
	reset();
	bad_context = NULL;

	/* file contexts that cannot be read are an error */
	contexts_error = true;
	assert(map_group("intern_u", "%interns") != STATUS_SUCCESS);
	contexts_error = false;
	reset();

	test_fcontext_matches(&sh);
	test_fcontext_of_tree(&sh);

	semanage_user_free(user);
	sepol_handle_destroy(sh.sepolh);
	printf("genhomedircon group members: all cases passed\n");
	return 0;
}

/* SPDX-License-Identifier: CC0-1.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include <stdarg.h>
#include "../../src/genhomedircon.c"

/*
 * The messages of genhomedircon name users and home directories that the
 * name service chose. A line feed in one of them would start a line that
 * reads like a message of its own, and an escape sequence would be run by
 * the terminal that shows it: a message has printable ASCII characters
 * only, and the other bytes as \xHH.
 */

#define GROUP "finance"
#define OTHER_GROUP "audit"

#define FORGED "eve\nlibsemanage.add_user: user root not in password file"
#define COLORED "mal\x1b[31mlory"
#define NOT_UTF8 "bad\xff\nname"
#define MISSING "ghost\r\nlibsemanage: gone"
#define PATH_NAME "trudy\n/etc/shadow"
#define IN_TWO "dup\tuser"
#define ABOVE_ROOT "peggy\x07"
#define BACKSLASH "back\\x0aslash"

static char long_name[2001];

static const struct {
	const char *name;
	uid_t uid;
	const char *home;
} accounts[] = {
	/* no absolute path */
	{ FORGED, 1001, "no\x1b[2Jwhere" },
	/* the policy has a file context for /opt/app */
	{ COLORED, 1002, "/opt/app/mallory" },
	{ NOT_UTF8, 1003, "/home/bad" },
	{ PATH_NAME, 1005, "/home/trudy" },
	{ IN_TWO, 1006, "/home/dup" },
	/* a home root is in this home */
	{ ABOVE_ROOT, 1007, "/srv\x7f" },
	{ BACKSLASH, 1008, "relative\\home" },
	{ "caf\xc3\xa9", 1009, "caf\xc3\xa9" },
};

static const struct {
	const char *login;
	const char *seuser;
} mappings[] = {
	{ "%" GROUP, "staff_u" },
	{ "%" OTHER_GROUP, "staff_u" },
};

static char messages[16384];
static unsigned int calls;

__attribute__((format(printf, 3, 4))) static void
msg_handler(void *varg, semanage_handle_t *handle, const char *fmt, ...)
{
	size_t len = strlen(messages);
	va_list ap;

	(void)varg;
	(void)handle;
	va_start(ap, fmt);
	assert((size_t)vsnprintf(messages + len, sizeof(messages) - len, fmt,
				 ap) < sizeof(messages) - len - 1);
	va_end(ap);
	strcat(messages, "\n");
	calls++;
}

int __wrap_semanage_seuser_list(semanage_handle_t *sh,
				semanage_seuser_t ***records,
				unsigned int *count);
int __wrap_semanage_seuser_list(semanage_handle_t *sh,
				semanage_seuser_t ***records,
				unsigned int *count)
{
	unsigned int n = sizeof(mappings) / sizeof(mappings[0]);
	semanage_seuser_t **list = calloc(n, sizeof(*list));

	assert(list);
	for (unsigned int i = 0; i < n; i++) {
		assert(semanage_seuser_create(sh, &list[i]) == 0);
		assert(semanage_seuser_set_name(sh, list[i],
						mappings[i].login) == 0);
		assert(semanage_seuser_set_sename(sh, list[i],
						  mappings[i].seuser) == 0);
	}
	*records = list;
	*count = n;
	return STATUS_SUCCESS;
}

int __wrap_semanage_user_list(semanage_handle_t *sh, semanage_user_t ***records,
			      unsigned int *count);
int __wrap_semanage_user_list(semanage_handle_t *sh, semanage_user_t ***records,
			      unsigned int *count)
{
	semanage_user_t **list = calloc(1, sizeof(*list));

	assert(list);
	assert(semanage_user_create(sh, &list[0]) == 0);
	assert(semanage_user_set_name(sh, list[0], "staff_u") == 0);
	assert(semanage_user_set_prefix(sh, list[0], "staff") == 0);
	assert(semanage_user_add_role(sh, list[0], "staff_r") == 0);
	*records = list;
	*count = 1;
	return STATUS_SUCCESS;
}

static struct passwd *fill(size_t i, struct passwd *pwd, char *buf,
			   size_t buflen)
{
	static char shell[] = "/bin/bash";
	int len = snprintf(buf, buflen, "%s%c%s", accounts[i].name, '\0',
			   accounts[i].home);

	assert(len > 0 && (size_t)len < buflen);
	memset(pwd, 0, sizeof(*pwd));
	pwd->pw_name = buf;
	pwd->pw_dir = buf + strlen(buf) + 1;
	pwd->pw_shell = shell;
	pwd->pw_uid = accounts[i].uid;
	pwd->pw_gid = accounts[i].uid;
	return pwd;
}

int __wrap_getpwnam_r(const char *name, struct passwd *pwd, char *buf,
		      size_t buflen, struct passwd **result);
int __wrap_getpwnam_r(const char *name, struct passwd *pwd, char *buf,
		      size_t buflen, struct passwd **result)
{
	*result = NULL;
	for (size_t i = 0; i < sizeof(accounts) / sizeof(accounts[0]); i++) {
		if (strcmp(accounts[i].name, name) == 0) {
			*result = fill(i, pwd, buf, buflen);
			break;
		}
	}
	return 0;
}

int __wrap_getgrnam_r(const char *name, struct group *grp, char *buf,
		      size_t buflen, struct group **result);
int __wrap_getgrnam_r(const char *name, struct group *grp, char *buf,
		      size_t buflen, struct group **result)
{
	static char forged[] = FORGED, colored[] = COLORED;
	static char not_utf8[] = NOT_UTF8, missing[] = MISSING;
	static char path_name[] = PATH_NAME, in_two[] = IN_TWO;
	static char above_root[] = ABOVE_ROOT, backslash[] = BACKSLASH;
	static char utf8[] = "caf\xc3\xa9";
	static char *members[] = { forged,    colored,	 not_utf8,   missing,
				   path_name, in_two,	 above_root, backslash,
				   utf8,      long_name, NULL };
	static char *other_members[] = { in_two, NULL };
	static char group[] = GROUP, other_group[] = OTHER_GROUP;
	bool other = !strcmp(name, OTHER_GROUP);

	(void)buf;
	(void)buflen;
	assert(other || !strcmp(name, GROUP));
	memset(grp, 0, sizeof(*grp));
	grp->gr_name = other ? other_group : group;
	grp->gr_gid = other ? 2001 : 2000;
	grp->gr_mem = other ? other_members : members;
	*result = grp;
	return 0;
}

static size_t next_account;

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
	static struct passwd pwd;
	static char buf[256];

	if (next_account >= sizeof(accounts) / sizeof(accounts[0])) {
		errno = 0;
		return NULL;
	}
	return fill(next_account++, &pwd, buf, sizeof(buf));
}

char *__wrap_semanage_findval(const char *file, const char *key,
			      const char *sep);
char *__wrap_semanage_findval(const char *file, const char *key,
			      const char *sep)
{
	(void)file;
	(void)sep;
	return !strcmp(key, "HOME") ? strdup("/home") : NULL;
}

char *__wrap_semanage_findval_last(const char *file, const char *key,
				   const char *sep);
char *__wrap_semanage_findval_last(const char *file, const char *key,
				   const char *sep)
{
	return __wrap_semanage_findval(file, key, sep);
}

FILE *__real_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode)
{
	if (!strcmp(path, PATH_SHELLS_FILE) ||
	    !strcmp(path, PATH_ETC_LOGIN_DEFS) ||
	    !strcmp(path, PATH_ETC_LIBUSER)) {
		FILE *fp = tmpfile();

		assert(fp);
		assert(fputs(!strcmp(path, PATH_SHELLS_FILE) ?
				     "/bin/bash\n" :
				     "UID_MIN 1000\nUID_MAX 60000\n",
			     fp) >= 0);
		rewind(fp);
		return fp;
	}
	return __real_fopen(path, mode);
}

int __wrap_stat(const char *path, struct stat *sb);
int __real_stat(const char *path, struct stat *sb);
int __wrap_stat(const char *path, struct stat *sb)
{
	if (!strcmp(path, PATH_EXPORT_HOME)) {
		errno = ENOENT;
		return -1;
	}
	return __real_stat(path, sb);
}

/* The policy has a file context for /opt/app and all that is in it. */
int __wrap_semanage_fcontext_iterate(semanage_handle_t *sh,
				     int (*fn)(const semanage_fcontext_t *,
					       void *),
				     void *arg);
int __wrap_semanage_fcontext_iterate(semanage_handle_t *sh,
				     int (*fn)(const semanage_fcontext_t *,
					       void *),
				     void *arg)
{
	fc_match_handle_t *match = arg;

	(void)sh;
	(void)fn;
	if (!strncmp(match->dir, "/opt/app", strlen("/opt/app")))
		match->matched = 1;
	return STATUS_SUCCESS;
}

int __wrap_sepol_context_check(sepol_handle_t *sh, const sepol_policydb_t *p,
			       const sepol_context_t *c);
int __wrap_sepol_context_check(sepol_handle_t *sh, const sepol_policydb_t *p,
			       const sepol_context_t *c)
{
	(void)sh;
	(void)p;
	(void)c;
	return 0;
}

static char home_template[] = "HOME_DIR/.+\tsystem_u:object_r:user_home_t:s0";
static char user_template[] =
	"/var/mail/USER\t--\tsystem_u:object_r:mail_spool_t:s0";

int main(void)
{
	static const char *const expected[] = {
		/* the scan of the password file for home roots */
		"user eve\\x0alibsemanage.add_user: user root not in password file has an invalid home directory, ignoring\n",
		"\nmal\\x1b[31mlory homedir /opt/app/mallory or its parent directory conflicts with",
		"user back\\x5cx0aslash has an invalid home directory, ignoring\n",
		"user caf\\xc3\\xa9 has an invalid home directory, ignoring\n",
		/* the members of a group with a login mapping */
		"user eve\\x0alibsemanage.add_user: user root not in password file has an invalid home directory \"no\\x1b[2Jwhere\", ignoring\n",
		"The home directory /opt/app/mallory of user mal\\x1b[31mlory, a member of group " GROUP
		",",
		"invalid user name \"bad\\xff\\x0aname\", ignoring\n",
		"user ghost\\x0d\\x0alibsemanage: gone not in password file\n",
		"The name of trudy\\x0a/etc/shadow, a member of the group " GROUP
		", is not a single path component",
		"User dup\\x09user is already mapped to group ",
		"user peggy\\x07 has the home directory \"/srv\\x7f\", which is or holds the home root /srv\\x7f/users, ignoring\n",
		"user back\\x5cx0aslash has an invalid home directory \"relative\\x5chome\", ignoring\n",
		"user caf\\xc3\\xa9 has an invalid home directory \"caf\\xc3\\xa9\", ignoring\n",
		/* the start of a name that is too long to show */
		"aaaaaaaa... not in password file\n",
	};
	char root[] = "/srv\x7f/users";
	semanage_list_t home_tpl = { .data = home_template };
	semanage_list_t user_tpl = { .data = user_template };
	semanage_handle_t sh = { .msg_callback = msg_handler };
	genhomedircon_settings_t s = { .usepasswd = 1, .h_semanage = &sh };
	semanage_list_t *homes = NULL;
	unsigned int lines = 0;
	char *buf = NULL, *p;
	size_t len = 0;
	FILE *out;

	memset(long_name, 'a', sizeof(long_name) - 1);

	sh.sepolh = sepol_handle_create();
	assert(sh.sepolh);
	assert(sepol_policydb_create(&s.policydb) == 0);

	assert(get_home_dirs(&s, &homes) == STATUS_SUCCESS);
	assert(semanage_list_find(homes, "/home"));
	assert(semanage_list_push(&homes, root) == 0);
	s.home_roots = homes;

	out = open_memstream(&buf, &len);
	assert(out);
	assert(write_gen_home_dir_context(&s, out, NULL, &user_tpl,
					  &home_tpl) == STATUS_SUCCESS);
	assert(fclose(out) == 0);

	/* one line for each message, and nothing that is not to be seen */
	for (p = messages; *p; p++) {
		unsigned char c = (unsigned char)*p;

		if (c == '\n') {
			lines++;
		} else if (c < ' ' || c > '~') {
			fprintf(stderr, "the byte 0x%02x in the messages:\n%s",
				c, messages);
			abort();
		}
	}
	if (lines != calls) {
		fprintf(stderr, "%u lines for %u messages:\n%s", lines, calls,
			messages);
		abort();
	}

	for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
		if (!strstr(messages, expected[i])) {
			fprintf(stderr, "no \"%s\" in:\n%s", expected[i],
				messages);
			abort();
		}
	}
	/* ... which is cut off after 1024 characters */
	p = strstr(messages, "user aaaa");
	assert(p && strspn(p + strlen("user "), "a") == 1024);

	free(buf);
	semanage_list_destroy(&homes);
	sepol_policydb_free(s.policydb);
	sepol_handle_destroy(sh.sepolh);
	printf("genhomedircon messages: %u messages, %zu checks passed\n",
	       calls, sizeof(expected) / sizeof(expected[0]) + 3);
	return 0;
}

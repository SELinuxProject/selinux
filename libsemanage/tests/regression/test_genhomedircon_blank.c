/* SPDX-License-Identifier: CC0-1.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include <stdarg.h>
#include <selinux/label.h>
#include "../../src/genhomedircon.c"

/*
 * The name service may serve a login name or a home directory with white
 * space or a control character in it. Such a user keeps the entries of the
 * login mapping: the characters are written as \xHH, which is what they are
 * in a regular expression, and neither end an entry nor start a line.
 */

#define GROUP "finance"
#define GROUP_GID 2000
#define FORGED "trent\nforged\tsystem_u:object_r:etc_t:s0"
#define FORGED_PATH "mallory\n/etc/shadow\tsystem_u:object_r:etc_t:s0"

static const struct {
	const char *name;
	uid_t uid;
	gid_t gid;
	const char *home;
} accounts[] = {
	/* members of the group */
	{ "alice smith", 1001, 1001, "/home/alice" },
	{ FORGED, 1004, 1004, "/home/trent" },
	{ FORGED_PATH, 1005, 1005, "/home/mallory" },
	/* the group is the primary group of this one */
	{ "eve", 1002, GROUP_GID, "/home/eve doe" },
	/* these have a login mapping of their own */
	{ "bob\tjones", 1003, 1003, "/home/bob" },
	{ "carol lee", 1006, 1006, "/home/carol" },
	{ "dave", 1007, 1007, "/home/caf\xc3\xa9 \x1b[2K/dave" },
};

static const struct {
	const char *login;
	const char *seuser;
} mappings[] = {
	{ "%" GROUP, "finance_u" },
	{ "bob\tjones", "staff_u" },
	/* an SELinux user that the policy does not have */
	{ "carol lee", "ghost_u" },
	{ "dave", "staff_u" },
};

static char warnings[2048];

__attribute__((format(printf, 3, 4))) static void
msg_handler(void *varg, semanage_handle_t *handle, const char *fmt, ...)
{
	size_t len = strlen(warnings);
	va_list ap;

	(void)varg;
	(void)handle;
	va_start(ap, fmt);
	vsnprintf(warnings + len, sizeof(warnings) - len, fmt, ap);
	va_end(ap);
	strncat(warnings, "\n", sizeof(warnings) - strlen(warnings) - 1);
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
	static const char *const names[] = { "finance_u", "staff_u" };
	unsigned int n = sizeof(names) / sizeof(names[0]);
	semanage_user_t **list = calloc(n, sizeof(*list));

	assert(list);
	for (unsigned int i = 0; i < n; i++) {
		assert(semanage_user_create(sh, &list[i]) == 0);
		assert(semanage_user_set_name(sh, list[i], names[i]) == 0);
		assert(semanage_user_set_prefix(sh, list[i], "staff") == 0);
		assert(semanage_user_add_role(sh, list[i], "user_r") == 0);
	}
	*records = list;
	*count = n;
	return STATUS_SUCCESS;
}

static struct passwd *fill(size_t i, struct passwd *pwd, char *buf,
			   size_t buflen)
{
	int len = snprintf(buf, buflen, "%s%c%s", accounts[i].name, '\0',
			   accounts[i].home);

	assert(len > 0 && (size_t)len < buflen);
	memset(pwd, 0, sizeof(*pwd));
	pwd->pw_name = buf;
	pwd->pw_dir = buf + strlen(buf) + 1;
	pwd->pw_uid = accounts[i].uid;
	pwd->pw_gid = accounts[i].gid;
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
	static char group[] = GROUP;
	static char alice[] = "alice smith", trent[] = FORGED;
	static char mallory[] = FORGED_PATH;
	static char *members[] = { alice, trent, mallory, NULL };

	(void)buf;
	(void)buflen;
	assert(!strcmp(name, GROUP));
	memset(grp, 0, sizeof(*grp));
	grp->gr_name = group;
	grp->gr_gid = GROUP_GID;
	grp->gr_mem = members;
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

/* No file context stands in the way of a home directory. */
int __wrap_semanage_fcontext_iterate(semanage_handle_t *sh,
				     int (*fn)(const semanage_fcontext_t *,
					       void *),
				     void *arg);
int __wrap_semanage_fcontext_iterate(semanage_handle_t *sh,
				     int (*fn)(const semanage_fcontext_t *,
					       void *),
				     void *arg)
{
	(void)sh;
	(void)fn;
	(void)arg;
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

/* the last entry that matches a path is the one that labels it */
static char role_template[] = "HOME_DIR/.+\tsystem_u:object_r:ROLE_home_t:s0";
static char home_template[] =
	"HOME_DIR/\\.ssh(/.*)?\tsystem_u:object_r:ssh_home_t:s0";
static char name_template[] =
	"/var/spool/drop/%{USERNAME}(/.*)?\tsystem_u:object_r:user_spool_t:s0";
static char id_template[] =
	"/run/user/%{USERID}(/.*)?\tsystem_u:object_r:user_tmp_t:s0";
static char user_template[] =
	"/var/mail/USER\t--\tsystem_u:object_r:mail_spool_t:s0";

static unsigned int count(const char *text, const char *str)
{
	unsigned int n = 0;

	for (; (text = strstr(text, str)); text += strlen(str))
		n++;
	return n;
}

/*
 * Every line is a comment or an entry for one of the templates. Return the
 * number of entries.
 */
static unsigned int check_lines(const char *text)
{
	static const char *const starts[] = { "#", "/home/", "/var/spool/drop/",
					      "/run/user/", "/var/mail/" };
	unsigned int entries = 0;

	while (*text) {
		size_t len = strcspn(text, "\n"), i;

		for (i = 0; i < sizeof(starts) / sizeof(starts[0]); i++)
			if (!strncmp(text, starts[i], strlen(starts[i])))
				break;
		if (len && i == sizeof(starts) / sizeof(starts[0])) {
			fprintf(stderr, "unexpected line \"%.*s\"\n", (int)len,
				text);
			abort();
		}
		/* the context is the last of two or three fields */
		if (len && text[0] != '#') {
			unsigned int tabs = 0;

			for (i = 0; i < len; i++)
				tabs += text[i] == '\t';
			assert(tabs == 1 || tabs == 2);
			assert(!memchr(text, ' ', len));
			entries++;
		}
		text += len + (text[len] == '\n');
	}
	return entries;
}

/* Write the entries where libselinux reads them, and look paths up. */
static unsigned int check_lookups(const char *text)
{
	static const struct {
		const char *path;
		mode_t mode;
		const char *context; /* NULL: no entry */
	} lookups[] = {
		{ "/home/eve doe/.ssh/id_ed25519", S_IFREG,
		  "finance_u:object_r:ssh_home_t:s0" },
		{ "/home/eve doe/notes", S_IFREG,
		  "finance_u:object_r:staff_home_t:s0" },
		{ "/home/evexdoe/notes", S_IFREG, NULL },
		{ "/home/eve", S_IFDIR, NULL },
		{ "/var/spool/drop/alice smith/in", S_IFREG,
		  "finance_u:object_r:user_spool_t:s0" },
		{ "/var/mail/alice smith", S_IFREG,
		  "finance_u:object_r:mail_spool_t:s0" },
		{ "/var/mail/alice", S_IFREG, NULL },
		{ "/var/mail/bob\tjones", S_IFREG,
		  "staff_u:object_r:mail_spool_t:s0" },
		{ "/var/mail/" FORGED, S_IFREG,
		  "finance_u:object_r:mail_spool_t:s0" },
		{ "/var/mail/trent", S_IFREG, NULL },
		{ "/home/carol/notes", S_IFREG,
		  "ghost_u:object_r:user_home_t:s0" },
		{ "/home/caf\xc3\xa9 \x1b[2K/dave/notes", S_IFREG,
		  "staff_u:object_r:staff_home_t:s0" },
		{ "/home/caf\xc3\xa9/dave/notes", S_IFREG, NULL },
	};
	char path[] = "/tmp/test-genhomedircon-blank.XXXXXX";
	struct selinux_opt opts[] = { { SELABEL_OPT_PATH, path } };
	struct selabel_handle *hnd;
	int fd = mkstemp(path);
	unsigned int i;

	assert(fd >= 0);
	assert(write(fd, text, strlen(text)) == (ssize_t)strlen(text));
	assert(close(fd) == 0);
	hnd = selabel_open(SELABEL_CTX_FILE, opts, 1);
	assert(unlink(path) == 0);
	assert(hnd);

	for (i = 0; i < sizeof(lookups) / sizeof(lookups[0]); i++) {
		char *con = NULL;
		int rc = selabel_lookup_raw(hnd, &con, lookups[i].path,
					    lookups[i].mode);

		if (lookups[i].context ?
			    rc != 0 || strcmp(con, lookups[i].context) :
			    rc == 0) {
			fprintf(stderr, "%s: %s, expected %s\n",
				lookups[i].path, rc ? "no entry" : con,
				lookups[i].context ? lookups[i].context :
						     "no entry");
			abort();
		}
		free(con);
	}
	selabel_close(hnd);
	return i;
}

int main(void)
{
	static const struct {
		const char *line;
		unsigned int times;
	} expected[] = {
		/* a member with a blank in the name */
		{ "# Home Context for user alice\\x20smith\n", 1 },
		{ "\n/home/alice/\\.ssh(/.*)?\tfinance_u:", 1 },
		{ "\n/var/spool/drop/alice\\x20smith(/.*)?\tfinance_u:", 1 },
		{ "\n/run/user/1001(/.*)?\tfinance_u:", 1 },
		{ "\n/var/mail/alice\\x20smith\t--\tfinance_u:", 1 },
		/* ... and with a line of its own making in the name */
		{ "# Home Context for user trent\\x0aforged\\x09system_u:object_r:etc_t:s0\n",
		  1 },
		{ "\n/var/mail/trent\\x0aforged\\x09system_u:object_r:etc_t:s0\t--\tfinance_u:",
		  1 },
		{ "\n/run/user/1004(/.*)?\tfinance_u:", 1 },
		{ "\nforged", 0 },
		/* ... which is a path as well: nothing is made of the name */
		{ "# Home Context for user mallory\\x0a/etc/shadow\\x09system_u:object_r:etc_t:s0\n",
		  1 },
		{ "\n/home/mallory/\\.ssh(/.*)?\tfinance_u:", 1 },
		{ "\n/run/user/1005(/.*)?\tfinance_u:", 1 },
		{ "\n/var/mail/mallory", 0 },
		{ "\n/etc/shadow", 0 },
		/* a blank in the home directory */
		{ "# Home Context for user eve\n", 1 },
		{ "\n/home/eve\\x20doe/\\.ssh(/.*)?\tfinance_u:", 1 },
		{ "\n/home/eve\\x20doe/.+\tfinance_u:object_r:staff_home_t:s0\n",
		  1 },
		{ "\n/var/mail/eve\t--\tfinance_u:", 1 },
		/* the name that the administrator gave a mapping */
		{ "# Home Context for user bob\\x09jones\n", 1 },
		{ "\n/home/bob/\\.ssh(/.*)?\tstaff_u:", 1 },
		{ "\n/var/mail/bob\\x09jones\t--\tstaff_u:", 1 },
		/* no SELinux user to take the prefix from, and not the name */
		{ "\n/home/carol/.+\tghost_u:object_r:user_home_t:s0\n", 1 },
		{ "\n/var/mail/carol\\x20lee\t--\tghost_u:", 1 },
		/* UTF-8 stays as it is */
		{ "\n/home/caf\xc3\xa9\\x20\\x1b\\[2K/dave/.+\tstaff_u:", 1 },
		{ "\n/var/mail/dave\t--\tstaff_u:", 1 },
	};
	semanage_list_t ssh_tpl = { .data = home_template };
	semanage_list_t home_tpl = { .data = role_template, .next = &ssh_tpl };
	semanage_list_t id_tpl = { .data = id_template };
	semanage_list_t name_tpl = { .data = name_template, .next = &id_tpl };
	semanage_list_t user_tpl = { .data = user_template };
	semanage_handle_t sh = { .msg_callback = msg_handler };
	genhomedircon_settings_t s = { .usepasswd = 1, .h_semanage = &sh };
	unsigned int checks = sizeof(expected) / sizeof(expected[0]);
	char *buf = NULL;
	size_t len = 0;
	FILE *out;

	sh.sepolh = sepol_handle_create();
	assert(sh.sepolh);
	assert(sepol_policydb_create(&s.policydb) == 0);

	out = open_memstream(&buf, &len);
	assert(out);
	assert(write_gen_home_dir_context(&s, out, &name_tpl, &user_tpl,
					  &home_tpl) == STATUS_SUCCESS);
	assert(fclose(out) == 0);

	for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
		if (count(buf, expected[i].line) != expected[i].times) {
			fprintf(stderr, "expected %u of \"%s\" in:\n%s",
				expected[i].times, expected[i].line, buf);
			abort();
		}
	}
	/* 7 users with 5 entries each, less the 2 for a name that is a path */
	if (check_lines(buf) != 7 * 5 - 2) {
		fprintf(stderr, "unexpected number of entries in:\n%s", buf);
		abort();
	}
	checks++;
	checks += check_lookups(buf);

	/* no user is left out: the one warning is about the path */
	if (count(warnings, "ignoring") != 0 ||
	    count(warnings, "is not a single path component") != 1) {
		fprintf(stderr, "unexpected warnings:\n%s", warnings);
		abort();
	}
	checks++;

	free(buf);
	sepol_policydb_free(s.policydb);
	sepol_handle_destroy(sh.sepolh);
	printf("genhomedircon blanks: %u checks passed\n", checks);
	return 0;
}

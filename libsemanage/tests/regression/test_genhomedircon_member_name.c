/* SPDX-License-Identifier: CC0-1.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include <stdarg.h>
#include "../../src/genhomedircon.c"

/*
 * USER and %{USERNAME} in a file context stand for one component of a path.
 * The members of a group that has a login mapping are named by the name
 * service, and a name with a "/" in it is a path: a member alice/payroll
 * would get the entries for a directory of alice. Such a member gets the
 * entries that are not made of its name, and no others.
 */

#define GROUP "contractors"

static const struct {
	const char *name;
	uid_t uid;
	const char *home;
} accounts[] = {
	{ "mallory", 1001, "/home/mallory" },
	{ "alice/payroll", 1002, "/home/payroll" },
	/* this one has a login mapping of its own */
	{ "DOM/dave", 1003, "/home/dave" },
};

static const struct {
	const char *login;
	const char *seuser;
} mappings[] = {
	{ "%" GROUP, "guest_u" },
	{ "DOM/dave", "staff_u" },
};

static char warnings[1024];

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
	static const char *const names[] = { "guest_u", "staff_u" };
	unsigned int n = sizeof(names) / sizeof(names[0]);
	semanage_user_t **list = calloc(n, sizeof(*list));

	assert(list);
	for (unsigned int i = 0; i < n; i++) {
		assert(semanage_user_create(sh, &list[i]) == 0);
		assert(semanage_user_set_name(sh, list[i], names[i]) == 0);
		assert(semanage_user_set_prefix(sh, list[i], "user") == 0);
		assert(semanage_user_add_role(sh, list[i], "user_r") == 0);
	}
	*records = list;
	*count = n;
	return STATUS_SUCCESS;
}

int __wrap_getpwnam_r(const char *name, struct passwd *pwd, char *buf,
		      size_t buflen, struct passwd **result);
int __wrap_getpwnam_r(const char *name, struct passwd *pwd, char *buf,
		      size_t buflen, struct passwd **result)
{
	*result = NULL;
	for (size_t i = 0; i < sizeof(accounts) / sizeof(accounts[0]); i++) {
		int len;

		if (strcmp(accounts[i].name, name) != 0)
			continue;
		len = snprintf(buf, buflen, "%s%c%s", accounts[i].name, '\0',
			       accounts[i].home);
		assert(len > 0 && (size_t)len < buflen);
		memset(pwd, 0, sizeof(*pwd));
		pwd->pw_name = buf;
		pwd->pw_dir = buf + strlen(buf) + 1;
		pwd->pw_uid = accounts[i].uid;
		pwd->pw_gid = accounts[i].uid;
		*result = pwd;
		break;
	}
	return 0;
}

int __wrap_getgrnam_r(const char *name, struct group *grp, char *buf,
		      size_t buflen, struct group **result);
int __wrap_getgrnam_r(const char *name, struct group *grp, char *buf,
		      size_t buflen, struct group **result)
{
	static char group[] = GROUP;
	static char mallory[] = "mallory", payroll[] = "alice/payroll";
	static char *members[] = { mallory, payroll, NULL };

	(void)buf;
	(void)buflen;
	assert(!strcmp(name, GROUP));
	memset(grp, 0, sizeof(*grp));
	grp->gr_name = group;
	grp->gr_gid = 2000;
	grp->gr_mem = members;
	*result = grp;
	return 0;
}

void __wrap_setpwent(void);
void __wrap_endpwent(void);
struct passwd *__wrap_getpwent(void);
void __wrap_setpwent(void)
{
}
void __wrap_endpwent(void)
{
}
struct passwd *__wrap_getpwent(void)
{
	return NULL;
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

int main(void)
{
	static const struct {
		const char *line;
		unsigned int times;
	} expected[] = {
		/* a member with a name */
		{ "\n/home/mallory/\\.ssh(/.*)?\tguest_u:", 1 },
		{ "\n/var/spool/drop/mallory(/.*)?\tguest_u:", 1 },
		{ "\n/run/user/1001(/.*)?\tguest_u:", 1 },
		{ "\n/var/mail/mallory\t--\tguest_u:", 1 },
		/* a member with a path for a name */
		{ "\n/home/payroll/\\.ssh(/.*)?\tguest_u:", 1 },
		{ "\n/run/user/1002(/.*)?\tguest_u:", 1 },
		{ "alice", 1 }, /* the comment that names the user */
		{ "# Home Context for user alice/payroll\n", 1 },
		/* the name that the administrator gave a mapping */
		{ "\n/home/dave/\\.ssh(/.*)?\tstaff_u:", 1 },
		{ "\n/var/spool/drop/DOM/dave(/.*)?\tstaff_u:", 1 },
		{ "\n/run/user/1003(/.*)?\tstaff_u:", 1 },
		{ "\n/var/mail/DOM/dave\t--\tstaff_u:", 1 },
	};
	semanage_list_t home_tpl = { .data = home_template };
	semanage_list_t id_tpl = { .data = id_template };
	semanage_list_t name_tpl = { .data = name_template, .next = &id_tpl };
	semanage_list_t user_tpl = { .data = user_template };
	semanage_handle_t sh = { .msg_callback = msg_handler };
	genhomedircon_settings_t s = { .usepasswd = 1, .h_semanage = &sh };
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
	/* one warning, about the member whose entries are left out */
	if (count(warnings, "\n") != 1 || !strstr(warnings, "alice/payroll") ||
	    !strstr(warnings, GROUP)) {
		fprintf(stderr, "unexpected warnings:\n%s", warnings);
		abort();
	}

	free(buf);
	sepol_policydb_free(s.policydb);
	sepol_handle_destroy(sh.sepolh);
	printf("genhomedircon member names: %zu checks passed\n",
	       sizeof(expected) / sizeof(expected[0]) + 1);
	return 0;
}

/* SPDX-License-Identifier: CC0-1.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#ifndef GENERATOR_SOURCE
#define GENERATOR_SOURCE "../../src/genhomedircon.c"
#endif
#include GENERATOR_SOURCE

/*
 * A login mapping may name an SELinux user that the policy does not (or no
 * longer) define. genhomedircon then has no user record for the mapping
 * and must fall back to default values without looking at the record.
 */

#define LOGIN "alice"
#define GROUP "staff"
#define GROUP_LOGIN "%" GROUP
#define SEUSER "staff_u"
#define ROLE "staff_r"

static const struct scenario {
	const char *login; /* login name of the mapping to SEUSER */
	bool defined; /* does the policy define SEUSER? */
	const char *prefix; /* userprefix of SEUSER, if defined */
	const char *expected_prefix;
	const char *expected_role;
} *cur;

int __wrap_semanage_seuser_list(semanage_handle_t *sh,
				semanage_seuser_t ***records,
				unsigned int *count);
int __wrap_semanage_seuser_list(semanage_handle_t *sh,
				semanage_seuser_t ***records,
				unsigned int *count)
{
	semanage_seuser_t **list = calloc(1, sizeof(*list));
	assert(list);
	assert(semanage_seuser_create(sh, &list[0]) == 0);
	assert(semanage_seuser_set_name(sh, list[0], cur->login) == 0);
	assert(semanage_seuser_set_sename(sh, list[0], SEUSER) == 0);
	*records = list;
	*count = 1;
	return STATUS_SUCCESS;
}

static semanage_user_t *policy_user(semanage_handle_t *sh)
{
	semanage_user_t *user = NULL;
	assert(semanage_user_create(sh, &user) == 0);
	assert(semanage_user_set_name(sh, user, SEUSER) == 0);
	assert(semanage_user_set_prefix(sh, user, cur->prefix) == 0);
	assert(semanage_user_add_role(sh, user, ROLE) == 0);
	return user;
}

int __wrap_semanage_user_list(semanage_handle_t *sh, semanage_user_t ***records,
			      unsigned int *count);
int __wrap_semanage_user_list(semanage_handle_t *sh, semanage_user_t ***records,
			      unsigned int *count)
{
	semanage_user_t **list = calloc(1, sizeof(*list));
	assert(list);
	if (cur->defined)
		list[0] = policy_user(sh);
	*records = list;
	*count = cur->defined ? 1 : 0;
	return STATUS_SUCCESS;
}

int __wrap_semanage_user_query(semanage_handle_t *sh,
			       const semanage_user_key_t *key,
			       semanage_user_t **response);
int __wrap_semanage_user_query(semanage_handle_t *sh,
			       const semanage_user_key_t *key,
			       semanage_user_t **response)
{
	(void)key;
	if (!cur->defined)
		return STATUS_ERR;
	*response = policy_user(sh);
	return STATUS_SUCCESS;
}

int __wrap_getpwnam_r(const char *name, struct passwd *pwd, char *buf,
		      size_t buflen, struct passwd **result);
int __wrap_getpwnam_r(const char *name, struct passwd *pwd, char *buf,
		      size_t buflen, struct passwd **result)
{
	static char login[] = LOGIN, home[] = "/home/" LOGIN;
	(void)buf;
	(void)buflen;
	assert(!strcmp(name, LOGIN));
	memset(pwd, 0, sizeof(*pwd));
	pwd->pw_name = login;
	pwd->pw_uid = 1000;
	pwd->pw_gid = 1000;
	pwd->pw_dir = home;
	*result = pwd;
	return 0;
}

int __wrap_getgrnam_r(const char *name, struct group *grp, char *buf,
		      size_t buflen, struct group **result);
int __wrap_getgrnam_r(const char *name, struct group *grp, char *buf,
		      size_t buflen, struct group **result)
{
	static char group[] = GROUP, login[] = LOGIN;
	static char *members[] = { login, NULL };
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

/* No file context stands in the way of the home directory of the group. */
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

int main(void)
{
	static const struct scenario scenarios[] = {
		/* the SELinux user exists: its prefix decides */
		{ LOGIN, true, ROLE, ROLE, ROLE },
		{ LOGIN, true, OBJECT_R, OBJECT_R, OBJECT_R },
		{ LOGIN, true, "user", "user", NULL },
		{ GROUP_LOGIN, true, ROLE, ROLE, ROLE },
		{ DEFAULT_LOGIN, true, ROLE, ROLE, ROLE },
		{ DEFAULT_LOGIN, true, "user", "user", NULL },
		/* the SELinux user is missing: the login name is the prefix */
		{ LOGIN, false, NULL, LOGIN, NULL },
		{ GROUP_LOGIN, false, NULL, LOGIN, NULL },
		{ DEFAULT_LOGIN, false, NULL, DEFAULT_LOGIN, NULL },
	};
	semanage_handle_t sh = { 0 };
	unsigned cases = 0;
	sh.sepolh = sepol_handle_create();
	assert(sh.sepolh);
	for (unsigned i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]);
	     i++) {
		genhomedircon_settings_t s = { .usepasswd = 1,
					       .h_semanage = &sh };
		genhomedircon_user_entry_t *entry;
		const char *role;
		cur = &scenarios[i];
		if (!strcmp(cur->login, DEFAULT_LOGIN)) {
			assert(setup_fallback_user(&s) == 0);
			entry = s.fallback;
			assert(entry && !strcmp(entry->name, FALLBACK_NAME));
		} else {
			int errors = -1;
			entry = get_users(&s, &errors);
			assert(errors == 0);
			assert(entry && !strcmp(entry->name, LOGIN));
			assert(!strcmp(entry->home, "/home/" LOGIN));
			assert(!strcmp(entry->login, cur->login));
		}
		assert(!entry->next);
		assert(!strcmp(entry->sename, SEUSER));
		assert(!strcmp(entry->prefix, cur->expected_prefix));
		assert(!strcmp(entry->level, FALLBACK_LEVEL));
		role = entry->homedir_role;
		if (cur->expected_role)
			assert(role && !strcmp(role, cur->expected_role));
		else
			assert(!role);
		pop_user_entry(&entry);
		cases++;
	}
	sepol_handle_destroy(sh.sepolh);
	printf("genhomedircon missing SELinux user: %u cases passed\n", cases);
	return 0;
}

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
 * doubles lists its member twice */
static char bob[] = "bob", carol[] = "carol", dave[] = "dave", zed[] = "zed";
static char twice[] = "twice";

static const struct passwd users[] = {
	{ .pw_name = bob, .pw_uid = 2001, .pw_gid = 2001 },
	{ .pw_name = carol, .pw_uid = 2002, .pw_gid = 2002 },
	{ .pw_name = dave, .pw_uid = 2003, .pw_gid = 2504 },
	{ .pw_name = zed, .pw_uid = 2004, .pw_gid = 2502 },
	{ .pw_name = twice, .pw_uid = 2005, .pw_gid = 2005 },
};

static struct {
	const char *name;
	gid_t gid;
	char *members[3];
} groups[] = {
	{ "interns", 2500, { bob, zed } },
	{ "engineers", 2501, { bob, carol } },
	{ "staff", 2502, { NULL } },
	{ "admins", 2503, { carol, dave } },
	{ "contractors", 2504, { NULL } },
	{ "doubles", 2505, { twice, twice } },
};

static genhomedircon_settings_t s;
static genhomedircon_user_entry_t *head;
static semanage_user_t *user;
static unsigned next_user, group_lookups, conflicts, missing_groups;
static int lookup_error;
static const char *fail_user;

static void fill_passwd(struct passwd *pw, const struct passwd *entry,
			char *buf, size_t buflen)
{
	static char shell[] = "/bin/bash";
	int len = snprintf(buf, buflen, "/home/%s", entry->pw_name);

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

	if (next_user >= sizeof(users) / sizeof(users[0]))
		return NULL;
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

static void count_msg(void *arg, semanage_handle_t *sh, const char *fmt, ...)
{
	(void)arg;
	(void)sh;
	if (strstr(fmt, "is already mapped to"))
		conflicts++;
	if (strstr(fmt, "Can't find group named"))
		missing_groups++;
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
	conflicts = missing_groups = group_lookups = 0;
	lookup_error = 0;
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

	/* so is a member that cannot be added, whether the group lists it
	 * or has it by its primary group */
	fail_user = "zed";
	assert(map_group("intern_u", "%interns") != STATUS_SUCCESS);
	reset();
	fail_user = "dave";
	assert(map_group("staff_u", "%contractors") != STATUS_SUCCESS);
	fail_user = NULL;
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

	semanage_user_free(user);
	sepol_handle_destroy(sh.sepolh);
	printf("genhomedircon group members: all cases passed\n");
	return 0;
}

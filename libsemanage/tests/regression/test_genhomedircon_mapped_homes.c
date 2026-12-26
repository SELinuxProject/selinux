/* SPDX-License-Identifier: CC0-1.0 */
/*
 * A login with its own seusers mapping must get its HOME_DIR entries in
 * file_contexts.homedirs whether or not the policy also has a USER,
 * %{USERNAME} or %{USERID} template.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#ifndef GENERATOR_SOURCE
#define GENERATOR_SOURCE "../../src/genhomedircon.c"
#endif
#include GENERATOR_SOURCE
#include <selinux/label.h>

#define HOME_TEMPLATES                                         \
	"HOME_ROOT\t-d\tsystem_u:object_r:home_root_t:s0\n"    \
	"HOME_DIR\t-d\tsystem_u:object_r:user_home_dir_t:s0\n" \
	"HOME_DIR/.+\tsystem_u:object_r:user_home_t:s0\n"      \
	"HOME_DIR/\\.ssh(/.*)?\tsystem_u:object_r:ssh_home_t:s0\n"

/* SELinux users of the policy: name, prefix and default level */
static const char *const seusers[][3] = {
	{ "user_u", "user", "s0" },
	{ "secret_u", "user", "s0:c0" },
};

/* login mappings: login, SELinux user and range */
static const char *const logins[][3] = {
	{ DEFAULT_LOGIN, "user_u", "s0" },
	{ "alice", "secret_u", "s0:c0" },
};

#define NELEMS(a) (sizeof(a) / sizeof((a)[0]))

static semanage_user_t *make_user(semanage_handle_t *sh, const char *name)
{
	semanage_user_t *user = NULL;

	for (unsigned i = 0; i < NELEMS(seusers); i++) {
		if (strcmp(seusers[i][0], name) != 0)
			continue;
		assert(semanage_user_create(sh, &user) == 0);
		assert(semanage_user_set_name(sh, user, seusers[i][0]) == 0);
		assert(semanage_user_set_prefix(sh, user, seusers[i][1]) == 0);
		assert(semanage_user_set_mlslevel(sh, user, seusers[i][2]) ==
		       0);
	}
	return user;
}

int __wrap_semanage_seuser_list(semanage_handle_t *sh,
				semanage_seuser_t ***records,
				unsigned int *count);
int __wrap_semanage_seuser_list(semanage_handle_t *sh,
				semanage_seuser_t ***records,
				unsigned int *count)
{
	semanage_seuser_t **list = calloc(NELEMS(logins), sizeof(*list));

	assert(list);
	for (unsigned i = 0; i < NELEMS(logins); i++) {
		assert(semanage_seuser_create(sh, &list[i]) == 0);
		assert(semanage_seuser_set_name(sh, list[i], logins[i][0]) ==
		       0);
		assert(semanage_seuser_set_sename(sh, list[i], logins[i][1]) ==
		       0);
		assert(semanage_seuser_set_mlsrange(sh, list[i],
						    logins[i][2]) == 0);
	}
	*records = list;
	*count = NELEMS(logins);
	return 0;
}

int __wrap_semanage_user_list(semanage_handle_t *sh, semanage_user_t ***records,
			      unsigned int *count);
int __wrap_semanage_user_list(semanage_handle_t *sh, semanage_user_t ***records,
			      unsigned int *count)
{
	semanage_user_t **list = calloc(NELEMS(seusers), sizeof(*list));

	assert(list);
	for (unsigned i = 0; i < NELEMS(seusers); i++)
		assert((list[i] = make_user(sh, seusers[i][0])));
	*records = list;
	*count = NELEMS(seusers);
	return 0;
}

int __wrap_semanage_user_query(semanage_handle_t *sh,
			       const semanage_user_key_t *key,
			       semanage_user_t **response);
int __wrap_semanage_user_query(semanage_handle_t *sh,
			       const semanage_user_key_t *key,
			       semanage_user_t **response)
{
	const char *name = NULL;

	semanage_user_key_unpack(key, &name);
	*response = make_user(sh, name);
	return *response ? 0 : -1;
}

/* The accounts of this system are not part of the test */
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

int __wrap_getpwnam_r(const char *name, struct passwd *pwd, char *buf,
		      size_t buflen, struct passwd **result);
int __wrap_getpwnam_r(const char *name, struct passwd *pwd, char *buf,
		      size_t buflen, struct passwd **result)
{
	static char login[] = "alice", home[] = "/home/alice",
		    shell[] = "/bin/bash";

	(void)buf;
	(void)buflen;
	*result = NULL;
	if (strcmp(name, login) != 0)
		return 0;
	pwd->pw_name = login;
	pwd->pw_dir = home;
	pwd->pw_uid = 1000;
	pwd->pw_gid = 1000;
	pwd->pw_shell = shell;
	*result = pwd;
	return 0;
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
	(void)file;
	(void)key;
	(void)sep;
	return NULL;
}

int __wrap_sepol_policydb_mls_enabled(const sepol_policydb_t *p);
int __wrap_sepol_policydb_mls_enabled(const sepol_policydb_t *p)
{
	(void)p;
	return 1;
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

static void put(const char *path, const char *text)
{
	FILE *fp = fopen(path, "we");
	assert(fp && fputs(text, fp) >= 0 && fclose(fp) == 0);
}

static void check_label(struct selabel_handle *labels, const char *path,
			const char *expected)
{
	char *context = NULL;

	assert(selabel_lookup_raw(labels, &context, path, S_IFREG) == 0);
	if (strcmp(context, expected) != 0) {
		fprintf(stderr, "%s: got %s, expected %s\n", path, context,
			expected);
		abort();
	}
	free(context);
}

int main(void)
{
	/* what the policy has besides its HOME_ROOT and HOME_DIR templates */
	const char *const scenarios[] = {
		"",
		"/run/user/%{USERID}\t-d\tsystem_u:object_r:user_tmp_t:s0\n",
		"/tmp/orbit-%{USERNAME}\t-d\tsystem_u:object_r:user_tmp_t:s0\n",
		"/tmp/gconfd-USER\t-d\tsystem_u:object_r:user_tmp_t:s0\n",
	};
	semanage_handle_t sh = { 0 };
	unsigned cases = 0;

	sh.sepolh = sepol_handle_create();
	assert(sh.sepolh);
	for (unsigned i = 0; i < NELEMS(scenarios); i++) {
		char tmp[] = "/tmp/genhomedircon-mapped-homes-XXXXXX";
		char tpl[256], fc[256], text[1024];
		genhomedircon_settings_t s = { .h_semanage = &sh };
		struct selinux_opt opt = { SELABEL_OPT_PATH, fc };
		struct selabel_handle *labels;
		FILE *out;

		assert(mkdtemp(tmp));
		snprintf(tpl, sizeof(tpl), "%s/homedir_template", tmp);
		snprintf(fc, sizeof(fc), "%s/file_contexts.homedirs", tmp);
		snprintf(text, sizeof(text), "%s%s", HOME_TEMPLATES,
			 scenarios[i]);
		put(tpl, text);

		/* as semanage_genhomedircon() sets it up */
		s.homedir_template_path = tpl;
		s.fallback = calloc(1, sizeof(genhomedircon_user_entry_t));
		assert(s.fallback);
		s.fallback->name = strdup(FALLBACK_NAME);
		s.fallback->sename = strdup(FALLBACK_SENAME);
		s.fallback->prefix = strdup(FALLBACK_PREFIX);
		s.fallback->level = strdup(FALLBACK_LEVEL);
		assert(s.fallback->name && s.fallback->sename &&
		       s.fallback->prefix && s.fallback->level);

		out = fopen(fc, "we");
		assert(out);
		assert(write_context_file(&s, out) == STATUS_SUCCESS);
		assert(fclose(out) == 0);
		while (s.fallback)
			pop_user_entry(&s.fallback);

		labels = selabel_open(SELABEL_CTX_FILE, &opt, 1);
		assert(labels);
		/* a login without a mapping of its own: __default__ */
		check_label(labels, "/home/bob/.ssh/id_ed25519",
			    "user_u:object_r:ssh_home_t:s0");
		check_label(labels, "/home/bob/notes",
			    "user_u:object_r:user_home_t:s0");
		/* alice's files carry the user and level of her mapping */
		check_label(labels, "/home/alice/.ssh/id_ed25519",
			    "secret_u:object_r:ssh_home_t:s0:c0");
		check_label(labels, "/home/alice/notes",
			    "secret_u:object_r:user_home_t:s0:c0");
		selabel_close(labels);

		assert(unlink(tpl) == 0 && unlink(fc) == 0 && rmdir(tmp) == 0);
		cases++;
	}
	sepol_handle_destroy(sh.sepolh);
	printf("genhomedircon mapped homes: %u cases passed\n", cases);
	return 0;
}

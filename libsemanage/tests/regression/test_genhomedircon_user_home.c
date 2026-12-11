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

static const char *home;

int __wrap_getpwnam_r(const char *name, struct passwd *pwd, char *buf,
		      size_t buflen, struct passwd **result);
int __wrap_getpwnam_r(const char *name, struct passwd *pwd, char *buf,
		      size_t buflen, struct passwd **result)
{
	static char shell[] = "/bin/bash";
	size_t name_len = strlen(name) + 1, home_len = strlen(home) + 1;

	*result = NULL;
	if (buflen < name_len + home_len)
		return ERANGE;
	memset(pwd, 0, sizeof(*pwd));
	pwd->pw_name = memcpy(buf, name, name_len);
	pwd->pw_dir = memcpy(buf + name_len, home, home_len);
	pwd->pw_shell = shell;
	pwd->pw_uid = 1000;
	pwd->pw_gid = 1000;
	*result = pwd;
	return 0;
}

static void load(semanage_handle_t *sh, const char *text,
		 semanage_path_subs_t **rules)
{
	FILE *fp = tmpfile();
	assert(fp && fputs(text, fp) >= 0);
	rewind(fp);
	assert(semanage_path_subs_load_file(sh, fp, "subs", rules) == 0);
	assert(fclose(fp) == 0);
}

int main(void)
{
	/* "labeled" is the home the HOME_DIR templates are written for,
	 * NULL when the user has to be skipped */
	const struct {
		const char *home, *local, *dist, *ignoredirs, *labeled;
	} scenarios[] = {
		/* no substitution applies */
		{ "/home/alice", "", "", "", "/home/alice" },
		{ "/home/alice/", "", "", "", "/home/alice" },
		{ "/home/alice", "", "/srv /canonical\n", "", "/home/alice" },
		{ "/", "", "", "", NULL },
		{ "alice", "", "", "", NULL },
		{ "", "", "", "", NULL },
		{ "/root", "", "", "/root", NULL },
		{ "/root/", "", "", "/home;/root", NULL },
		/* the substituted home is an ordinary directory */
		{ "/srv/alice", "", "/srv /home\n", "", "/home/alice" },
		{ "/srv/alice", "/srv /home\n", "", "/root", "/home/alice" },
		{ "/srv/alice", "/srv /middle\n", "/middle /home\n", "",
		  "/home/alice" },
		{ "/data/root", "", "/data/root /root\n", "", "/root" },
		{ "/data/root", "", "/data/root /root/\n", "", "/root" },
		/* the home is ignored before the substitution */
		{ "/data/root", "", "/data/root /home/root\n", "/data/root",
		  NULL },
		/* the substituted home is the root directory */
		{ "/srv/chroot", "", "/srv/chroot /\n", "", NULL },
		{ "/srv/chroot", "/srv/chroot /\n", "", "", NULL },
		{ "/srv/chroot", "", "/srv/chroot //\n", "", NULL },
		{ "/srv/chroot", "/srv/chroot /middle\n", "/middle /\n", "",
		  NULL },
		/* the substituted home is listed in ignoredirs */
		{ "/data/root", "", "/data/root /root\n", "/root", NULL },
		{ "/data/root", "/data/root /root\n", "", "/root", NULL },
		{ "/data/root", "", "/data/root /root/\n", "/root", NULL },
		{ "/data/root", "", "/data /\n", "/home;/root", NULL },
		{ "/data/root", "/data /middle\n", "/middle/root /root\n",
		  "/root", NULL },
		/* the substituted home is not an absolute path */
		{ "/srv/alice", "", "/srv/alice relative\n", "", NULL },
	};
	semanage_handle_t sh = { 0 };
	semanage_user_t *user = NULL;
	unsigned cases = 0;

	sh.sepolh = sepol_handle_create();
	assert(sh.sepolh);
	assert(semanage_user_create(&sh, &user) == 0);
	assert(semanage_user_set_name(&sh, user, "user_u") == 0);
	assert(semanage_user_set_prefix(&sh, user, OBJECT_R) == 0);

	for (unsigned i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]);
	     i++) {
		/* an explicit login mapping and a %group one */
		const char *logins[] = { "alice", "%staff" };
		genhomedircon_settings_t s = { .usepasswd = 1,
					       .h_semanage = &sh };
		char ignoredirs[64];

		assert(strlen(scenarios[i].ignoredirs) < sizeof(ignoredirs));
		strcpy(ignoredirs, scenarios[i].ignoredirs);
		assert(ignore_setup(ignoredirs) == 0);
		load(&sh, scenarios[i].local, &s.local_subs);
		load(&sh, scenarios[i].dist, &s.dist_subs);
		home = scenarios[i].home;

		for (unsigned j = 0; j < sizeof(logins) / sizeof(logins[0]);
		     j++) {
			genhomedircon_user_entry_t *head = NULL;

			assert(add_user(&s, &head, user, "alice", "user_u",
					logins[j]) == STATUS_SUCCESS);
			if (scenarios[i].labeled) {
				assert(head && !head->next);
				assert(!strcmp(head->name, "alice"));
				assert(!strcmp(head->login, logins[j]));
				assert(!strcmp(head->home,
					       scenarios[i].labeled));
				pop_user_entry(&head);
			}
			assert(!head);
			cases++;
		}

		semanage_path_subs_free(&s.local_subs);
		semanage_path_subs_free(&s.dist_subs);
		ignore_free();
	}

	semanage_user_free(user);
	sepol_handle_destroy(sh.sepolh);
	printf("genhomedircon user home: %u cases passed\n", cases);
	return 0;
}

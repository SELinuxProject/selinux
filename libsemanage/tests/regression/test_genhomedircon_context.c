/* SPDX-License-Identifier: CC0-1.0 */
/* A home directory or user name may contain text that also appears in a
 * template; it has to show up in the generated rule exactly as given. */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include "../../src/genhomedircon.c"

#define OLD_CONTEXT "system_u:object_r:user_home_t:s0"
#define NEW_CONTEXT "secret_u:object_r:user_home_t:s1"
#define ROLE_CONTEXT "system_u:object_r:ROLE_home_t:s0"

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

int __wrap_sepol_policydb_mls_enabled(const sepol_policydb_t *p);
int __wrap_sepol_policydb_mls_enabled(const sepol_policydb_t *p)
{
	(void)p;
	return 1;
}

static const struct {
	int (*writer)(genhomedircon_settings_t *s, FILE *out,
		      semanage_list_t *tpl,
		      const genhomedircon_user_entry_t *user);
	const char *name, *home, *tpl, *expected;
} cases[] = {
	/* plain accounts, nothing special in home or name */
	{ write_home_dir_context, "carol", "/home/carol",
	  "HOME_DIR/.+\t" OLD_CONTEXT, "/home/carol/.+\t" NEW_CONTEXT },
	{ write_home_dir_context, "carol", "/home/carol",
	  "HOME_DIR/ROLE\t-d\t" ROLE_CONTEXT,
	  "/home/carol/user\t-d\t" NEW_CONTEXT },
	{ write_home_dir_context, "carol", "/home/carol",
	  "HOME_DIR/tmp\t" CONTEXT_NONE, "/home/carol/tmp\t" CONTEXT_NONE },
	{ write_username_context, "carol", "/home/carol",
	  "/run/%{USERID}/%{USERNAME}\t" ROLE_CONTEXT,
	  "/run/5001/carol\t" NEW_CONTEXT },
	{ write_user_context, "carol", "/home/carol",
	  "/tmp/USER\t" ROLE_CONTEXT, "/tmp/carol\t" NEW_CONTEXT },
	/* home directory or user name holding the template's context */
	{ write_home_dir_context, "eve", "/home/" OLD_CONTEXT,
	  "HOME_DIR/.+\t" OLD_CONTEXT,
	  "/home/" OLD_CONTEXT "/.+\t" NEW_CONTEXT },
	{ write_home_dir_context, "eve", "/" OLD_CONTEXT "/" OLD_CONTEXT,
	  "HOME_DIR\t-d\t" OLD_CONTEXT,
	  "/" OLD_CONTEXT "/" OLD_CONTEXT "\t-d\t" NEW_CONTEXT },
	{ write_home_dir_context, "eve", "/home/" OLD_CONTEXT,
	  "HOME_DIR/.+\t" ROLE_CONTEXT,
	  "/home/" OLD_CONTEXT "/.+\t" NEW_CONTEXT },
	{ write_username_context, OLD_CONTEXT, "/home/eve",
	  "/tmp/%{USERNAME}\t" OLD_CONTEXT,
	  "/tmp/" OLD_CONTEXT "\t" NEW_CONTEXT },
	{ write_user_context, OLD_CONTEXT, "/home/eve",
	  "/tmp/USER\t" OLD_CONTEXT, "/tmp/" OLD_CONTEXT "\t" NEW_CONTEXT },
	/* home directory or user name holding the ROLE placeholder */
	{ write_home_dir_context, "eve", "/home/" ROLE_CONTEXT,
	  "HOME_DIR/.+\t" ROLE_CONTEXT,
	  "/home/" ROLE_CONTEXT "/.+\t" NEW_CONTEXT },
	{ write_home_dir_context, "CAROLE", "/home/CAROLE",
	  "HOME_DIR/.+\t" OLD_CONTEXT, "/home/CAROLE/.+\t" NEW_CONTEXT },
	{ write_username_context, "CAROLE", "/home/CAROLE",
	  "/tmp/%{USERNAME}\t" OLD_CONTEXT, "/tmp/CAROLE\t" NEW_CONTEXT },
	{ write_user_context, "CAROLE", "/home/CAROLE",
	  "/tmp/USER\t" OLD_CONTEXT, "/tmp/CAROLE\t" NEW_CONTEXT },
};

int main(void)
{
	semanage_handle_t sh = { .sepolh = sepol_handle_create() };
	genhomedircon_settings_t s = { .h_semanage = &sh };
	unsigned i, failures = 0;

	assert(sh.sepolh);
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		genhomedircon_user_entry_t *user = NULL;
		semanage_list_t *tpl = NULL;
		char *text = NULL;
		const char *line;
		size_t size = 0;
		FILE *out = open_memstream(&text, &size);

		assert(out);
		assert(semanage_list_push(&tpl, cases[i].tpl) == 0);
		assert(push_user_entry(&user, true, cases[i].name, "5001",
				       "9000", "secret_u", "user",
				       cases[i].home, "s1", "%corp",
				       NULL) == STATUS_SUCCESS);
		assert(cases[i].writer(&s, out, tpl, user) == STATUS_SUCCESS);
		assert(fclose(out) == 0);

		/* only the last line is the rule, a comment can come first */
		semanage_rtrim(text, '\n');
		line = strrchr(text, '\n');
		line = line ? line + 1 : text;
		if (strcmp(line, cases[i].expected) != 0) {
			fprintf(stderr, "case %u: expected %s, got %s\n", i,
				cases[i].expected, line);
			failures++;
		}

		free(text);
		pop_user_entry(&user);
		semanage_list_destroy(&tpl);
	}
	sepol_handle_destroy(sh.sepolh);
	if (failures)
		return 1;
	printf("genhomedircon context replacement: %u cases passed\n", i);
	return 0;
}

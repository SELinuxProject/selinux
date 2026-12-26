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
#include <sepol/policydb.h>

typedef int (*writer_t)(genhomedircon_settings_t *s, FILE *out,
			semanage_list_t *tpl,
			const genhomedircon_user_entry_t *user);

static unsigned cases;

/* There is no policy to validate the generated contexts against. */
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

static void check_replace(const char *str, const replacement_pair_t *repl,
			  const char *expected)
{
	char *result = replace_all(str, repl);

	assert(result && !strcmp(result, expected));
	free(result);
	cases++;
}

/* Expand one template line for a user and compare the generated entry. */
static void check_writer(genhomedircon_settings_t *s, writer_t writer,
			 const genhomedircon_user_entry_t *user,
			 const char *template, const char *expected)
{
	char *data = strdup(template), *buf = NULL, *entry;
	semanage_list_t tpl = { .data = data };
	size_t size = 0;
	FILE *out = open_memstream(&buf, &size);

	assert(data && out);
	assert(writer(s, out, &tpl, user) == STATUS_SUCCESS);
	assert(fclose(out) == 0);

	/* The entry is the last line, a comment may precede it. */
	assert(size > 0 && buf[size - 1] == '\n');
	buf[size - 1] = '\0';
	entry = strrchr(buf, '\n');
	entry = entry ? entry + 1 : buf;
	assert(!strcmp(entry, expected));

	free(buf);
	free(data);
	cases++;
}

int main(void)
{
	/* A login whose name and home directory contain "ROLE". */
	char name[] = "CAROLE", uid[] = "2002", home[] = "/home/CAROLE";
	char sename[] = "staff_u", prefix[] = "staff", level[] = "s0";
	const genhomedircon_user_entry_t login = { .name = name,
						   .name_re = name,
						   .uid = uid,
						   .gid = uid,
						   .sename = sename,
						   .prefix = prefix,
						   .home = home,
						   .level = level };
	/* The default user below a home root that contains "ROLE". */
	char fb_name[] = FALLBACK_NAME, fb_uid[] = FALLBACK_UIDGID;
	char fb_home[] = "/home/CONTROLE/" FALLBACK_NAME;
	char fb_sename[] = FALLBACK_SENAME, fb_prefix[] = FALLBACK_PREFIX;
	const genhomedircon_user_entry_t fallback = { .name = fb_name,
						      .name_re = fb_name,
						      .uid = fb_uid,
						      .gid = fb_uid,
						      .sename = fb_sename,
						      .prefix = fb_prefix,
						      .home = fb_home,
						      .level = level };
	const replacement_pair_t swap[] = {
		{ .search_for = TEMPLATE_USER, .replace_with = TEMPLATE_ROLE },
		{ .search_for = TEMPLATE_ROLE, .replace_with = TEMPLATE_USER },
		{ NULL, NULL }
	};
	semanage_handle_t sh = { 0 };
	genhomedircon_settings_t s = { .h_semanage = &sh };

	sh.sepolh = sepol_handle_create();
	assert(sh.sepolh);
	assert(sepol_policydb_create(&s.policydb) == 0);

	/* Inserted text is not searched for the remaining templates. */
	check_replace("USER ROLE USER ROLE", swap, "ROLE USER ROLE USER");
	check_replace("USEROLE/ROLEUSER", swap, "ROLEOLE/USERROLE");
	check_replace("/etc/passwd", swap, "/etc/passwd");
	check_replace("", swap, "");
	assert(!replace_all(NULL, swap) && !replace_all("USER", NULL));

	check_writer(&s, write_home_dir_context, &login,
		     "HOME_DIR/.+\tsystem_u:object_r:ROLE_home_t",
		     "/home/CAROLE/.+\tstaff_u:object_r:staff_home_t");
	check_writer(&s, write_home_dir_context, &login,
		     "HOME_DIR\t-d\tsystem_u:object_r:user_home_dir_t",
		     "/home/CAROLE\t-d\tstaff_u:object_r:user_home_dir_t");
	check_writer(&s, write_home_dir_context, &fallback,
		     "HOME_DIR/.+\tsystem_u:object_r:ROLE_home_t",
		     "/home/CONTROLE/[^/]+/.+\tuser_u:object_r:user_home_t");
	check_writer(&s, write_user_context, &login,
		     "/tmp/gconfd-USER/.*\tsystem_u:object_r:ROLE_tmp_t",
		     "/tmp/gconfd-CAROLE/.*\tstaff_u:object_r:staff_tmp_t");
	check_writer(&s, write_username_context, &login,
		     "/run/%{USERID}/%{USERNAME}\tsystem_u:object_r:ROLE_run_t",
		     "/run/2002/CAROLE\tstaff_u:object_r:staff_run_t");

	sepol_policydb_free(s.policydb);
	sepol_handle_destroy(sh.sepolh);
	printf("genhomedircon replacements: %u cases passed\n", cases);
	return 0;
}

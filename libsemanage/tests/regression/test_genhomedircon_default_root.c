/* SPDX-License-Identifier: CC0-1.0 */
/*
 * The default home roots (useradd, libuser) stand for the home
 * directories below them.  A substitution rule may rewrite those without
 * rewriting the root itself, e.g. one whose source ends in a wildcard.
 * The generated home root list must then name the directory that
 * libselinux looks the homes up in.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include <stdarg.h>
#ifndef GENERATOR_SOURCE
#define GENERATOR_SOURCE "../../src/genhomedircon.c"
#endif
#include GENERATOR_SOURCE
#include <selinux/label.h>

#define MAX_ROOTS 3

static const char *default_root;
static unsigned fail_at, asprintf_calls, failures;

char *__wrap_semanage_findval(const char *file, const char *key,
			      const char *sep);
char *__wrap_semanage_findval(const char *file, const char *key,
			      const char *sep)
{
	(void)file;
	(void)sep;
	return !strcmp(key, "HOME") ? strdup(default_root) : NULL;
}

char *__wrap_semanage_findval_last(const char *file, const char *key,
				   const char *sep);
char *__wrap_semanage_findval_last(const char *file, const char *key,
				   const char *sep)
{
	return __wrap_semanage_findval(file, key, sep);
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

int __wrap_asprintf(char **out, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));
int __wrap_asprintf(char **out, const char *fmt, ...)
{
	va_list ap;
	int rc;

	if (++asprintf_calls == fail_at) {
		failures++;
		errno = ENOMEM;
		return -1;
	}
	va_start(ap, fmt);
	rc = vasprintf(out, fmt, ap);
	va_end(ap);
	return rc;
}

static void put(const char *path, const char *text)
{
	FILE *fp = fopen(path, "we");
	assert(fp && fputs(text, fp) >= 0 && fclose(fp) == 0);
}

/* Write the home root entries for "homes" to "fc" and tell whether
 * libselinux, with the substitution files next to "fc", finds the
 * file of a user below the default root among them. */
static bool user_file_is_labeled(genhomedircon_settings_t *s,
				 semanage_list_t *homes, const char *fc)
{
	char template[] =
		"HOME_ROOT/[^/]+/ssh_key system_u:object_r:ssh_home_t:s0";
	semanage_list_t tpl = { .data = template };
	struct selinux_opt opt = { SELABEL_OPT_PATH, fc };
	struct selabel_handle *labels;
	char key[256], *context = NULL;
	bool labeled;
	FILE *fp;

	fp = fopen(fc, "we");
	assert(fp);
	for (semanage_list_t *h = homes; h; h = h->next)
		assert(write_home_root_context(s, fp, &tpl, h->data) ==
		       STATUS_SUCCESS);
	assert(fclose(fp) == 0);

	labels = selabel_open(SELABEL_CTX_FILE, &opt, 1);
	assert(labels);
	snprintf(key, sizeof(key), "%s/alice/ssh_key", default_root);
	labeled = selabel_lookup_raw(labels, &context, key, S_IFREG) == 0;
	assert(!labeled || strstr(context, ":ssh_home_t:"));
	free(context);
	selabel_close(labels);
	assert(unlink(fc) == 0);
	return labeled;
}

int main(void)
{
	const struct {
		const char *root, *local, *dist, *roots[MAX_ROOTS];
		bool labeled;
	} scenarios[] = {
		/* no rule, and a rule for the root and all below it */
		{ "/srv/team", "", "", { "/srv/team" }, true },
		{ "/srv/team",
		  "",
		  "/srv/team /canonical\n",
		  { "/canonical" },
		  true },
		/* a rule for what is below the root only */
		{ "/srv/team",
		  "",
		  "/srv/* /canonical\n",
		  { "/srv/team", "/canonical" },
		  true },
		{ "/srv/team",
		  "/srv/* /canonical\n",
		  "",
		  { "/srv/team", "/canonical" },
		  true },
		{ "/srv/team",
		  "/srv/* /middle\n",
		  "/middle /canonical\n",
		  { "/srv/team", "/canonical" },
		  true },
		/* the last matching rule wins, for each of the two */
		{ "/srv/team",
		  "",
		  "/srv/* /canonical\n/srv/team /special\n",
		  { "/special" },
		  true },
		{ "/srv/team",
		  "",
		  "/srv/team /special\n/srv/* /canonical\n",
		  { "/special", "/canonical" },
		  true },
		/* a rule for one user is not one for the homes of the root */
		{ "/srv/team",
		  "",
		  "/srv/team/bob /canonical/bob\n",
		  { "/srv/team" },
		  true },
		/* homes directly below "/" and relative homes are left out */
		{ "/srv/team", "", "/srv/* /\n", { "/srv/team" }, false },
		{ "/srv/team", "", "/srv/* relative\n", { "/srv/team" }, false },
		/* a target with trailing slashes gives the same root as
		 * without them, and never "/"; libselinux substitutes such
		 * a target to /canonical//alice, which no entry matches */
		{ "/srv/team",
		  "",
		  "/srv/* /canonical/\n",
		  { "/srv/team", "/canonical" },
		  false },
		{ "/srv/team", "", "/srv/* //\n", { "/srv/team" }, false },
	};
	semanage_handle_t sh = { 0 };
	unsigned cases = 0;

	sh.sepolh = sepol_handle_create();
	assert(sh.sepolh);
	for (unsigned i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]);
	     i++) {
		char tmp[] = "/tmp/genhomedircon-default-root-XXXXXX";
		char fc[256], local[256], dist[256];
		genhomedircon_settings_t s = { .usepasswd = 0,
					       .h_semanage = &sh };

		assert(mkdtemp(tmp));
		snprintf(fc, sizeof(fc), "%s/fc", tmp);
		snprintf(local, sizeof(local), "%s/fc.subs", tmp);
		snprintf(dist, sizeof(dist), "%s/fc.subs_dist", tmp);
		put(local, scenarios[i].local);
		put(dist, scenarios[i].dist);
		default_root = scenarios[i].root;
		assert(semanage_path_subs_load(&sh, local, &s.local_subs) == 0);
		assert(semanage_path_subs_load(&sh, dist, &s.dist_subs) == 0);

		/* First without an allocation failure, then with each
		 * asprintf() call failing in turn, until none is left. */
		for (fail_at = 0;; fail_at++) {
			semanage_list_t *homes = NULL, *h;
			int rc;

			asprintf_calls = failures = 0;
			rc = get_home_dirs(&s, &homes);
			cases++;
			if (failures) {
				assert(rc == STATUS_ERR && !homes);
				continue;
			}
			assert(rc == STATUS_SUCCESS && homes);
			h = homes;
			for (unsigned n = 0;
			     n < MAX_ROOTS && scenarios[i].roots[n]; n++) {
				assert(h &&
				       !strcmp(h->data, scenarios[i].roots[n]));
				h = h->next;
			}
			assert(!h);
			if (fail_at == 0)
				assert(user_file_is_labeled(&s, homes, fc) ==
				       scenarios[i].labeled);
			semanage_list_destroy(&homes);
			if (fail_at)
				break;
		}
		fail_at = 0;

		semanage_path_subs_free(&s.local_subs);
		semanage_path_subs_free(&s.dist_subs);
		assert(unlink(local) == 0 && unlink(dist) == 0 &&
		       rmdir(tmp) == 0);
	}
	sepol_handle_destroy(sh.sepolh);
	printf("genhomedircon default home root: %u cases passed\n", cases);
	return 0;
}

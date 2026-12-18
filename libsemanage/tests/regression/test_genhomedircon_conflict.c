/* SPDX-License-Identifier: CC0-1.0 */
/*
 * Which directories does genhomedircon refuse as a home root because a
 * file context of the policy covers them?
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

int main(void)
{
	const struct {
		const char *expr;
		int type;
		const char *dir;
		int conflict;
	} cases[] = {
		/* the tree that an entry labels, at any depth */
		{ "/var/www(/.*)?", SEMANAGE_FCONTEXT_ALL, "/var/www", 1 },
		{ "/var/www(/.*)?", SEMANAGE_FCONTEXT_ALL, "/var/www/", 1 },
		{ "/var/www(/.*)?", SEMANAGE_FCONTEXT_ALL, "/var/www/html", 1 },
		{ "/var/www(/.*)?", SEMANAGE_FCONTEXT_ALL, "/var/www/html/",
		  1 },
		{ "/var/www(/.*)?", SEMANAGE_FCONTEXT_ALL, "/var/www/html/a",
		  1 },
		{ "/var/www(/.*)?", SEMANAGE_FCONTEXT_DIR, "/var/www/html", 1 },
		{ "/home/\\.snapshots(/.*)?", SEMANAGE_FCONTEXT_ALL,
		  "/home/.snapshots/1", 1 },
		/* but nothing next to it or above it */
		{ "/var/www(/.*)?", SEMANAGE_FCONTEXT_ALL, "/var/wwwroot", 0 },
		{ "/var/www(/.*)?", SEMANAGE_FCONTEXT_ALL, "/var", 0 },
		{ "/var/www(/.*)?", SEMANAGE_FCONTEXT_ALL, "/srv/www", 0 },
		{ "/home/\\.snapshots(/.*)?", SEMANAGE_FCONTEXT_ALL,
		  "/home/corp", 0 },
		/* entries for other kinds of files do not count */
		{ "/var/www(/.*)?", SEMANAGE_FCONTEXT_REG, "/var/www", 0 },
		{ "/var/www(/.*)?", SEMANAGE_FCONTEXT_LINK, "/var/www/html",
		  0 },
		/* a catch-all below a directory covers only that directory */
		{ "/srv/.*", SEMANAGE_FCONTEXT_ALL, "/srv", 1 },
		{ "/srv/.*", SEMANAGE_FCONTEXT_ALL, "/srv/home", 0 },
		{ "/etc/.+", SEMANAGE_FCONTEXT_ALL, "/etc", 1 },
		{ "/etc/.+", SEMANAGE_FCONTEXT_ALL, "/etc/app", 0 },
		{ "/.*", SEMANAGE_FCONTEXT_ALL, "/srv", 0 },
		{ "/usr/lib/", SEMANAGE_FCONTEXT_ALL, "/usr/lib", 1 },
		{ "/usr/lib/", SEMANAGE_FCONTEXT_ALL, "/usr/lib/app", 0 },
		/* an entry is a regular expression */
		{ "/mnt(/[^/]*)?", SEMANAGE_FCONTEXT_ALL, "/mnt/nfs", 1 },
		{ "/mnt(/[^/]*)?", SEMANAGE_FCONTEXT_ALL, "/mnt/nfs/home", 0 },
		{ "/opt/[^/]+/data(/.*)?", SEMANAGE_FCONTEXT_ALL,
		  "/opt/app/data/users", 1 },
		{ "/opt/[^/]+/data(/.*)?", SEMANAGE_FCONTEXT_ALL,
		  "/opt/app/users", 0 },
	};
	semanage_handle_t sh = { 0 };
	unsigned i;

	sh.sepolh = sepol_handle_create();
	assert(sh.sepolh);

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		fc_match_handle_t hand = { .dir = cases[i].dir, .matched = 0 };
		semanage_fcontext_t *fcontext = NULL;

		assert(semanage_fcontext_create(&sh, &fcontext) == 0);
		assert(semanage_fcontext_set_expr(&sh, fcontext,
						  cases[i].expr) == 0);
		semanage_fcontext_set_type(fcontext, cases[i].type);
		assert(fcontext_matches(fcontext, &hand) == 0);
		if (hand.matched != cases[i].conflict) {
			fprintf(stderr, "%s against %s: %d, expected %d\n",
				cases[i].dir, cases[i].expr, hand.matched,
				cases[i].conflict);
			return 1;
		}
		semanage_fcontext_free(fcontext);
	}

	sepol_handle_destroy(sh.sepolh);
	printf("genhomedircon conflict: %u cases passed\n", i);
	return 0;
}

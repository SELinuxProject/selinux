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
#include "semanage_conf.h"

/*
 * The home directories handed to ignore() have had their repeated and
 * trailing slashes removed, so an ignoredirs entry has to match however
 * the administrator spelled it.
 */
static unsigned test_spellings(void)
{
	static const struct {
		const char *ignoredirs, *home;
		int ignored;
	} scenarios[] = {
		/* entries that were already matched */
		{ "/root", "/root", 1 },
		{ "/root;/var/lib/app", "/root", 1 },
		{ "/root;/var/lib/app", "/var/lib/app", 1 },
		{ "/var/lib/app;/root", "/root", 1 },
		{ "/srv/my home", "/srv/my home", 1 },
		/* trailing slashes */
		{ "/root/", "/root", 1 },
		{ "/root//", "/root", 1 },
		{ "/var/lib/app/;/root/", "/root", 1 },
		{ "/var/lib/app/;/root/", "/var/lib/app", 1 },
		/* whitespace around the separator */
		{ "/var/lib/app; /root", "/root", 1 },
		{ "/var/lib/app; /root", "/var/lib/app", 1 },
		{ "/root ;/var/lib/app", "/root", 1 },
		{ "/root ;/var/lib/app", "/var/lib/app", 1 },
		{ "/var/lib/app ;\t/root\t", "/root", 1 },
		{ " /root", "/root", 1 },
		{ "/root ", "/root", 1 },
		/* repeated slashes */
		{ "/var//lib/app", "/var/lib/app", 1 },
		{ "//root", "/root", 1 },
		/* both */
		{ " /var/lib/app/ ; /root/ ", "/root", 1 },
		{ " /var/lib/app/ ; /root/ ", "/var/lib/app", 1 },
		/* the root directory keeps its only slash */
		{ "/", "/", 1 },
		{ " // ", "/", 1 },
		/* an entry still names one directory only */
		{ "/root/", "/root/sub", 0 },
		{ "/root/", "/roo", 0 },
		{ "/root/", "/rootfs", 0 },
		{ " /root ", "/", 0 },
		{ "/var/lib/app; /root", "/var/lib", 0 },
		{ "/srv/my home", "/srv/my", 0 },
		/* blank entries name no directory */
		{ " ", "", 0 },
		{ " ; ;", "", 0 },
		{ " ; ;", "/", 0 },
		{ " ; /root ; ", "", 0 },
		{ " ; /root ; ", "/root", 1 },
	};
	unsigned i;

	for (i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
		assert(ignore_setup(scenarios[i].ignoredirs) == 0);
		if (ignore(scenarios[i].home) != scenarios[i].ignored) {
			fprintf(stderr,
				"ignoredirs \"%s\": home \"%s\" is %signored\n",
				scenarios[i].ignoredirs, scenarios[i].home,
				scenarios[i].ignored ? "not " : "");
			exit(1);
		}
		ignore_free();
		assert(!ignore_head);
	}
	return i;
}

/*
 * A handle parses semanage.conf once and passes the same ignoredirs string
 * to genhomedircon on every commit, so each commit on the handle must see
 * the complete list and leave the configuration as it found it.
 */
int main(void)
{
	const char list[] = "/var/lib/app;/root;/srv/www";
	const char *dirs[] = { "/var/lib/app", "/root", "/srv/www" };
	char path[] = "/tmp/genhomedircon-ignoredirs-XXXXXX";
	semanage_conf_t *conf;
	unsigned commit, i;
	FILE *fp;
	int fd;

	fd = mkstemp(path);
	assert(fd >= 0);
	fp = fdopen(fd, "w");
	assert(fp);
	assert(fprintf(fp, "ignoredirs = %s\n", list) > 0);
	assert(fclose(fp) == 0);
	conf = semanage_conf_parse(path);
	assert(unlink(path) == 0);
	assert(conf && conf->ignoredirs);
	assert(!strcmp(conf->ignoredirs, list));

	for (commit = 0; commit < 3; commit++) {
		assert(ignore_setup(conf->ignoredirs) == 0);
		for (i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
			assert(ignore(dirs[i]));
		assert(!ignore("/home"));
		ignore_free();
		assert(!ignore(dirs[0]));
		assert(!strcmp(conf->ignoredirs, list));
	}

	semanage_conf_destroy(conf);
	printf("genhomedircon ignoredirs: %u commits passed\n", commit);
	printf("genhomedircon ignoredirs: %u spellings passed\n",
	       test_spellings());
	return 0;
}

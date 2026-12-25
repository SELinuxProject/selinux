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
	return 0;
}

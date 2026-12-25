/* SPDX-License-Identifier: CC0-1.0 */
/*
 * LU_HOMEDIRECTORY of /etc/libuser.conf is the template for the home
 * directory of one user ("/home/%n"), not the directory that contains the
 * home directories: get_home_dirs() has to use the parent of the template.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include "../../src/genhomedircon.c"

static const char *useradd_conf;
static const char *libuser_conf;

FILE *__real_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode)
{
	const char *text;
	FILE *fp;

	if (!strcmp(path, PATH_ETC_USERADD))
		text = useradd_conf;
	else if (!strcmp(path, PATH_ETC_LIBUSER))
		text = libuser_conf;
	else
		return __real_fopen(path, mode);

	if (!text) {
		errno = ENOENT;
		return NULL;
	}
	fp = tmpfile();
	assert(fp);
	assert(fputs(text, fp) >= 0);
	rewind(fp);
	return fp;
}

int __real_stat(const char *path, struct stat *sb);
int __wrap_stat(const char *path, struct stat *sb);
int __wrap_stat(const char *path, struct stat *sb)
{
	if (!strcmp(path, PATH_EXPORT_HOME)) {
		errno = ENOENT;
		return -1;
	}
	return __real_stat(path, sb);
}

#define USERADD "# useradd defaults file\nGROUP=100\nHOME=/home\n"
#define LIBUSER(value)                       \
	"[userdefaults]\nLU_USERNAME = %n\n" \
	"LU_HOMEDIRECTORY" value "\nLU_SHELL = /bin/bash\n"

int main(void)
{
	const struct {
		const char *useradd, *libuser, *homes[3];
	} scenarios[] = {
		/* the template names the default location */
		{ NULL, LIBUSER(" = /home/%n"), { "/home" } },
		{ USERADD, LIBUSER(" = /home/%n"), { "/home" } },
		{ NULL, LIBUSER("=/home/%n"), { "/home" } },
		/* the template names another location */
		{ NULL, LIBUSER(" = /srv/homes/%n"), { "/srv/homes" } },
		{ USERADD,
		  LIBUSER(" = /srv/homes/%n"),
		  { "/home", "/srv/homes" } },
		{ NULL, LIBUSER(" = /srv/homes/%u-%n"), { "/srv/homes" } },
		{ NULL, LIBUSER(" = /srv/homes/u%d"), { "/srv/homes" } },
		{ NULL, LIBUSER(" = /srv/homes//%n/ \t\r"), { "/srv/homes" } },
		/* a per cent sign that libuser does not replace */
		{ NULL, LIBUSER(" = /srv/100%/%n"), { "/srv/100%" } },
		/* no directory contains all the homes and nothing else */
		{ NULL, LIBUSER(" = /srv/%n/home"), { "/home" } },
		{ NULL, LIBUSER(" = /srv/%u/%n"), { "/home" } },
		{ NULL, LIBUSER(" = /%n"), { "/home" } },
		{ NULL, LIBUSER(" = %n"), { "/home" } },
		{ USERADD, LIBUSER(" = /srv/%n/home"), { "/home" } },
		/* not a template: used as it is, as before */
		{ NULL, LIBUSER(" = /srv/homes"), { "/srv/homes" } },
		{ NULL, LIBUSER(" ="), { "/home" } },
		{ NULL, LIBUSER(" = "), { "/home" } },
		{ NULL, NULL, { "/home" } },
	};
	semanage_handle_t sh = { 0 };
	unsigned i, n;

	for (i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
		genhomedircon_settings_t s = { .usepasswd = 0,
					       .h_semanage = &sh };
		semanage_list_t *homes = NULL, *h;

		useradd_conf = scenarios[i].useradd;
		libuser_conf = scenarios[i].libuser;
		assert(get_home_dirs(&s, &homes) == STATUS_SUCCESS);
		for (h = homes, n = 0; h; h = h->next, n++) {
			unsigned j;

			for (j = 0; scenarios[i].homes[j]; j++) {
				if (!strcmp(h->data, scenarios[i].homes[j]))
					break;
			}
			if (!scenarios[i].homes[j]) {
				fprintf(stderr,
					"scenario %u: unexpected home root \"%s\"\n",
					i, h->data);
				return 1;
			}
		}
		if (scenarios[i].homes[n]) {
			fprintf(stderr, "scenario %u: a home root is missing\n",
				i);
			return 1;
		}
		semanage_list_destroy(&homes);
	}
	printf("genhomedircon libuser home template: %u cases passed\n", i);
	return 0;
}

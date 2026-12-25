#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <selinux/selinux.h>

#include "mcstrans.h"

int __wrap_is_selinux_mls_enabled(void);

static char root[] = "/tmp/mcstrans-include-XXXXXX";
static unsigned int cases;

int __wrap_is_selinux_mls_enabled(void)
{
	return 1;
}

static void put_file(const char *path, const char *text)
{
	FILE *fp = fopen(path, "w");

	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

static void check_trans(const char *raw, const char *expected)
{
	char *trans;

	assert(trans_context(raw, &trans) == 0);
	assert(!strcmp(trans, expected));
	freecon(trans);
}

/* s1: expected translation of u:r:t:s1, or NULL if the load has to fail. */
static void run_case(const char *include, const char *s1)
{
	char *conf;

	assert(asprintf(&conf, "s0=Low\nInclude=%s/%s\ns15=High\n", root,
			include) > 0);
	put_file("setrans.conf", conf);
	free(conf);

	if (s1) {
		assert(init_translations() == 0);
		check_trans("u:r:t:s0", "u:r:t:Low");
		check_trans("u:r:t:s1", s1);
		check_trans("u:r:t:s15", "u:r:t:High");
	} else {
		assert(init_translations() < 0);
	}
	finish_context_translations();
	cases++;
}

int main(void)
{
	assert(mkdtemp(root));
	assert(chdir(root) == 0);
	assert(selinux_set_policy_root(root) == 0);
	assert(mkdir("setrans.d", 0700) == 0);

	/* A file that is found gets read; a bad line in it fails the load. */
	put_file("setrans.d/a.conf", "s1=Included\n");
	run_case("setrans.d/*.conf", "u:r:t:Included");
	run_case("setrans.d/a.conf", "u:r:t:Included");
	put_file("setrans.d/a.conf", "invalid\n");
	run_case("setrans.d/*.conf", NULL);

	/* No file found: the directory is empty, then it does not exist. */
	assert(unlink("setrans.d/a.conf") == 0);
	run_case("setrans.d/*.conf", "u:r:t:s1");
	run_case("setrans.d/a.conf", "u:r:t:s1");
	assert(rmdir("setrans.d") == 0);
	run_case("setrans.d/*.conf", "u:r:t:s1");
	run_case("setrans.d/a.conf", "u:r:t:s1");

	/* A pattern's directory that cannot be opened (ELOOP) is an error. */
	assert(symlink("setrans.d", "setrans.d") == 0);
	run_case("setrans.d/*.conf", NULL);

	assert(unlink("setrans.d") == 0);
	assert(unlink("setrans.conf") == 0);
	assert(rmdir(root) == 0);
	printf("PASS %u include cases\n", cases);
	return 0;
}

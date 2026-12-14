/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <selinux/label.h>
#include <selinux/selinux.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/*
 * A regex entry must be found for every path it matches, whatever leading
 * path components the regex happens to start with.
 */
static const struct {
	const char *regex;
	const char *path;
	bool match;
} tests[] = {
	/* optional separator after the leading components */
	{ "/srv/www/?.*", "/srv/www", true },
	{ "/srv/www/?.*", "/srv/wwwroot", true },
	{ "/srv/www/?.*", "/srv/www/index.html", true },
	{ "/srv/www/?.*", "/srv/ww", false },
	{ "/srv/www/*", "/srv/www", true },
	{ "/srv/www/{0,1}data", "/srv/wwwdata", true },
	{ "/srv/www/{0,1}data", "/srv/www/data", true },
	{ "/srv/www/+.*", "/srv/www/index.html", true },
	{ "/srv/www/+.*", "/srv/www", false },
	{ "/srv/www/(?#comment)?.*", "/srv/www", true },
	{ "/srv/www/\\E?.*", "/srv/www", true },
	{ "/srv/www/\\Q\\E?.*", "/srv/wwwroot", true },
	{ "/srv/www/\\?.*", "/srv/www/?x", true },
	{ "/srv/www/\\?.*", "/srv/www", false },
	/* alternation outside of any group */
	{ "/srv/backup/daily|/opt/backup/daily", "/srv/backup/daily", true },
	{ "/srv/backup/daily|/opt/backup/daily", "/opt/backup/daily", true },
	{ "/srv/backup/daily|/opt/backup/daily", "/opt/backup", false },
	{ "/srv/a/(x|y)/f|/opt/b/.*", "/srv/a/y/f", true },
	{ "/srv/a/(x|y)/f|/opt/b/.*", "/opt/b/f", true },
	{ "/srv/a/\\(|/opt/b/.*", "/srv/a/(", true },
	{ "/srv/a/\\(|/opt/b/.*", "/opt/b/f", true },
	{ "/srv/a/[(]|/opt/b/.*", "/srv/a/(", true },
	{ "/srv/a/[(]|/opt/b/.*", "/opt/b/f", true },
	{ "/srv/a/[](]|/opt/b/.*", "/srv/a/]", true },
	{ "/srv/a/[](]|/opt/b/.*", "/opt/b/f", true },
	{ "/srv/a/[^](]|/opt/b/.*", "/opt/b/f", true },
	{ "/srv/a/[[:alpha:](]|/opt/b/.*", "/srv/a/(", true },
	{ "/srv/a/[[:alpha:](]|/opt/b/.*", "/opt/b/f", true },
	{ "/srv/a/\\Q(\\E|/opt/b/.*", "/srv/a/(", true },
	{ "/srv/a/\\Q(\\E|/opt/b/.*", "/opt/b/f", true },
	{ "/srv/a/\\c(|/opt/b/.*", "/opt/b/f", true },
	{ "/srv/a/x(?#()|/opt/b/.*", "/srv/a/x", true },
	{ "/srv/a/x(?#()|/opt/b/.*", "/opt/b/f", true },
	{ "/srv/a/(?:x|y)|/opt/b/.*", "/srv/a/y", true },
	{ "/srv/a/(?:x|y)|/opt/b/.*", "/opt/b/f", true },
	/* alternation inside of a group, escaped or in a character class */
	{ "/srv/a/(x|y)/.*", "/srv/a/y/f", true },
	{ "/srv/a/(x|y)/.*", "/srv/a/z/f", false },
	{ "/srv/a/(x|/y)/.*", "/srv/a//y/f", false },
	{ "/srv/a/x\\|y/.*", "/srv/a/x|y/f", true },
	{ "/srv/a/x\\|y/.*", "/y/f", false },
	{ "/srv/a/[x|y]/.*", "/srv/a/|/f", true },
	{ "/srv/a/[x|y]/.*", "/srv/a/z/f", false },
	/* leading group or anchor */
	{ "(/system/vendor|/vendor)/firmware(/.*)?", "/system/vendor/firmware",
	  true },
	{ "(/system/vendor|/vendor)/firmware(/.*)?",
	  "/vendor/firmware/wifi.bin", true },
	{ "(/system/vendor|/vendor)/firmware(/.*)?", "/system/firmware",
	  false },
	{ "(/srv)?/www/.*", "/srv/www/index.html", true },
	{ "(/srv)?/www/.*", "/www/index.html", true },
	{ "^/srv/www/.*", "/srv/www/index.html", true },
	{ "^/srv/www/.*", "/srv/index.html", false },
};

static const char *compiler;
static char spec_path[128], bin_path[128];

static struct selabel_handle *open_spec(const char *regex, bool binary)
{
	struct selinux_opt opts[] = { { SELABEL_OPT_PATH, spec_path } };
	struct selabel_handle *handle;
	FILE *fp = fopen(spec_path, "we");

	assert(fp);
	assert(fprintf(fp,
		       "/.* system_u:object_r:default_t:s0\n"
		       "%s system_u:object_r:match_t:s0\n",
		       regex) > 0);
	assert(fclose(fp) == 0);

	if (binary) {
		int status;
		pid_t pid = fork();

		assert(pid >= 0);
		if (!pid) {
			execl(compiler, compiler, spec_path, NULL);
			_exit(127);
		}
		assert(waitpid(pid, &status, 0) == pid);
		assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		/* Force loading the compiled file */
		assert(unlink(spec_path) == 0);
	}

	handle = selabel_open(SELABEL_CTX_FILE, opts, 1);
	assert(handle);

	assert(unlink(binary ? bin_path : spec_path) == 0);
	return handle;
}

int main(int argc, char **argv)
{
	char dir[] = "/tmp/selinux-regex-stems-XXXXXX";
	unsigned int failures = 0;

	assert(argc == 2);
	compiler = argv[1];
	assert(mkdtemp(dir));
	snprintf(spec_path, sizeof(spec_path), "%s/file_contexts", dir);
	snprintf(bin_path, sizeof(bin_path), "%s/file_contexts.bin", dir);

	for (unsigned int binary = 0; binary < 2; binary++) {
		for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
			const char *expected = tests[i].match ? ":match_t:" :
								":default_t:";
			struct selabel_handle *handle;
			char *context = NULL;

			handle = open_spec(tests[i].regex, binary);
			assert(selabel_lookup_raw(handle, &context,
						  tests[i].path, 0) == 0);
			if (!strstr(context, expected)) {
				fprintf(stderr,
					"regex-stems: %s entry %s: %s labeled %s\n",
					binary ? "compiled" : "text",
					tests[i].regex, tests[i].path, context);
				failures++;
			}
			freecon(context);
			selabel_close(handle);
		}
	}

	assert(rmdir(dir) == 0);
	assert(failures == 0);
	printf("regex-stems: %zu cases passed\n",
	       2 * sizeof(tests) / sizeof(tests[0]));
	return 0;
}

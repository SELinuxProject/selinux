#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <selinux/label.h>
#include <selinux/selinux.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#define FIRST " system_u:object_r:first_t:s0\n"
#define SECOND " system_u:object_r:second_t:s0\n"

static const struct {
	const char *input[2];
	bool reject;
} cases[] = {
	/* One path and kind twice, next to each other or with others between */
	{ { "/a -d" FIRST "/a -d" SECOND "/a -l" FIRST }, true },
	{ { "/a -d" FIRST "/a -l" FIRST "/a -d" SECOND }, true },
	{ { "/a -d" FIRST "/a -l" FIRST "/a -d" FIRST }, true },
	{ { "/a -d" FIRST "/a -l" FIRST "/a --" FIRST "/a -d" SECOND }, true },
	{ { "/a --" FIRST "/a -d" FIRST "/a -l" FIRST "/a -d" SECOND }, true },
	{ { "/a -d" FIRST "/b -d" FIRST "/a -l" FIRST "/a -d" SECOND }, true },
	{ { "/x/a -d" FIRST "/x/a -l" FIRST "/x/a -d" SECOND }, true },
	{ { "/a-b -d" FIRST "/a-b -l" FIRST "/a\\-b -d" SECOND }, true },
	/* Two inputs, one of which conflicts with itself */
	{ { "/a -d" FIRST "/a -l" FIRST "/a -d" SECOND, "/a -d" FIRST }, true },
	{ { "/a -d" FIRST, "/a -d" FIRST "/a -l" FIRST "/a -d" SECOND }, true },
	/* Different kinds, different paths, and a later input overriding */
	{ { "/a -d" FIRST "/a -l" SECOND "/a --" FIRST }, false },
	{ { "/a -d" FIRST "/a -l" FIRST "/b -d" SECOND }, false },
	{ { "/a -d" FIRST "/a -l" FIRST, "/a -d" SECOND "/a -l" SECOND },
	  false },
};

static const char *compiler;
static char paths[2][256], bins[2][256];

static int validate(char **ctx)
{
	assert(ctx && *ctx);
	return 0;
}

static void put(const char *path, const char *text, bool binary)
{
	FILE *fp = fopen(path, "we");
	assert(fp && fputs(text, fp) >= 0 && fclose(fp) == 0);
	if (binary) {
		pid_t pid = fork();
		assert(pid >= 0);
		if (!pid) {
			execl(compiler, compiler, path, NULL);
			_exit(127);
		}
		int status;
		assert(waitpid(pid, &status, 0) == pid);
		assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		/* Leave only the compiled file to be loaded */
		assert(unlink(path) == 0);
	}
}

static void check(unsigned n, bool binary)
{
	const char *const *input = cases[n].input;
	struct selinux_opt opts[] = {
		{ SELABEL_OPT_PATH, paths[0] },
		{ SELABEL_OPT_PATH, input[1] ? paths[1] : NULL },
		{ SELABEL_OPT_VALIDATE, "1" },
	};

	for (unsigned i = 0; i < 2 && input[i]; i++)
		put(paths[i], input[i], binary);

	errno = 0;
	struct selabel_handle *h = selabel_open(SELABEL_CTX_FILE, opts, 3);
	assert(!h == cases[n].reject);
	if (h)
		selabel_close(h);
	else
		assert(errno == EINVAL);

	for (unsigned i = 0; i < 2 && input[i]; i++)
		assert(unlink(binary ? bins[i] : paths[i]) == 0);
}

int main(int argc, char **argv)
{
	const unsigned count = sizeof(cases) / sizeof(cases[0]);
	char dir[] = "/tmp/selinux-literal-dups-XXXXXX";
	union selinux_callback cb = { .func_validate = validate };

	assert(argc == 2);
	compiler = argv[1];
	assert(mkdtemp(dir));
	for (unsigned i = 0; i < 2; i++) {
		snprintf(paths[i], sizeof(paths[i]), "%s/fc%u", dir, i);
		snprintf(bins[i], sizeof(bins[i]), "%s/fc%u.bin", dir, i);
	}
	selinux_set_callback(SELINUX_CB_VALIDATE, cb);

	for (unsigned n = 0; n < count; n++) {
		check(n, false);
		check(n, true);
	}

	assert(rmdir(dir) == 0);
	printf("literal-duplicates: %u cases passed\n", 2 * count);
	return 0;
}

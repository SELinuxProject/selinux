#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <selinux/label.h>
#include <selinux/selinux.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define KEY "/mnt/share/report"

#define NONE "<<none>>"
#define DEFAULT "system_u:object_r:default_t:s0"
#define REMOVABLE "system_u:object_r:removable_t:s0"
#define PUBLIC "system_u:object_r:public_content_t:s0"
#define SHARE "system_u:object_r:samba_share_t:s0"

/* Regex entries matching KEY in the nodes "mnt/share", "mnt" and the root. */
#define DEEP(ctx) "/mnt/share/.* " ctx "\n"
#define MID(ctx) "/mnt/[^/]*/.* " ctx "\n"
#define ROOT(ctx) "/mnt(/.*)? " ctx "\n"
#define ANY(ctx) "/.* " ctx "\n"
#define LITERAL(ctx) KEY " " ctx "\n"

static const char *compiler;
static char paths[2][256];
static unsigned cases;

static void put(unsigned index, const char *text, unsigned binary)
{
	FILE *fp = fopen(paths[index], "we");
	assert(fp && fputs(text, fp) >= 0 && fclose(fp) == 0);
	if (binary) {
		pid_t pid = fork();
		assert(pid >= 0);
		if (!pid) {
			execl(compiler, compiler, paths[index], NULL);
			_exit(127);
		}
		int status;
		assert(waitpid(pid, &status, 0) == pid);
		assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		/* Force compiled-only loading rather than mtime-based selection. */
		assert(unlink(paths[index]) == 0);
	}
}

static void clear(void)
{
	for (unsigned i = 0; i < 2; i++) {
		char bin[sizeof(paths) + sizeof(".bin")];
		snprintf(bin, sizeof(bin), "%s.bin", paths[i]);
		assert(unlink(paths[i]) == 0 || errno == ENOENT);
		assert(unlink(bin) == 0 || errno == ENOENT);
	}
}

/* The last matching entry decides; @expected is NULL if that is <<none>>. */
static void check(const char *base, const char *local, const char *expected)
{
	const char *aliases[] = { "/no/such/alias", NULL };

	for (unsigned binary = 0; binary < 2; binary++) {
		struct selinux_opt opts[] = { { SELABEL_OPT_PATH, paths[0] } };
		struct selabel_handle *h;

		clear();
		put(0, base, binary);
		if (local)
			put(1, local, binary);
		h = selabel_open(SELABEL_CTX_FILE, opts, 1);
		assert(h);

		for (unsigned best = 0; best < 2; best++) {
			char *context = NULL;
			int rc;

			errno = 0;
			if (best)
				rc = selabel_lookup_best_match_raw(
					h, &context, KEY, aliases, S_IFREG);
			else
				rc = selabel_lookup_raw(h, &context, KEY,
							S_IFREG);
			if (expected) {
				assert(rc == 0);
				assert(strcmp(context, expected) == 0);
				freecon(context);
			} else {
				assert(rc < 0 && errno == ENOENT);
				assert(!context);
			}
			cases++;
		}

		selabel_close(h);
	}
}

int main(int argc, char **argv)
{
	assert(argc == 2);
	compiler = argv[1];
	char dir[] = "/tmp/selinux-none-precedence-XXXXXX";
	assert(mkdtemp(dir));
	snprintf(paths[0], sizeof(paths[0]), "%s/contexts", dir);
	snprintf(paths[1], sizeof(paths[1]), "%s/contexts.local", dir);

	/* A later entry in a parent node overrides an earlier <<none>>. */
	check(ANY(DEFAULT) MID(NONE), ROOT(SHARE), SHARE);
	check(MID(NONE) ROOT(SHARE), NULL, SHARE);
	check(DEEP(NONE) MID(REMOVABLE), NULL, REMOVABLE);
	check(DEEP(PUBLIC) MID(NONE), ROOT(SHARE), SHARE);
	check(DEEP(NONE) MID(NONE) ROOT(SHARE), NULL, SHARE);

	/* An earlier entry in a parent node does not. */
	check(ROOT(SHARE) MID(NONE), NULL, NULL);
	check(ROOT(SHARE), MID(NONE), NULL);
	check(MID(REMOVABLE) DEEP(NONE), NULL, NULL);
	check(ROOT(SHARE) DEEP(PUBLIC), MID(NONE), NULL);
	check(ROOT(NONE) MID(NONE), NULL, NULL);

	/* A later <<none>> in a parent node overrides earlier entries. */
	check(MID(REMOVABLE) ROOT(NONE), NULL, NULL);
	check(DEEP(PUBLIC) MID(NONE) ROOT(NONE), NULL, NULL);

	/* An overridden <<none>> does not hide the entries following it. */
	check(ROOT(SHARE) MID(NONE) DEEP(PUBLIC), NULL, PUBLIC);
	check(MID(NONE) ROOT(SHARE), DEEP(PUBLIC), PUBLIC);

	/* A literal entry still takes precedence over all regex entries. */
	check(LITERAL(NONE), ROOT(SHARE), NULL);
	check(MID(NONE) LITERAL(PUBLIC), ROOT(SHARE), PUBLIC);

	clear();
	assert(rmdir(dir) == 0);
	printf("none-precedence: %u cases passed\n", cases);
	return 0;
}

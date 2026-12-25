/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/label.h>
#include <selinux/selinux.h>

/*
 * Of several specifications in one input file that match a path, the last
 * one is used. This holds for literal paths as it does for regular
 * expressions, and for compiled inputs as it does for text.
 */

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

static struct selabel_handle *open_handle(void)
{
	struct selinux_opt opts[] = { { SELABEL_OPT_PATH, paths[0] } };
	struct selabel_handle *h = selabel_open(SELABEL_CTX_FILE, opts, 1);
	assert(h);
	return h;
}

/* Put the rules into the primary file or into its .local customizations. */
static struct selabel_handle *open_rules(const char *rules, unsigned local,
					 unsigned binary)
{
	const char *other = "/other system_u:object_r:other_t:s0\n";
	clear();
	put(0, local ? other : rules, binary);
	if (local)
		put(1, rules, binary);
	return open_handle();
}

static void check(struct selabel_handle *h, const char *path, int mode,
		  const char *expected)
{
	char *context = NULL;
	assert(selabel_lookup_raw(h, &context, path, mode) == 0);
	assert(strstr(context, expected));
	freecon(context);
	cases++;
}

static void same_input(unsigned local, unsigned binary)
{
	struct selabel_handle *h;

	/* Older entry for all file kinds, newer entry for regular files. */
	h = open_rules("/srv/key system_u:object_r:old_t:s0\n"
		       "/srv/key -- system_u:object_r:new_t:s0\n"
		       "/srv/tok.* system_u:object_r:old_t:s0\n"
		       "/srv/tok.* -- system_u:object_r:new_t:s0\n",
		       local, binary);
	check(h, "/srv/key", S_IFREG, ":new_t:");
	check(h, "/srv/key", S_IFDIR, ":old_t:");
	check(h, "/srv/token", S_IFREG, ":new_t:");
	check(h, "/srv/token", S_IFDIR, ":old_t:");
	selabel_close(h);

	/* Older entry for regular files, newer entry for all file kinds. */
	h = open_rules("/srv/key -- system_u:object_r:old_t:s0\n"
		       "/srv/key system_u:object_r:new_t:s0\n"
		       "/srv/tok.* -- system_u:object_r:old_t:s0\n"
		       "/srv/tok.* system_u:object_r:new_t:s0\n",
		       local, binary);
	check(h, "/srv/key", S_IFREG, ":new_t:");
	check(h, "/srv/key", S_IFDIR, ":new_t:");
	check(h, "/srv/token", S_IFREG, ":new_t:");
	check(h, "/srv/token", S_IFDIR, ":new_t:");
	selabel_close(h);

	/* Two spellings of one literal path, in either order. */
	h = open_rules("/srv/a\\-b system_u:object_r:old_t:s0\n"
		       "/srv/a-b system_u:object_r:new_t:s0\n"
		       "/srv/c-d system_u:object_r:old_t:s0\n"
		       "/srv/c\\-d system_u:object_r:new_t:s0\n",
		       local, binary);
	check(h, "/srv/a-b", S_IFREG, ":new_t:");
	check(h, "/srv/c-d", S_IFREG, ":new_t:");
	selabel_close(h);

	/* More than two entries, mixed with entries for other paths. */
	h = open_rules("/srv/key system_u:object_r:first_t:s0\n"
		       "/srv/aaa system_u:object_r:other_t:s0\n"
		       "/srv/key -d system_u:object_r:dir_t:s0\n"
		       "/srv/key -- system_u:object_r:second_t:s0\n"
		       "/srv/zzz system_u:object_r:other_t:s0\n"
		       "/srv/key -- system_u:object_r:third_t:s0\n"
		       "/srv/key -l system_u:object_r:link_t:s0\n",
		       local, binary);
	check(h, "/srv/key", S_IFREG, ":third_t:");
	check(h, "/srv/key", S_IFDIR, ":dir_t:");
	check(h, "/srv/key", S_IFLNK, ":link_t:");
	check(h, "/srv/key", S_IFIFO, ":first_t:");
	selabel_close(h);
}

/* A later input keeps its priority whatever the line numbers are. */
static void later_input(unsigned binary)
{
	const char *base = "\n\n\n/srv/key system_u:object_r:old_t:s0\n"
			   "/srv/key system_u:object_r:new_t:s0\n";
	struct selabel_handle *h;

	clear();
	put(0, base, binary);
	put(1, "/srv/key system_u:object_r:local_t:s0\n", binary);
	h = open_handle();
	check(h, "/srv/key", S_IFREG, ":local_t:");
	selabel_close(h);
}

int main(int argc, char **argv)
{
	assert(argc == 2);
	compiler = argv[1];
	char dir[] = "/tmp/selinux-literal-order-XXXXXX";
	assert(mkdtemp(dir));
	snprintf(paths[0], sizeof(paths[0]), "%s/contexts", dir);
	snprintf(paths[1], sizeof(paths[1]), "%s/contexts.local", dir);
	for (unsigned binary = 0; binary < 2; binary++) {
		for (unsigned local = 0; local < 2; local++)
			same_input(local, binary);
		later_input(binary);
	}
	clear();
	assert(rmdir(dir) == 0);
	printf("literal-order: %u cases passed\n", cases);
	return 0;
}

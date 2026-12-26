#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <selinux/selinux.h>

void *__real_reallocarray(void *ptr, size_t n, size_t size);
void *__wrap_reallocarray(void *ptr, size_t n, size_t size);

static bool fail_reallocarray;
static unsigned int conflicts;

void *__wrap_reallocarray(void *ptr, size_t n, size_t size)
{
	if (fail_reallocarray) {
		errno = ENOMEM;
		return NULL;
	}
	return __real_reallocarray(ptr, n, size);
}

static void count_conflict(const char *fmt __attribute__((unused)), ...)
{
	conflicts++;
}

/* The contexts are those of the test, not of the policy of this system. */
static int keep_context(const char *path __attribute__((unused)),
			unsigned lineno __attribute__((unused)),
			char **context __attribute__((unused)))
{
	return 0;
}

static void put(const char *path, const char *text)
{
	FILE *fp = fopen(path, "w");

	assert(fp && fputs(text, fp) >= 0 && fclose(fp) == 0);
}

static int index_of(const char *path, const char *type)
{
	char *con = NULL;
	int specind = matchpathcon_index(path, 0, &con);

	assert(specind >= 0 && con && strstr(con, type));
	freecon(con);
	return specind;
}

int main(void)
{
	char tmp[] = "/tmp/matchpathcon-fini-XXXXXX", fc[64], a[64], b[64];
	struct stat sa, sb;
	char *con = NULL;
	int specind, n;

	assert(mkdtemp(tmp));
	snprintf(fc, sizeof(fc), "%s/fc", tmp);
	snprintf(a, sizeof(a), "%s/a", tmp);
	snprintf(b, sizeof(b), "%s/b", tmp);
	put(a, "");
	put(b, "");
	assert(lstat(a, &sa) == 0 && lstat(b, &sb) == 0);

	set_matchpathcon_printf(count_conflict);
	set_matchpathcon_canoncon(keep_context);
	set_matchpathcon_flags(MATCHPATHCON_NOTRANS);

	/* First job: a gets index 0 and b gets index 1. */
	put(fc, "/.*/a\tsystem_u:object_r:a_t:s0\n"
		"/.*/b\tsystem_u:object_r:b_t:s0\n");
	assert(matchpathcon_init(fc) == 0);
	assert(index_of(a, ":a_t:") == 0);
	assert(index_of(b, ":b_t:") == 1);
	assert(matchpathcon_filespec_add(sa.st_ino, 0, a) == 0);
	assert(matchpathcon_filespec_add(sb.st_ino, 1, b) == 1);
	assert(conflicts == 0);
	matchpathcon_fini();

	/* No index of the finished job is valid any more. */
	assert(matchpathcon_filespec_add(sa.st_ino, 0, a) == -1);

	/*
	 * Second job: the indexes start again and the files get them in
	 * the other order. The associations of the first job are gone with
	 * its indexes, so each inode gets the index that is passed in and
	 * conflicts with nothing.
	 */
	put(fc, "/.*/a\tsystem_u:object_r:new_a_t:s0\n"
		"/.*/b\tsystem_u:object_r:new_b_t:s0\n");
	assert(matchpathcon_init(fc) == 0);
	assert(index_of(b, ":new_b_t:") == 0);
	assert(index_of(a, ":new_a_t:") == 1);
	assert(matchpathcon_filespec_add(sb.st_ino, 0, b) == 0);
	assert(matchpathcon_filespec_add(sa.st_ino, 1, a) == 1);
	assert(conflicts == 0);

	/* Within one job a conflict for an inode is still found. */
	assert(matchpathcon_filespec_add(sa.st_ino, 0, a) == 1);
	assert(conflicts == 1);
	matchpathcon_fini();

	/*
	 * Third job: the indexes also start again when the context array
	 * cannot grow, and the associations must be gone then as well.
	 */
	assert(matchpathcon_init(fc) == 0);
	assert(index_of(a, ":new_a_t:") == 0);
	assert(matchpathcon_filespec_add(sa.st_ino, 0, a) == 0);
	fail_reallocarray = true;
	for (n = 1; (specind = matchpathcon_index(b, 0, &con)) >= 0; n++) {
		assert(specind == n);
		freecon(con);
		con = NULL;
	}
	fail_reallocarray = false;
	freecon(con);
	assert(n > 1);
	assert(matchpathcon_filespec_add(sa.st_ino, 0, a) == -1);
	assert(index_of(b, ":new_b_t:") == 0);
	assert(index_of(a, ":new_a_t:") == 1);
	assert(matchpathcon_filespec_add(sa.st_ino, 1, a) == 1);
	assert(conflicts == 1);
	matchpathcon_fini();
	matchpathcon_filespec_destroy();

	assert(unlink(fc) == 0 && unlink(a) == 0 && unlink(b) == 0);
	assert(rmdir(tmp) == 0);
	printf("matchpathcon_fini: inode associations are reset.\n");
	return 0;
}

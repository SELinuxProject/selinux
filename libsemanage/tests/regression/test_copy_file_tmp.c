/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <dirent.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <semanage/semanage.h>
#include "modules.h"
#include "semanage_store.h"

/*
 * semanage_copy_file() writes to a temporary file next to its destination.
 * When a directory of disabled module markers is copied, that temporary
 * file must not be the marker of another module: copying "web" used to go
 * through "web.tmp" and so removed the marker of a module of that name.
 */

static char dir[] = "/tmp/semanage-copy-file-XXXXXX";

static void path_of(char *path, const char *sub, const char *name)
{
	int n = snprintf(path, PATH_MAX, "%s/%s/%s", dir, sub, name);
	assert(n > 0 && n < PATH_MAX);
}

/* Create src/NAME, with NAME as its content. */
static void create(const char *name)
{
	char path[PATH_MAX];
	FILE *fp;

	assert(semanage_module_validate_name(name) == 0);
	path_of(path, "src", name);
	fp = fopen(path, "w");
	assert(fp);
	assert(fputs(name, fp) >= 0);
	assert(fclose(fp) == 0);
}

static void copy(semanage_handle_t *sh, const char *name)
{
	char src[PATH_MAX], dst[PATH_MAX];

	path_of(src, "src", name);
	path_of(dst, "dst", name);
	assert(semanage_copy_file(sh, src, dst, S_IRUSR | S_IWUSR, false) == 0);
}

/* dst/NAME must exist and have the content of src/NAME. */
static void check(const char *name)
{
	char path[PATH_MAX], buf[64];
	FILE *fp;
	size_t len;

	path_of(path, "dst", name);
	fp = fopen(path, "r");
	assert(fp);
	len = fread(buf, 1, sizeof(buf) - 1, fp);
	assert(fclose(fp) == 0);
	buf[len] = '\0';
	assert(strcmp(buf, name) == 0);
}

static unsigned count(const char *sub)
{
	char path[PATH_MAX];
	struct dirent *d;
	unsigned n = 0;
	DIR *dp;

	path_of(path, sub, "");
	dp = opendir(path);
	assert(dp);
	while ((d = readdir(dp)) != NULL) {
		if (strcmp(d->d_name, ".") && strcmp(d->d_name, ".."))
			n++;
	}
	assert(closedir(dp) == 0);
	return n;
}

int main(void)
{
	/* In the order in which the directory is copied: the first pair has
	 * NAME.tmp before NAME, the second one NAME before NAME.tmp. */
	const char *names[] = { "web.tmp", "web", "app", "app.tmp" };
	const size_t len = sizeof(names) / sizeof(names[0]);
	semanage_handle_t *sh;
	char path[PATH_MAX];
	size_t i;

	sh = semanage_handle_create();
	assert(sh);
	/* No warning about the owner of the copies when not run as root. */
	semanage_msg_set_callback(sh, NULL, NULL);

	assert(mkdtemp(dir));
	path_of(path, "src", "");
	assert(mkdir(path, S_IRWXU) == 0);
	path_of(path, "dst", "");
	assert(mkdir(path, S_IRWXU) == 0);

	for (i = 0; i < len; i++)
		create(names[i]);
	for (i = 0; i < len; i++)
		copy(sh, names[i]);

	/* Every file is copied and no temporary file is left behind. */
	for (i = 0; i < len; i++)
		check(names[i]);
	assert(count("dst") == len);
	assert(count("src") == len);

	/* Copying over existing files keeps all of them as well. */
	for (i = 0; i < len; i++)
		copy(sh, names[i]);
	for (i = 0; i < len; i++)
		check(names[i]);
	assert(count("dst") == len);

	assert(semanage_remove_directory(dir) == 0);
	semanage_handle_destroy(sh);
	printf("semanage_copy_file temporary names: %zu files passed.\n", len);
	return 0;
}

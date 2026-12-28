/*
 * Preloaded into seunshare by test_seunshare_proc.py: the directory that
 * FAIL_READDIR names cannot be read past its entries "." and "..".
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static bool fails(DIR *dir, const char *entry)
{
	const char *name = getenv("FAIL_READDIR");
	char link[64], path[PATH_MAX];
	ssize_t len;

	if (!name || !strcmp(entry, ".") || !strcmp(entry, ".."))
		return false;
	snprintf(link, sizeof(link), "/proc/self/fd/%d", dirfd(dir));
	len = readlink(link, path, sizeof(path) - 1);
	if (len <= 0)
		return false;
	path[len] = '\0';
	return !strcmp(path, name);
}

struct dirent *readdir(DIR *dir)
{
	struct dirent *(*real)(DIR *) = (struct dirent * (*)(DIR *))
		dlsym(RTLD_NEXT, "readdir");
	struct dirent *entry = real(dir);

	if (entry && fails(dir, entry->d_name)) {
		errno = EIO;
		return NULL;
	}
	return entry;
}

struct dirent64 *readdir64(DIR *dir)
{
	struct dirent64 *(*real)(DIR *) = (struct dirent64 * (*)(DIR *))
		dlsym(RTLD_NEXT, "readdir64");
	struct dirent64 *entry = real(dir);

	if (entry && fails(dir, entry->d_name)) {
		errno = EIO;
		return NULL;
	}
	return entry;
}

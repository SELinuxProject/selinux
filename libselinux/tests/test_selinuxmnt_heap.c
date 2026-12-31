#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <selinux/selinux.h>

#include "policy.h"
#include "selinux_internal.h"

/*
 * selinux_mnt is an exported variable.  A process that holds two copies of
 * the library, such as a program linked with libselinux.a that also loads
 * libselinux.so, has one selinux_mnt for both, and the destructor of each
 * copy passes it to free().  Whatever one copy stores there must be memory
 * that another copy, of this or of an earlier release, may free.
 *
 * A NULL selinux_mnt stands for a system without SELinux.  When there is no
 * memory for the copy of the usual mount point, selinux_mnt stays NULL and
 * the library itself still takes selinuxfs to be mounted there.
 */

static char *heap_copy;
static unsigned int copies, released, bad_frees;
static int no_memory;

char *__real_strdup(const char *text);
char *__wrap_strdup(const char *text);
char *__wrap_strdup(const char *text)
{
	if (no_memory)
		return NULL;
	heap_copy = __real_strdup(text);
	copies++;
	return heap_copy;
}

void __real_free(void *ptr);
void __wrap_free(void *ptr);
void __wrap_free(void *ptr)
{
	if (ptr && ptr == heap_copy) {
		released++;
		heap_copy = NULL;
	} else if (ptr && ptr == selinux_mnt) {
		/* Not obtained from strdup(): free() would abort. */
		bad_frees++;
		return;
	}
	__real_free(ptr);
}

/* What the destructor of another copy of the library does. */
static void other_copy_fini(void)
{
	free(selinux_mnt);
	selinux_mnt = NULL;
}

static void check_set(const char *mnt)
{
	unsigned int before = copies;

	set_selinuxmnt(mnt);
	assert(copies == before + 1);
	assert(selinux_mnt && selinux_mnt == heap_copy && selinux_mnt != mnt);
	assert(!strcmp(selinux_mnt, mnt));
}

/* set_selinuxmnt() when the copy of the path cannot be allocated */
static void set_without_memory(const char *mnt)
{
	unsigned int before = copies;

	no_memory = 1;
	set_selinuxmnt(mnt);
	no_memory = 0;
	assert(copies == before && selinux_mnt == NULL);
}

static void check_released(unsigned int expected)
{
	assert(selinux_mnt == NULL && heap_copy == NULL);
	assert(released == expected && bad_frees == 0);
}

int main(void)
{
	unsigned int cases = 0, expected = 0;

	/* What the constructor stored, if this host has selinuxfs. */
	if (selinux_mnt) {
		assert(copies == 1 && selinux_mnt == heap_copy);
		expected++;
	}
	other_copy_fini();
	check_released(expected);
	cases++;

	/* The usual mount point, freed by another copy and by this one. */
	check_set(SELINUXMNT);
	other_copy_fini();
	check_released(++expected);
	check_set(SELINUXMNT);
	fini_selinuxmnt();
	check_released(++expected);
	cases++;

	/* Any other mount point. */
	check_set("/tmp/selinuxfs");
	other_copy_fini();
	check_released(++expected);
	cases++;

	/*
	 * No memory for the usual mount point: nothing that could be freed is
	 * stored, SELinux is not taken to be disabled, and the end of another
	 * copy of the library does not change that.
	 */
	assert(selinuxfs_path() == NULL && is_selinux_enabled() == 0);
	set_without_memory(SELINUXMNT);
	assert(selinuxfs_path() && !strcmp(selinuxfs_path(), SELINUXMNT));
	assert(is_selinux_enabled() == has_selinux_config);
	other_copy_fini();
	assert(selinuxfs_path() && !strcmp(selinuxfs_path(), SELINUXMNT));
	fini_selinuxmnt();
	assert(selinuxfs_path() == NULL && is_selinux_enabled() == 0);
	check_released(expected);
	cases++;

	/* A copy that can be allocated later is the one that is used. */
	set_without_memory(SELINUXMNT);
	check_set(SELINUXMNT);
	assert(selinuxfs_path() == selinux_mnt);
	fini_selinuxmnt();
	assert(selinuxfs_path() == NULL);
	check_released(++expected);
	cases++;

	/* Only the usual mount point is known without a copy of it. */
	set_without_memory("/tmp/selinuxfs");
	assert(selinuxfs_path() == NULL && is_selinux_enabled() == 0);
	check_released(expected);
	cases++;

	printf("selinuxmnt-heap: %u cases passed\n", cases);
	return 0;
}

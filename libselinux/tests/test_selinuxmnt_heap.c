#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <selinux/selinux.h>

#include "policy.h"

/*
 * selinux_mnt is an exported variable.  A process that holds two copies of
 * the library, such as a program linked with libselinux.a that also loads
 * libselinux.so, has one selinux_mnt for both, and the destructor of each
 * copy passes it to free().  Whatever one copy stores there must be memory
 * that another copy, of this or of an earlier release, may free.
 */

static char *heap_copy;
static unsigned int copies, released, bad_frees;

char *__real_strdup(const char *text);
char *__wrap_strdup(const char *text);
char *__wrap_strdup(const char *text)
{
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

	printf("selinuxmnt-heap: %u cases passed\n", cases);
	return 0;
}

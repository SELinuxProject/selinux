#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <pwd.h>
#include <limits.h>
#include <stdbool.h>
#include "selinux_internal.h"
#include "context_internal.h"

static char **customizable_list = NULL;
/* Whether no types are defined: there is no file, or an empty one */
static bool customizable_none;
static pthread_mutex_t customizable_lock = PTHREAD_MUTEX_INITIALIZER;

struct customizable_read {
	FILE *fp;
	char *buf;
	/* NULL-terminated unless it is NULL */
	char **list;
	size_t num, alloc;
};

static void free_list(char **list)
{
	if (!list)
		return;
	for (size_t i = 0; list[i]; i++)
		free(list[i]);
	free(list);
}

/* Also runs if the thread is canceled during the read. */
static void customizable_read_cleanup(void *arg)
{
	struct customizable_read *rd = arg;

	free(rd->buf);
	free_list(rd->list);
	if (rd->fp)
		fclose_errno_safe(rd->fp);
}

/*
 * Not inlined: clang takes it for granted that stdio functions do not unwind
 * the stack, and leaves out the cleanup for a thread that is canceled in one
 * if it sees the call next to pthread_cleanup_push().
 */
static int __attribute__((noinline))
customizable_read_lines(struct customizable_read *rd)
{
	rd->fp = selinux_policy_fopen(selinux_customizable_types_path(), "re");
	if (!rd->fp)
		return -1;

	rd->buf = malloc(selinux_page_size);
	if (!rd->buf)
		return -1;

	for (;;) {
		errno = 0;
		if (!fgets_unlocked(rd->buf, selinux_page_size, rd->fp))
			break;

		/* Keep room for the terminating NULL. */
		if (rd->alloc - rd->num < 2) {
			size_t alloc = rd->alloc ? 2 * rd->alloc : 16;
			char **tmp = reallocarray(rd->list, alloc,
						  sizeof(*rd->list));

			if (!tmp)
				return -1;
			rd->list = tmp;
			rd->list[rd->num] = NULL;
			rd->alloc = alloc;
		}

		if (rd->buf[0] && rd->buf[strlen(rd->buf) - 1] == '\n')
			rd->buf[strlen(rd->buf) - 1] = '\0';
		rd->list[rd->num] = strdup(rd->buf);
		if (!rd->list[rd->num])
			return -1;
		rd->list[++rd->num] = NULL;
	}

	/* A list cut short by an error is not the list. */
	if (ferror(rd->fp) || !feof(rd->fp)) {
		if (!errno)
			errno = EIO;
		return -1;
	}

	if (!rd->num) {
		errno = ENOENT;
		return -1;
	}
	return 0;
}

/* Read the list of customizable types.  Returns 0 or -1 with errno set,
 * to ENOENT if no types are defined (no file, or an empty one). */
static int customizable_read(char ***list)
{
	struct customizable_read rd = {};
	int rc, saved;

	pthread_cleanup_push(customizable_read_cleanup, &rd);
	rc = customizable_read_lines(&rd);
	saved = errno;
	if (!rc) {
		*list = rd.list;
		rd.list = NULL;
	}
	pthread_cleanup_pop(1);

	errno = saved;
	return rc;
}

/* Load the list of customizable types unless it is loaded or known not
 * to exist.  A load that fails for another reason, such as EMFILE or
 * ENOMEM, is retried on the next call.  Returns 0 or -1 with errno set,
 * to ENOENT if no types are defined.
 *
 * The file is read without holding the lock: the read can block, and the
 * thread can be canceled in it. */
int selinux_customizable_types_load(void)
{
	char **list = NULL;
	bool loaded, none;
	int rc, saved;

	__pthread_mutex_lock(&customizable_lock);
	loaded = customizable_list != NULL;
	none = customizable_none;
	__pthread_mutex_unlock(&customizable_lock);

	if (loaded)
		return 0;
	if (none) {
		errno = ENOENT;
		return -1;
	}

	rc = customizable_read(&list);
	saved = errno;

	__pthread_mutex_lock(&customizable_lock);
	if (customizable_list) {
		/* Another thread was faster. */
		rc = 0;
	} else if (!rc) {
		customizable_list = list;
		list = NULL;
	} else if (saved == ENOENT) {
		customizable_none = true;
	}
	__pthread_mutex_unlock(&customizable_lock);

	free_list(list);
	errno = saved;
	return rc;
}

int is_context_customizable(const char *scontext)
{
	int i;
	const char *type;
	context_t c;

	if (selinux_customizable_types_load() < 0)
		return -1;

	c = context_new(scontext);
	if (!c)
		return -1;

	type = context_type_get(c);
	if (!type) {
		context_free(c);
		errno = EINVAL;
		return -1;
	}

	for (i = 0; customizable_list[i]; i++) {
		if (strcmp(customizable_list[i], type) == 0) {
			context_free(c);
			return 1;
		}
	}
	context_free(c);
	return 0;
}

#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <pwd.h>
#include <limits.h>
#include "selinux_internal.h"
#include "context_internal.h"

static char **customizable_list = NULL;
/* errno to report while customizable_list is NULL */
static int customizable_errno;
static pthread_once_t customizable_once = PTHREAD_ONCE_INIT;

static void customizable_init(void)
{
	FILE *fp;
	char *buf;
	unsigned int ctr = 0, i;
	char **list = NULL;

	fp = selinux_policy_fopen(selinux_customizable_types_path(), "re");
	if (!fp) {
		customizable_errno = errno;
		return;
	}

	buf = malloc(selinux_page_size);
	if (!buf) {
		customizable_errno = ENOMEM;
		fclose(fp);
		return;
	}
	while (fgets_unlocked(buf, selinux_page_size, fp) && ctr < UINT_MAX) {
		ctr++;
	}

	if (fseek(fp, 0L, SEEK_SET) == -1) {
		customizable_errno = errno;
		free(buf);
		fclose(fp);
		return;
	}

	if (ctr) {
		list = calloc(ctr + 1, sizeof(char *));
		if (list) {
			i = 0;
			while (fgets_unlocked(buf, selinux_page_size, fp) &&
			       i < ctr) {
				if (buf[0] && buf[strlen(buf) - 1] == '\n')
					buf[strlen(buf) - 1] = '\0';
				list[i] = strdup(buf);
				if (!list[i]) {
					unsigned int j;
					for (j = 0; j < i; j++)
						free(list[j]);
					free(list);
					list = NULL;
					break;
				}
				i++;
			}
		}
	}
	fclose(fp);
	free(buf);
	if (!list) {
		/* An empty file defines no types, like a missing one. */
		customizable_errno = ctr ? ENOMEM : ENOENT;
		return;
	}
	customizable_list = list;
}

int is_context_customizable(const char *scontext)
{
	int i;
	const char *type;
	context_t c;

	__selinux_once(customizable_once, customizable_init);
	if (!customizable_list) {
		errno = customizable_errno;
		return -1;
	}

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

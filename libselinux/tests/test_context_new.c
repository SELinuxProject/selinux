/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <selinux/context.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>

static const char *current_label;
static char applied_label[128];
static unsigned int set_calls;

int __wrap_getfilecon_raw(const char *path, char **context);
int __wrap_lgetfilecon_raw(const char *path, char **context);
int __wrap_setfilecon_raw(const char *path, const char *context);
int __wrap_lsetfilecon_raw(const char *path, const char *context);

/* Stand in for a file whose stored label the kernel returns unchanged. */
int __wrap_getfilecon_raw(const char *path, char **context)
{
	(void)path;
	*context = strdup(current_label);
	assert(*context);
	return strlen(*context) + 1;
}

int __wrap_lgetfilecon_raw(const char *path, char **context)
{
	return __wrap_getfilecon_raw(path, context);
}

int __wrap_setfilecon_raw(const char *path, const char *context)
{
	(void)path;
	set_calls++;
	assert(strlen(context) < sizeof(applied_label));
	strcpy(applied_label, context);
	return 0;
}

int __wrap_lsetfilecon_raw(const char *path, const char *context)
{
	return __wrap_setfilecon_raw(path, context);
}

static unsigned int check_valid(const char *str, const char *range)
{
	context_t con = context_new(str);

	assert(con);
	assert(!strcmp(context_user_get(con), "user"));
	assert(!strcmp(context_role_get(con), "role"));
	assert(context_type_get(con));
	assert(!strcmp(context_type_get(con), "type"));
	if (range)
		assert(!strcmp(context_range_get(con), range));
	else
		assert(!context_range_get(con));
	assert(!strcmp(context_str(con), str));
	context_free(con);
	return 1;
}

static unsigned int check_invalid(const char *str)
{
	errno = 0;
	assert(!context_new(str));
	assert(errno == EINVAL);
	return 1;
}

/* Relabel one file as setfiles does without -F and check the outcome. */
static unsigned int check_restorecon(const char *label, int expected_rc,
				     const char *expected_label)
{
	char file[] = "/tmp/context-new-XXXXXX";
	char fc[64];
	int fd, rc;
	FILE *fp;

	alarm(15);
	fd = mkstemp(file);
	assert(fd >= 0 && close(fd) == 0);
	assert(snprintf(fc, sizeof(fc), "%s.fc", file) > 0);
	fp = fopen(fc, "w");
	assert(fp);
	assert(fprintf(fp, "%s system_u:object_r:test_t:s0\n", file) > 0);
	assert(fclose(fp) == 0);
	struct selinux_opt option = { SELABEL_OPT_PATH, fc };
	struct selabel_handle *handle =
		selabel_open(SELABEL_CTX_FILE, &option, 1);
	assert(handle);
	selinux_restorecon_set_sehandle(handle);

	current_label = label;
	applied_label[0] = '\0';
	set_calls = 0;
	errno = 0;
	rc = selinux_restorecon(file, SELINUX_RESTORECON_IGNORE_DIGEST);
	assert(rc == expected_rc);
	if (rc) {
		assert(errno == EINVAL);
		assert(set_calls == 0);
	} else {
		assert(set_calls == 1);
		assert(!strcmp(applied_label, expected_label));
	}

	selinux_restorecon_set_sehandle(NULL);
	assert(unlink(file) == 0 && unlink(fc) == 0);
	return 1;
}

int main(void)
{
	unsigned int cases = 0;

	cases += check_valid("user:role:type", NULL);
	cases += check_valid("user:role:type:s0", "s0");
	cases += check_valid("user:role:type:s0-s1:c0.c3", "s0-s1:c0.c3");

	cases += check_invalid("");
	cases += check_invalid("user");
	cases += check_invalid("user:role");
	/* Two colons, but the string ends before a type. */
	cases += check_invalid("user:role:");
	cases += check_invalid("user::");
	cases += check_invalid("::");

	/* The type comparison must see a complete current context. */
	cases += check_restorecon("user_u:object_r:old_t:s0:c1", 0,
				  "user_u:object_r:test_t:s0:c1");
	cases += check_restorecon("system_u:object_r:", -1, NULL);

	printf("Context parsing: %u cases passed.\n", cases);
	return 0;
}

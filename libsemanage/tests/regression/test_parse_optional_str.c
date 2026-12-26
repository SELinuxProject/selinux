/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <semanage/semanage.h>
#include "debug.h"
#include "parse_utils.h"

#define STORE "/var/lib/selinux/test"
#define PARSE_ERROR 100

static char root[] = "/tmp/semanage-parse-XXXXXX";

static void quiet(void *arg, semanage_handle_t *handle, const char *fmt, ...)
{
	(void)arg;
	(void)handle;
	(void)fmt;
}

static int remove_entry(const char *path, const struct stat *sb, int flag,
			struct FTW *ftw)
{
	(void)sb;
	(void)flag;
	(void)ftw;
	return remove(path);
}

static void make_dir(const char *name)
{
	char path[256];

	snprintf(path, sizeof(path), "%s%s", root, name);
	assert(mkdir(path, 0700) == 0);
}

/* Writes text to the named file below root, or removes the file. */
static void write_file(const char *name, const char *text)
{
	char path[256];
	FILE *fp;

	snprintf(path, sizeof(path), "%s%s", root, name);
	if (!text) {
		assert(unlink(path) == 0);
		return;
	}
	fp = fopen(path, "w");
	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

static void make_store(void)
{
	assert(mkdtemp(root));
	make_dir("/etc");
	make_dir("/etc/selinux");
	make_dir("/var");
	make_dir("/var/lib");
	make_dir("/var/lib/selinux");
	make_dir(STORE);
	make_dir(STORE "/active");
	/* Keep the host configuration out of the test. */
	write_file("/etc/selinux/semanage.conf", "");
	assert(semanage_set_root(root) == 0);
}

static semanage_handle_t *connect_store(void)
{
	semanage_handle_t *sh = semanage_handle_create();

	assert(sh);
	semanage_msg_set_callback(sh, quiet, NULL);
	semanage_select_store(sh, "test", SEMANAGE_CON_DIRECT);
	assert(semanage_connect(sh) >= 0);
	return sh;
}

/* Exits with the value of the only local boolean. */
static int list_booleans(semanage_handle_t *sh)
{
	semanage_bool_t **records = NULL;
	unsigned int count = 0;

	if (semanage_bool_list_local(sh, &records, &count) < 0)
		return PARSE_ERROR;
	assert(count == 1);
	assert(!strcmp(semanage_bool_get_name(records[0]), "b"));
	return semanage_bool_get_value(records[0]);
}

/* Exits with the number of local users. */
static int list_users(semanage_handle_t *sh)
{
	semanage_user_t **records = NULL;
	unsigned int count = 0;

	if (semanage_user_list_local(sh, &records, &count) < 0)
		return PARSE_ERROR;
	return count;
}

/*
 * Each store file is read in a child: a failed read leaves the read lock
 * of the store held, and a crash is reported as a failed case.
 */
static int in_child(int (*list)(semanage_handle_t *sh), const char *name,
		    const char *text)
{
	int status;
	pid_t pid;

	write_file(name, text);
	fflush(NULL);
	pid = fork();
	assert(pid >= 0);
	if (pid == 0)
		_exit(list(connect_store()));
	assert(waitpid(pid, &status, 0) == pid);
	write_file(name, NULL);
	assert(WIFEXITED(status));
	return WEXITSTATUS(status);
}

static int local_boolean(const char *text)
{
	return in_child(list_booleans, STORE "/active/booleans.local", text);
}

static int local_users(const char *text)
{
	return in_child(list_users, STORE "/active/users.local", text);
}

/* Puts the parser behind the '=' of the only line of text. */
static parse_info_t *parse_value(semanage_handle_t *sh, const char *path,
				 const char *text)
{
	parse_info_t *info;
	char *str = NULL;

	write_file("/line", text);
	assert(parse_init(sh, path, NULL, &info) == STATUS_SUCCESS);
	assert(parse_open(sh, info) == STATUS_SUCCESS);
	assert(parse_skip_space(sh, info) == STATUS_SUCCESS);
	assert(parse_fetch_string(sh, info, &str, '=', 0) == STATUS_SUCCESS);
	assert(!strcmp(str, "b"));
	free(str);
	assert(parse_assert_ch(sh, info, '=') == STATUS_SUCCESS);
	return info;
}

static void optional_tokens(void)
{
	semanage_handle_t *sh = connect_store();
	parse_info_t *info;
	char path[256];

	snprintf(path, sizeof(path), "%s/line", root);

	/* A present token is eaten, an absent one leaves the line alone. */
	info = parse_value(sh, path, "b=true\n");
	assert(parse_optional_str(info, "false") == STATUS_NODATA);
	assert(!strcmp(info->ptr, "true"));
	assert(parse_optional_str(info, "true") == STATUS_SUCCESS);
	assert(*info->ptr == '\0');
	parse_release(info);

	/* At the end of the file there is no line to look for a token in. */
	info = parse_value(sh, path, "b=\n");
	assert(parse_skip_space(sh, info) == STATUS_SUCCESS);
	assert(info->ptr == NULL);
	assert(parse_optional_ch(info, ';') == STATUS_NODATA);
	assert(parse_optional_str(info, "true") == STATUS_NODATA);
	assert(info->ptr == NULL);
	assert(parse_assert_noeof(sh, info) == STATUS_ERR);
	parse_release(info);

	write_file("/line", NULL);
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
}

int main(void)
{
	make_store();

	optional_tokens();

	/* booleans.local: a record that ends after '=' is a parse error. */
	assert(local_boolean("b=true\n") == 1);
	assert(local_boolean("b=FALSE\n") == 0);
	assert(local_boolean("b=1\n") == 1);
	assert(local_boolean("b=\n") == PARSE_ERROR);
	assert(local_boolean("b=") == PARSE_ERROR);
	assert(local_boolean("b =\n\n# no value\n") == PARSE_ERROR);

	/* users.local: so is one that ends after the roles. */
	assert(local_users("user u roles { r };\n") == 1);
	assert(local_users("user u roles { r } level s0 range s0;\n") == 1);
	assert(local_users("user u roles { r }\n") == PARSE_ERROR);
	assert(local_users("user u roles { r }") == PARSE_ERROR);
	assert(local_users("user u roles r\n") == PARSE_ERROR);

	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("Optional tokens at end of file: passed.\n");
	return 0;
}

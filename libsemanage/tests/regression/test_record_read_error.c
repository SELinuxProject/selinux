/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <semanage/semanage.h>
#include "parse_utils.h"

static char root[] = "/tmp/semanage-read-error-XXXXXX";

/* Prefix @path with the temporary root of this test. */
static const char *in_root(const char *path)
{
	static char buf[256];

	assert(snprintf(buf, sizeof(buf), "%s%s", root, path) <
	       (int)sizeof(buf));
	return buf;
}

static void write_file(const char *path, const char *data, size_t len)
{
	FILE *fp = fopen(in_root(path), "w");

	assert(fp);
	assert(fwrite(data, 1, len, fp) == len);
	assert(fclose(fp) == 0);
}

static void install_policy(const char *policy, const char *path)
{
	static char data[65536];
	FILE *fp = fopen(policy, "r");
	size_t len;

	assert(fp);
	len = fread(data, 1, sizeof(data), fp);
	assert(len > 0 && len < sizeof(data));
	assert(fclose(fp) == 0);
	write_file(path, data, len);
}

/* fopen() succeeds on a directory, every read of it fails, also for root. */
static void make_unreadable(const char *path)
{
	assert(unlink(in_root(path)) == 0 || errno == ENOENT);
	assert(mkdir(in_root(path), 0700) == 0);
}

static void make_readable(const char *path, const char *data)
{
	assert(rmdir(in_root(path)) == 0);
	write_file(path, data, strlen(data));
}

static int remove_entry(const char *path, const struct stat *sb, int type,
			struct FTW *ftw)
{
	(void)sb;
	(void)type;
	(void)ftw;
	return remove(path);
}

/* Serves @text; the read at offset @fail_at fails, one time only. */
struct stream {
	const char *text;
	size_t pos;
	size_t fail_at;
};

static ssize_t stream_read(void *cookie, char *buf, size_t size)
{
	struct stream *s = cookie;
	size_t end = strlen(s->text);

	if (s->pos == s->fail_at) {
		s->fail_at = (size_t)-1;
		errno = EIO;
		return -1;
	}
	if (end > s->fail_at)
		end = s->fail_at;
	if (size > end - s->pos)
		size = end - s->pos;
	memcpy(buf, s->text + s->pos, size);
	s->pos += size;
	return size;
}

/* How many lines parse_skip_space() hands out, -1 if it reports an error. */
static int count_lines(semanage_handle_t *sh, const char *text, size_t fail_at)
{
	struct stream s = { text, 0, fail_at };
	cookie_io_functions_t io = { .read = stream_read };
	parse_info_t *info;
	int lines = 0;

	assert(parse_init(sh, "stream", NULL, &info) == 0);
	info->file_stream = fopencookie(&s, "r", io);
	assert(info->file_stream);
	while (lines >= 0) {
		if (parse_skip_space(sh, info) < 0)
			lines = -1;
		else if (!info->ptr)
			break;
		else
			lines++;
		parse_dispose_line(info);
	}
	parse_release(info);
	return lines;
}

static void check_stream(semanage_handle_t *sh)
{
	const char text[] = "# comment\n\nfirst\n  second\n\nthird\n";
	size_t i;

	assert(count_lines(sh, text, (size_t)-1) == 3);
	assert(count_lines(sh, "first\nno newline", (size_t)-1) == 2);
	assert(count_lines(sh, "", (size_t)-1) == 0);

	/* Every offset: ahead of, between, within and behind the lines. */
	for (i = 0; i <= strlen(text); i++)
		assert(count_lines(sh, text, i) == -1);
}

static void check_query(semanage_handle_t *sh)
{
	unsigned int count = 42;
	int fd;

	/* No file at all is a valid, empty database. */
	assert(semanage_iface_count_local(sh, &count) >= 0);
	assert(count == 0);

	make_unreadable("/rw/store/active/ports.local");
	assert(semanage_port_count_local(sh, &count) < 0);

	/* The read lock must be free again after the failed query. */
	fd = open(in_root("/rw/store/semanage.read.LOCK"), O_RDONLY);
	assert(fd >= 0);
	assert(flock(fd, LOCK_EX | LOCK_NB) == 0);
	assert(close(fd) == 0);
}

static void check_modify(semanage_handle_t *sh)
{
	semanage_port_key_t *key;
	unsigned int count = 42;

	assert(semanage_port_key_create(sh, 8080, 8080, SEMANAGE_PROTO_TCP,
					&key) >= 0);
	assert(semanage_port_del_local(sh, key) < 0);
	semanage_port_key_free(key);

	/* Nothing was cached by the failure: the file is read afresh. */
	make_readable("/rw/store/tmp/ports.local",
		      "portcon tcp 8080 first_u:object_r:test_t:s0\n");
	assert(semanage_port_count_local(sh, &count) >= 0);
	assert(count == 1);
}

static int del_user(semanage_handle_t *sh, const char *name)
{
	semanage_user_key_t *key;
	int rc;

	assert(semanage_user_key_create(sh, name, &key) >= 0);
	rc = semanage_user_del_local(sh, key);
	semanage_user_key_free(key);
	return rc;
}

/* Deleting a user needs proof that no login record maps to it. */
static void check_user_del(semanage_handle_t *sh)
{
	make_unreadable("/rw/store/tmp/users_extra");
	make_unreadable("/rw/store/tmp/seusers.local");
	assert(del_user(sh, "first_u") < 0);

	make_readable("/rw/store/tmp/users_extra", "");
	assert(del_user(sh, "first_u") < 0);

	make_readable("/rw/store/tmp/seusers.local",
		      "alice:first_u:s0\nbob:missing_u:s0\n");
	assert(del_user(sh, "first_u") < 0);
	assert(del_user(sh, "second_u") >= 0);
	assert(del_user(sh, "missing_u") >= 0);
}

int main(void)
{
	const char conf[] = "store-root = /rw\n";
	semanage_handle_t *sh;

	assert(mkdtemp(root));
	assert(mkdir(in_root("/etc"), 0700) == 0);
	assert(mkdir(in_root("/etc/selinux"), 0700) == 0);
	write_file("/etc/selinux/semanage.conf", conf, sizeof(conf) - 1);
	assert(semanage_set_root(root) == 0);

	sh = semanage_handle_create();
	assert(sh);
	semanage_msg_set_callback(sh, NULL, NULL);
	semanage_select_store(sh, "store", SEMANAGE_CON_DIRECT);
	semanage_set_create_store(sh, 1);
	assert(semanage_connect(sh) >= 0);
	install_policy("test_user.policy", "/rw/store/active/policy.kern");

	check_stream(sh);
	check_query(sh);

	assert(semanage_begin_transaction(sh) >= 0);
	check_modify(sh);
	check_user_del(sh);

	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	puts("Read errors on record files passed.");
	return 0;
}

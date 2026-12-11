/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <unistd.h>
#include <semanage/semanage.h>

#define STORE "lab"
#define STORE_DIR "/var/lib/selinux/" STORE
#define READ_LOCK STORE_DIR "/semanage.read.LOCK"
#define PORTS_LOCAL STORE_DIR "/active/ports.local"
#define GOOD_PORT "portcon tcp 8080 system_u:object_r:http_port_t:s0\n"
#define BAD_PORT "portcon tcp eighty system_u:object_r:http_port_t:s0\n"

static char root[] = "/tmp/semanage-read-lock-XXXXXX";
static char path[128];

static void quiet(void *arg, semanage_handle_t *sh, const char *fmt, ...)
{
	(void)arg;
	(void)sh;
	(void)fmt;
}

static const char *in_root(const char *name)
{
	int len = snprintf(path, sizeof(path), "%s%s", root, name);
	assert(len > 0 && (size_t)len < sizeof(path));
	return path;
}

static void write_file(const char *name, const char *text)
{
	FILE *fp = fopen(in_root(name), "w");
	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

static int remove_entry(const char *name, const struct stat *sb, int type,
			struct FTW *ftw)
{
	(void)sb;
	(void)type;
	(void)ftw;
	return remove(name);
}

/*
 * flock() locks belong to the open file description, so a second open of
 * the lock file conflicts with a descriptor that the library left locked.
 */
static int read_lock_is_free(void)
{
	int fd = open(in_root(READ_LOCK), O_RDONLY | O_CLOEXEC);
	assert(fd >= 0);
	int rc = flock(fd, LOCK_EX | LOCK_NB);
	assert(rc == 0 || errno == EWOULDBLOCK);
	assert(close(fd) == 0);
	return rc == 0;
}

static semanage_handle_t *create_handle(void)
{
	semanage_handle_t *sh =
		semanage_handle_create_with_path(in_root("/semanage.conf"));
	assert(sh);
	semanage_msg_set_callback(sh, quiet, NULL);
	semanage_select_store(sh, STORE, SEMANAGE_CON_DIRECT);
	semanage_set_create_store(sh, 1);
	return sh;
}

static semanage_handle_t *connect_handle(const char *ports)
{
	semanage_handle_t *sh = create_handle();
	assert(semanage_connect(sh) == 0);
	write_file(PORTS_LOCAL, ports);
	return sh;
}

static void close_handle(semanage_handle_t *sh)
{
	assert(semanage_disconnect(sh) == 0);
	semanage_handle_destroy(sh);
}

static int count_ports(semanage_handle_t *sh)
{
	semanage_port_t **ports = NULL;
	unsigned int count = 0;
	if (semanage_port_list_local(sh, &ports, &count) < 0)
		return -1;
	for (unsigned int i = 0; i < count; i++)
		semanage_port_free(ports[i]);
	free(ports);
	return count;
}

int main(void)
{
	semanage_handle_t *sh;
	unsigned cases = 0;

	assert(mkdtemp(root));
	write_file("/semanage.conf", "");
	semanage_set_root(root);

	/* A handle that was never connected has no lock to release. */
	int stdin_open = fcntl(STDIN_FILENO, F_GETFD) >= 0;
	sh = create_handle();
	assert(count_ports(sh) < 0);
	assert((fcntl(STDIN_FILENO, F_GETFD) >= 0) == stdin_open);
	semanage_handle_destroy(sh);
	cases++;

	/* A query that succeeds releases the read lock. */
	sh = connect_handle(GOOD_PORT);
	assert(count_ports(sh) == 1);
	assert(read_lock_is_free());
	close_handle(sh);
	assert(read_lock_is_free());
	cases++;

	/* So does a query that fails to load its database. */
	sh = connect_handle(BAD_PORT);
	assert(count_ports(sh) < 0);
	assert(read_lock_is_free());
	assert(count_ports(sh) < 0);
	assert(read_lock_is_free());
	close_handle(sh);
	assert(read_lock_is_free());
	cases++;

	/* The closed handle does not block the next reader of the store. */
	sh = connect_handle(GOOD_PORT);
	assert(count_ports(sh) == 1);
	assert(read_lock_is_free());
	close_handle(sh);
	cases++;

	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("Read lock release: %u cases passed.\n", cases);
	return 0;
}

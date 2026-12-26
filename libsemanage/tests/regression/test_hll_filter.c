/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <ftw.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <semanage/semanage.h>

/* Far more than the compiler's stdin and stdout pipes can buffer. */
#define MODULE_SIZE (8 * 1024 * 1024)

static char root[] = "/tmp/semanage-hll-filter-XXXXXX";

/* @path below the test root. */
static const char *in_root(const char *path)
{
	static char buf[PATH_MAX];

	assert(snprintf(buf, sizeof(buf), "%s%s", root, path) <
	       (int)sizeof(buf));
	return buf;
}

static int remove_entry(const char *path,
			__attribute__((unused)) const struct stat *sb,
			__attribute__((unused)) int type,
			__attribute__((unused)) struct FTW *ftw)
{
	return remove(path);
}

int main(void)
{
	static char module[MODULE_SIZE];
	semanage_handle_t *sh;
	semanage_module_key_t *key;
	semanage_module_info_t *modinfo;
	void *cil;
	size_t i, cil_len;
	FILE *fp;
	int rc;

	/* The pattern repeats every 23 bytes, which divides no pipe buffer
	 * size: input that is dropped or sent twice changes the output. */
	for (i = 0; i < MODULE_SIZE; i++)
		module[i] = 'a' + i % 23;

	/* Modules of the language "cat" are compiled by cat(1), which
	 * starts writing its output long before it has read all input. */
	assert(mkdtemp(root));
	assert(mkdir(in_root("/etc"), 0700) == 0);
	assert(mkdir(in_root("/etc/selinux"), 0700) == 0);
	fp = fopen(in_root("/etc/selinux/semanage.conf"), "w");
	assert(fp);
	assert(fputs("compiler-directory = /bin\n", fp) >= 0);
	assert(fputs("bzip-blocksize = 0\n", fp) >= 0);
	assert(fclose(fp) == 0);

	assert(semanage_set_root(root) == 0);
	sh = semanage_handle_create();
	assert(sh);
	/* No warning about the owner of the store when not run as root. */
	semanage_msg_set_callback(sh, NULL, NULL);
	semanage_set_store_root(sh, "/store");
	semanage_select_store(sh, "targeted", SEMANAGE_CON_DIRECT);
	semanage_set_create_store(sh, 1);
	assert(semanage_set_default_priority(sh, 100) == 0);
	assert(semanage_connect(sh) >= 0);
	rc = semanage_module_install(sh, module, MODULE_SIZE, "large", "cat");
	assert(rc == 0);

	assert(semanage_module_key_create(sh, &key) == 0);
	assert(semanage_module_key_set_name(sh, key, "large") == 0);
	assert(semanage_module_key_set_priority(sh, key, 100) == 0);

	/* A deadlock with the compiler is ended by SIGALRM. */
	alarm(30);
	rc = semanage_module_extract(sh, key, 1, &cil, &cil_len, &modinfo);
	alarm(0);
	assert(rc == 0);
	assert(cil_len == MODULE_SIZE);
	assert(memcmp(cil, module, MODULE_SIZE) == 0);

	assert(munmap(cil, cil_len) == 0);
	semanage_module_info_destroy(sh, modinfo);
	free(modinfo);
	semanage_module_key_destroy(sh, key);
	free(key);
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("HLL compiler that writes while reading: passed.\n");
	return 0;
}

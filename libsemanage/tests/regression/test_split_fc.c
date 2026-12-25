/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "handle.h"
#include "semanage_store.h"

/* Regular entries: none of them is selected by genhomedircon. */
static const char *const regular[] = {
	"/srv(/.*)?\tsystem_u:object_r:srv_t:s0\n",
	"/srv/hr/GROUPS(/.*)?\tsystem_u:object_r:secret_t:s0\n",
	"/srv/hr/ROLES(/.*)?\tsystem_u:object_r:secret_t:s0\n",
	"/opt/ROLE\t--\tsystem_u:object_r:secret_t:s0\n",
	"/etc/PAROLE\\.conf\t--\tsystem_u:object_r:etc_t:s0\n",
};

/* Template entries: each is selected by one genhomedircon predicate. */
static const char *const template[] = {
	"HOME_DIR\t-d\tsystem_u:object_r:ROLE_home_dir_t:s0\n",
	"HOME_DIR/ROLES(/.*)?\tsystem_u:object_r:ROLE_home_t:s0\n",
	"HOME_ROOT\t-d\tsystem_u:object_r:home_root_t:s0\n",
	"/tmp/gconfd-USER\t-d\tsystem_u:object_r:ROLE_tmp_t:s0\n",
	"/tmp/orbit-USER\t-d\tsystem_u:object_r:user_tmp_t:s0\n",
	"/run/user/%{USERID}\t-d\tsystem_u:object_r:ROLE_runtime_t:s0\n",
	"/var/mail/%{USERNAME}\t--\tsystem_u:object_r:mail_spool_t:s0\n",
};

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static void check(const char *path, const char *const *lines, size_t count)
{
	char buf[PATH_MAX];
	FILE *fp = fopen(path, "r");
	assert(fp);
	for (size_t i = 0; i < count; i++) {
		if (!fgets(buf, sizeof(buf), fp)) {
			fprintf(stderr, "%s: missing %s", path, lines[i]);
			abort();
		}
		if (strcmp(buf, lines[i])) {
			fprintf(stderr, "%s: expected %sfound %s", path,
				lines[i], buf);
			abort();
		}
	}
	if (fgets(buf, sizeof(buf), fp)) {
		fprintf(stderr, "%s: unexpected %s", path, buf);
		abort();
	}
	assert(fclose(fp) == 0);
}

int main(void)
{
	char root[] = "/tmp/semanage-split-fc-XXXXXX";
	char path[PATH_MAX];
	const char *tmp, *tmpl, *fc, *hd;
	size_t i;

	assert(mkdtemp(root));
	semanage_handle_t *sh = semanage_handle_create();
	assert(sh);
	free(sh->conf->store_path);
	sh->conf->store_path = strdup("store");
	assert(sh->conf->store_path);
	assert(semanage_check_init(sh, root) == 0);

	snprintf(path, sizeof(path), "%s/store", root);
	assert(mkdir(path, S_IRWXU) == 0);
	tmp = semanage_path(SEMANAGE_TMP, SEMANAGE_TOPLEVEL);
	assert(mkdir(tmp, S_IRWXU) == 0);
	tmpl = semanage_path(SEMANAGE_TMP, SEMANAGE_FC_TMPL);
	fc = semanage_path(SEMANAGE_TMP, SEMANAGE_STORE_FC);
	hd = semanage_path(SEMANAGE_TMP, SEMANAGE_HOMEDIR_TMPL);

	/* Interleave both kinds as the file contexts of modules would be. */
	FILE *fp = fopen(tmpl, "w");
	assert(fp);
	for (i = 0; i < COUNT(regular) || i < COUNT(template); i++) {
		if (i < COUNT(regular))
			assert(fputs(regular[i], fp) >= 0);
		if (i < COUNT(template))
			assert(fputs(template[i], fp) >= 0);
	}
	assert(fclose(fp) == 0);

	assert(semanage_split_fc(sh) == 0);

	/* Every regular entry is installed, every template one diverted. */
	check(fc, regular, COUNT(regular));
	check(hd, template, COUNT(template));

	assert(unlink(tmpl) == 0);
	assert(unlink(fc) == 0);
	assert(unlink(hd) == 0);
	assert(rmdir(tmp) == 0);
	assert(rmdir(path) == 0);
	assert(rmdir(root) == 0);
	semanage_handle_destroy(sh);
	printf("File context split: %zu cases passed.\n",
	       COUNT(regular) + COUNT(template));
	return 0;
}

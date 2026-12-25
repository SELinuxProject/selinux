/*
 * restorecond keeps one label handle for as long as it runs. Check that
 * restore_refresh() makes that handle follow the file contexts, so that a
 * file context changed after the start is the one files are labeled by.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "../restore.h"
#include "../restorecond.h"

/* Referenced by restore.c; report errors on stderr instead of syslog. */
int run_as_user = 1;

/* Replace a file the way libsemanage installs the file contexts. */
static void put(const char *path, const char *text)
{
	char tmp[PATH_MAX];
	FILE *fp;

	snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	fp = fopen(tmp, "w");
	assert(fp && fputs(text, fp) >= 0 && fclose(fp) == 0);
	assert(rename(tmp, path) == 0);
}

static void check(const struct restore_opts *opts, const char *type)
{
	const char *path = "/root/shadow.bak";
	char *context = NULL;

	assert(selabel_lookup_raw(opts->hnd, &context, path, S_IFREG) == 0);
	assert(strstr(context, type));
	freecon(context);
}

int main(void)
{
	char dir[] = "/tmp/restorecond-refresh-XXXXXX";
	char fc[PATH_MAX], local[PATH_MAX];
	struct restore_opts opts;
	struct selabel_handle *hnd;

	assert(mkdtemp(dir));
	snprintf(fc, sizeof(fc), "%s/file_contexts", dir);
	snprintf(local, sizeof(local), "%s/file_contexts.local", dir);

	put(fc, "/root(/.*)? system_u:object_r:admin_home_t:s0\n");
	memset(&opts, 0, sizeof(opts));
	opts.selabel_opt_path = fc;
	restore_init(&opts);
	check(&opts, ":admin_home_t:");

	/* Nothing has changed: the handle is kept. */
	hnd = opts.hnd;
	restore_refresh(&opts);
	assert(opts.hnd == hnd);

	/* A local file context is added (semanage fcontext -a). */
	put(local, "/root/shadow\\.bak system_u:object_r:shadow_t:s0\n");
	restore_refresh(&opts);
	check(&opts, ":shadow_t:");

	/* The file contexts of the policy are replaced (semodule -i). */
	put(fc, "/root(/.*)? system_u:object_r:user_home_dir_t:s0\n");
	assert(unlink(local) == 0);
	restore_refresh(&opts);
	check(&opts, ":user_home_dir_t:");

	/* They cannot be opened: the handle in use is kept... */
	hnd = opts.hnd;
	assert(unlink(fc) == 0);
	restore_refresh(&opts);
	assert(opts.hnd == hnd);
	check(&opts, ":user_home_dir_t:");

	/* ...until they can be opened again. */
	put(fc, "/root(/.*)? system_u:object_r:admin_home_t:s0\n");
	restore_refresh(&opts);
	check(&opts, ":admin_home_t:");

	selinux_restorecon_set_sehandle(NULL);
	assert(unlink(fc) == 0);
	assert(rmdir(dir) == 0);
	printf("restore_refresh: file context changes are followed\n");
	return 0;
}

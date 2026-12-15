/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/label.h>
#include <selinux/selinux.h>

/*
 * When the newer of a file_contexts file and its .bin cannot be processed,
 * the other one is used instead.  None of the entries of the rejected file
 * may be left in the handle then.
 */

#define GENERIC "system_u:object_r:default_t:s0"
#define REJECTED "system_u:object_r:shadow_t:s0"

static const char *compiler;

static int validate(char **context)
{
	(void)context;
	return 0;
}

static int __attribute__((format(printf, 2, 3)))
log_callback(int type, const char *fmt, ...)
{
	(void)type;
	(void)fmt;
	return 0;
}

static void put(const char *path, const char *text)
{
	FILE *fp = fopen(path, "we");

	assert(fp && fputs(text, fp) >= 0 && fclose(fp) == 0);
}

static void compile(const char *path)
{
	pid_t pid = fork();
	int status;

	assert(pid >= 0);
	if (!pid) {
		execl(compiler, compiler, path, (char *)NULL);
		_exit(127);
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void check_lookup(struct selabel_handle *handle, const char *path,
			 const char *expected)
{
	char *context = NULL;

	assert(selabel_lookup_raw(handle, &context, path, S_IFREG) == 0);
	assert(!strcmp(context, expected));
	freecon(context);
}

/*
 * local: the rejected file is the .local file instead of the main one.
 * marker: the entry of the rejected file only, a literal or a regex.
 */
static void run_case(bool local, const char *marker, bool validating)
{
	char dir[] = "/tmp/label-fallback-XXXXXX";
	char fc[64], file[80], bin[96], text[512];
	const struct timespec newer[] = { { 2000000000, 0 },
					  { 2000000000, 0 } };
	const struct selinux_opt opts[] = {
		{ SELABEL_OPT_PATH, fc },
		{ SELABEL_OPT_VALIDATE, validating ? "1" : NULL },
		{ SELABEL_OPT_DIGEST, "1" },
	};
	struct selabel_handle *handle;
	unsigned char *digest;
	char **files;
	size_t digest_len, files_num;

	assert(mkdtemp(dir));
	assert(snprintf(fc, sizeof(fc), "%s/fc", dir) > 0);
	assert(snprintf(file, sizeof(file), "%s%s", fc, local ? ".local" : "") >
	       0);
	assert(snprintf(bin, sizeof(bin), "%s.bin", file) > 0);

	put(fc, "/.*\t" GENERIC "\n");
	put(file, "/.*\t" GENERIC "\n/sub/kept\t" GENERIC "\n");
	compile(file);

	/* Newer, with entries of its own before a line that is malformed. */
	assert(snprintf(text, sizeof(text),
			"/.*\t" GENERIC "\n%s\t" REJECTED "\n/malformed\n",
			marker) > 0);
	put(file, text);
	assert(utimensat(AT_FDCWD, file, newer, 0) == 0);

	handle = selabel_open(SELABEL_CTX_FILE, opts, 3);
	assert(handle);
	check_lookup(handle, "/marker", GENERIC);
	check_lookup(handle, "/sub/marker", GENERIC);
	check_lookup(handle, "/sub/kept", GENERIC);
	assert(selabel_digest(handle, &digest, &digest_len, &files,
			      &files_num) == 0);
	assert(files_num == (local ? 2 : 1));
	assert(!strcmp(files[files_num - 1], bin));
	selabel_close(handle);

	/* Without the .bin there is nothing to fall back to. */
	assert(unlink(bin) == 0);
	errno = 0;
	assert(!selabel_open(SELABEL_CTX_FILE, opts, 3));
	assert(errno == EINVAL);

	assert(unlink(file) == 0);
	assert(!local || unlink(fc) == 0);
	assert(rmdir(dir) == 0);
}

int main(int argc, char **argv)
{
	static const char *const markers[] = { "/marker", "/marker.*",
					       "/sub/marker", "/sub/marker.*" };
	unsigned int cases = 0;

	assert(argc == 2);
	compiler = argv[1];
	selinux_set_callback(SELINUX_CB_LOG, (union selinux_callback){
						     .func_log = log_callback,
					     });
	selinux_set_callback(SELINUX_CB_VALIDATE,
			     (union selinux_callback){
				     .func_validate = validate,
			     });

	for (unsigned int local = 0; local < 2; local++) {
		for (unsigned int i = 0;
		     i < sizeof(markers) / sizeof(markers[0]); i++) {
			run_case(local, markers[i], false);
			run_case(local, markers[i], true);
			cases += 2;
		}
	}
	printf("Label file fallback: %u cases passed.\n", cases);
	return 0;
}

/*
 * With -V, matchpathcon has to judge a label by the file contexts that -f and
 * -p select, the same ones it quotes after "should be", not the installed ones.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <sys/wait.h>

int matchpathcon_main(int argc, char **argv);
#define main matchpathcon_main
#include "../utils/matchpathcon.c"
#undef main

#define DRAFT "system_u:object_r:draft_t:s0"
#define INSTALLED "system_u:object_r:installed_t:s0"

static char arg0[] = "matchpathcon", opt_P[] = "-P", opt_f[] = "-f",
	    opt_p[] = "-p", opt_V[] = "-NV", opt_Vq[] = "-Vq";
static unsigned cases;

ssize_t __wrap_lgetxattr(const char *path, const char *name, void *value,
			 size_t size);
int __wrap_security_canonicalize_context_raw(const char *con, char **canoncon);

/* A file called "draft" carries the draft label, any other the installed. */
ssize_t __wrap_lgetxattr(const char *path, const char *name, void *value,
			 size_t size)
{
	const char *base = strrchr(path, '/');
	const char *con = strcmp(base, "/draft") ? INSTALLED : DRAFT;

	assert(!strcmp(name, "security.selinux") && size > strlen(con));
	strcpy(value, con);
	return strlen(con) + 1;
}

/* No policy knows these contexts, so do not ask the kernel about them. */
int __wrap_security_canonicalize_context_raw(const char *con, char **canoncon)
{
	*canoncon = strdup(con);
	return *canoncon ? 0 : -1;
}

static void put(const char *path, const char *text)
{
	FILE *fp = fopen(path, "we");

	assert(fp);
	assert(fputs(text, fp) >= 0 && fclose(fp) == 0);
}

/* Run in a child: the handle inside the library outlives a call of main. */
static void check(char **argv, int expected_status, const char *expected)
{
	char out[4 * PATH_MAX];
	size_t len = 0;
	ssize_t n;
	int argc, fds[2], status;
	pid_t pid;

	for (argc = 0; argv[argc]; argc++) {
	}
	assert(pipe(fds) == 0);
	pid = fork();
	assert(pid >= 0);
	if (!pid) {
		assert(dup2(fds[1], STDOUT_FILENO) == STDOUT_FILENO);
		exit(matchpathcon_main(argc, argv));
	}
	close(fds[1]);
	while ((n = read(fds[0], out + len, sizeof(out) - 1 - len)) > 0)
		len += n;
	assert(n == 0);
	out[len] = '\0';
	close(fds[0]);
	assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
	if (WEXITSTATUS(status) != expected_status || strcmp(out, expected)) {
		fprintf(stderr, "case %u: status %d, output:\n%s", cases + 1,
			WEXITSTATUS(status), out);
		abort();
	}
	cases++;
}

int main(void)
{
	char template[] = "/tmp/selinux-matchpathcon-verify-XXXXXX";
	char other[] = "/selinux-matchpathcon-other", rules[PATH_MAX];
	char *tmp, *contexts, *files, *installed_fc, *draft_fc, *draft;
	char *installed, *top, *expected;

	assert(mkdtemp(template));
	/* The verdict is looked up under the path with symlinks resolved. */
	tmp = realpath(template, NULL);
	assert(tmp);
	top = strndup(tmp, strchr(tmp + 1, '/') - tmp);
	assert(top);
	assert(asprintf(&contexts, "%s/contexts", tmp) > 0);
	assert(asprintf(&files, "%s/files", contexts) > 0);
	assert(asprintf(&installed_fc, "%s/file_contexts", files) > 0);
	assert(asprintf(&draft_fc, "%s/draft_file_contexts", tmp) > 0);
	assert(asprintf(&draft, "%s/draft", tmp) > 0);
	assert(asprintf(&installed, "%s/installed", tmp) > 0);
	assert(mkdir(contexts, 0700) == 0 && mkdir(files, 0700) == 0);
	snprintf(rules, sizeof(rules), "%s/.*\t" INSTALLED "\n", top);
	put(installed_fc, rules);
	snprintf(rules, sizeof(rules), "%s/.*\t" DRAFT "\n", top);
	put(draft_fc, rules);
	put(draft, "");
	put(installed, "");

	/* no -f: the file contexts of the policy root give the verdict */
	assert(asprintf(&expected,
			"%s has context " DRAFT ", should be " INSTALLED "\n"
			"%s verified.\n",
			draft, installed) > 0);
	check((char *[]){ arg0, opt_P, tmp, opt_V, draft, installed, NULL }, 1,
	      expected);
	free(expected);

	/* -f: the named file gives the verdict, wherever the option stands */
	assert(asprintf(&expected,
			"%s verified.\n"
			"%s has context " INSTALLED ", should be " DRAFT "\n",
			draft, installed) > 0);
	check((char *[]){ arg0, opt_P, tmp, opt_f, draft_fc, opt_V, draft,
			  installed, NULL },
	      1, expected);
	check((char *[]){ arg0, opt_V, opt_f, draft_fc, opt_P, tmp, draft,
			  installed, NULL },
	      1, expected);
	check((char *[]){ arg0, opt_P, tmp, opt_f, draft_fc, opt_p, top, opt_V,
			  draft, installed, NULL },
	      1, expected);
	check((char *[]){ arg0, opt_P, tmp, opt_f, draft_fc, opt_Vq, draft,
			  NULL },
	      0, "");
	check((char *[]){ arg0, opt_P, tmp, opt_f, draft_fc, opt_Vq, installed,
			  NULL },
	      1, "");

	/* -p: an entry that lies outside the prefix gives no verdict either */
	check((char *[]){ arg0, opt_P, tmp, opt_p, top, opt_Vq, installed,
			  NULL },
	      0, "");
	check((char *[]){ arg0, opt_P, tmp, opt_p, other, opt_Vq, installed,
			  NULL },
	      1, "");

	/* -f: the policy root does not have to hold file contexts at all */
	assert(unlink(installed_fc) == 0);
	check((char *[]){ arg0, opt_P, tmp, opt_f, draft_fc, opt_V, draft,
			  installed, NULL },
	      1, expected);
	free(expected);

	assert(unlink(draft_fc) == 0 && unlink(draft) == 0 &&
	       unlink(installed) == 0);
	assert(rmdir(files) == 0 && rmdir(contexts) == 0 && rmdir(tmp) == 0);
	free(installed);
	free(draft);
	free(draft_fc);
	free(installed_fc);
	free(files);
	free(contexts);
	free(top);
	free(tmp);
	printf("matchpathcon -V: %u cases passed\n", cases);
	return 0;
}

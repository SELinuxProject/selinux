#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <selinux/get_context_list.h>
#include <selinux/selinux.h>

int __wrap_is_selinux_mls_enabled(void);
int __wrap_security_check_context(const char *con);

static char answers[] = "/tmp/selinux-manual-context-XXXXXX";
static char checked[512];
static unsigned int checks, cases;

int __wrap_is_selinux_mls_enabled(void)
{
	return 1;
}

/* Every context is valid: a level that was cut short is not refused here. */
int __wrap_security_check_context(const char *con)
{
	checks++;
	assert(strlen(con) < sizeof(checked));
	strcpy(checked, con);
	return 0;
}

/*
 * Answer the prompts of manual_user_enter_context() with the given lines and
 * compare the context it returns. An answer may hold several lines, for the
 * prompts that are repeated.
 */
static void run_case(const char *role, const char *type, const char *level,
		     const char *expected)
{
	FILE *fp = fopen(answers, "w");
	char *con = NULL;
	char line[16];

	assert(fp);
	assert(fprintf(fp, "y\n%s\n%s\n%s\nnext\n", role, type, level) > 0);
	assert(fclose(fp) == 0);
	assert(freopen(answers, "r", stdin));

	checks = 0;
	assert(manual_user_enter_context("staff_u", &con) == 0);
	assert(checks == 1);
	assert(!strcmp(con, checked));
	assert(!strcmp(con, expected));
	freecon(con);

	/* All of the answers were read, and nothing after them. */
	assert(fgets(line, sizeof(line), stdin));
	assert(!strcmp(line, "next\n"));
	cases++;
}

int main(void)
{
	char level[128] = "s2", fits[128], toolong[128], name[256];
	char answer[512], expected[512];
	int fd, out, devnull;
	size_t len;

	fd = mkstemp(answers);
	assert(fd >= 0);
	assert(close(fd) == 0);

	/* The prompts are of no interest. */
	assert(fflush(stdout) == 0);
	out = dup(STDOUT_FILENO);
	devnull = open("/dev/null", O_WRONLY);
	assert(out >= 0 && devnull >= 0);
	assert(dup2(devnull, STDOUT_FILENO) == STDOUT_FILENO);

	/* 30 categories, 119 characters: s2:c4,c6,...,c60,c62 */
	for (int cat = 4; cat < 64; cat += 2) {
		len = strlen(level);
		assert(snprintf(level + len, sizeof(level) - len, "%cc%d",
				cat == 4 ? ':' : ',', cat) > 0);
	}
	assert(strlen(level) == 119);

	/* A level that fits is returned as entered. */
	run_case("staff_r", "staff_t", "s2:c4,c6,c8,c54,c56",
		 "staff_u:staff_r:staff_t:s2:c4,c6,c8,c54,c56");

	/*
	 * A level that does not fit in the 100 bytes for it is not returned
	 * without its last categories: it is asked for again.
	 */
	assert(snprintf(answer, sizeof(answer), "%s\ns2:c4.c62", level) > 0);
	run_case("staff_r", "staff_t", answer,
		 "staff_u:staff_r:staff_t:s2:c4.c62");

	/* 99 characters (s2:c4,...,c52) are the most that fit. */
	assert(snprintf(fits, sizeof(fits), "%.99s", level) == 99);
	assert(snprintf(expected, sizeof(expected),
			"staff_u:staff_r:staff_t:%s", fits) > 0);
	run_case("staff_r", "staff_t", fits, expected);

	/* One more (s2:c4,...,c520) is not taken for s2:c4,...,c52. */
	assert(snprintf(toolong, sizeof(toolong), "%s0", fits) == 100);
	assert(snprintf(answer, sizeof(answer), "%s\ns0", toolong) > 0);
	run_case("staff_r", "staff_t", answer, "staff_u:staff_r:staff_t:s0");

	/* Neither is any later part of a long line taken for an answer. */
	assert(snprintf(answer, sizeof(answer), "%s,%s,%s\ns0", level, level,
			level) > 0);
	run_case("staff_r", "staff_t", answer, "staff_u:staff_r:staff_t:s0");

	/* The same holds for the role and for the type. */
	memset(name, 'a', sizeof(name) - 1);
	name[sizeof(name) - 1] = '\0';
	assert(snprintf(answer, sizeof(answer), "%s\nstaff_r", name) > 0);
	run_case(answer, "staff_t", "s0", "staff_u:staff_r:staff_t:s0");
	assert(snprintf(answer, sizeof(answer), "%s\nstaff_t", name) > 0);
	run_case("staff_r", answer, "s0", "staff_u:staff_r:staff_t:s0");

	assert(fflush(stdout) == 0);
	assert(dup2(out, STDOUT_FILENO) == STDOUT_FILENO);
	assert(close(out) == 0 && close(devnull) == 0);
	assert(unlink(answers) == 0);
	printf("PASS %u manual-context cases\n", cases);
	return 0;
}

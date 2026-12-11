#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <selinux/selinux.h>

#include "mcscolor.h"

#define DAEMON_PREFIX "system_u:system_r:setrans_t:"
#define CONTEXT_CLASS 1
#define CONTAINS_PERM 1
/* libselinux formats the query for the kernel into one page */
#define QUERY_LIMIT 4096

/* raw_color() results: the red rule for all components, and no rule at all */
#define RED "#ffffff #ff0000 #ffffff #ff0000 #ffffff #ff0000 #ffffff #ff0000 "
#define NONE "#000000 #ffffff #000000 #ffffff #000000 #ffffff #000000 #ffffff "

int __wrap_getcon(char **con);
const char *__wrap_selinux_colors_path(void);
int __wrap_selinux_policy_open(const char *path, int flags);
security_class_t __wrap_string_to_security_class(const char *name);
access_vector_t __wrap_string_to_av_perm(security_class_t tclass,
					 const char *name);
int __wrap_security_compute_av_raw(const char *scon, const char *tcon,
				   security_class_t tclass,
				   access_vector_t requested,
				   struct av_decision *avd);

static char colors_path[] = "/tmp/mcstrans-secolor-XXXXXX";
static unsigned int queries, overflows, invalid;

int __wrap_getcon(char **con)
{
	*con = strdup(DAEMON_PREFIX "s0-s15:c0.c1023");
	return *con ? 0 : -1;
}

const char *__wrap_selinux_colors_path(void)
{
	return colors_path;
}

int __wrap_selinux_policy_open(const char *path, int flags)
{
	return open(path, flags | O_CLOEXEC);
}

security_class_t __wrap_string_to_security_class(const char *name)
{
	assert(!strcmp(name, "context"));
	return CONTEXT_CLASS;
}

access_vector_t __wrap_string_to_av_perm(security_class_t tclass,
					 const char *name)
{
	assert(tclass == CONTEXT_CLASS);
	assert(!strcmp(name, "contains"));
	return CONTAINS_PERM;
}

/*
 * Stands in for the kernel: s99 is not part of the policy, and any other
 * range contains every label of its own sensitivity.
 */
int __wrap_security_compute_av_raw(const char *scon, const char *tcon,
				   security_class_t tclass,
				   access_vector_t requested,
				   struct av_decision *avd)
{
	size_t prefix = strlen(DAEMON_PREFIX);
	int len;

	assert(!strncmp(scon, DAEMON_PREFIX, prefix));
	assert(!strncmp(tcon, DAEMON_PREFIX, prefix));
	assert(tclass == CONTEXT_CLASS);
	assert(requested == CONTAINS_PERM);
	queries++;

	len = snprintf(NULL, 0, "%s %s %hu %x", scon, tcon, tclass, requested);
	if (len >= QUERY_LIMIT) {
		overflows++;
		errno = EOVERFLOW;
		return -1;
	}
	scon += prefix;
	tcon += prefix;
	if (!strncmp(scon, "s99", 3) || !strncmp(tcon, "s99", 3)) {
		invalid++;
		errno = EINVAL;
		return -1;
	}

	memset(avd, 0, sizeof(*avd));
	if (!strncmp(scon, tcon, strcspn(tcon, ":-")))
		avd->allowed = requested;
	return 0;
}

/* Returns "<prefix>c0,c2,...,c<last>". */
static char *even_categories(const char *prefix, unsigned int last)
{
	size_t len, size = strlen(prefix) + (last / 2 + 1) * 6 + 1;
	char *str = malloc(size);
	const char *sep;
	unsigned int i;

	assert(str);
	len = snprintf(str, size, "%s", prefix);
	for (i = 0; i <= last; i += 2) {
		sep = i ? "," : "";
		len += snprintf(str + len, size - len, "%sc%u", sep, i);
	}
	assert(len < size);
	return str;
}

static void write_colors(const char *long_range)
{
	int fd = mkstemp(colors_path);
	FILE *fp;

	assert(fd >= 0);
	fp = fdopen(fd, "w");
	assert(fp);
	fprintf(fp, "color white = #ffffff\n");
	fprintf(fp, "color green = #00ff00\n");
	fprintf(fp, "color red = #ff0000\n");
	fprintf(fp, "color blue = #0000ff\n");
	fprintf(fp, "range s99 = white green\n");
	fprintf(fp, "range %s = white red\n", long_range);
	fprintf(fp, "range s5-s5:c0.c1023 = white blue\n");
	assert(fclose(fp) == 0);
}

static void check_color(const char *range, const char *expected)
{
	char *raw, *color = NULL;
	int rc;

	rc = asprintf(&raw, "user_u:object_r:user_tmp_t:%s", range);
	assert(rc > 0);

	queries = overflows = invalid = 0;
	rc = raw_color(raw, &color);
	if (expected) {
		assert(rc == 0);
		assert(color);
		assert(!strcmp(color, expected));
	} else {
		assert(rc == -1);
		assert(!color);
	}
	free(color);
	free(raw);
}

int main(void)
{
	char *long_range = even_categories("s5-s5:", 1022);
	char *fits = even_categories("s5:", 398);
	char *too_long = even_categories("s5:", 1022);

	write_colors(long_range);
	assert(init_colors() == 0);

	/* The s99 rule is skipped and the first rule that matches is used. */
	check_color(fits, RED);
	assert(queries == 2 && invalid == 1 && overflows == 0);

	/* No rule matches: there is no range color. */
	check_color("s3", NONE);
	assert(queries == 3 && invalid == 1 && overflows == 0);
	check_color("s99", NONE);
	assert(queries == 3 && invalid == 3 && overflows == 0);

	/*
	 * The label is valid, but cannot be checked against the rule with
	 * the long range. The color of the next rule must not be returned.
	 */
	check_color(too_long, NULL);
	assert(queries == 2 && invalid == 1 && overflows == 1);

	/* The failure is not sticky. */
	check_color(fits, RED);

	finish_context_colors();
	assert(unlink(colors_path) == 0);
	free(too_long);
	free(fits);
	free(long_range);
	printf("PASS color range error cases\n");
	return 0;
}

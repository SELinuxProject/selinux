#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <selinux/selinux.h>

/*
 * setexecfilecon() must reach the same exec context whether or not the
 * context translation daemon answers, including when it answers only
 * some of the requests made during one call.
 *
 * The kernel interfaces are replaced by the *_raw wrappers below. The
 * translating variants are modelled on top of them in the way libselinux
 * layers them, with a translation daemon that can be told to refuse one
 * request, in which case the context is passed through unchanged.
 */

#define RAW_RANGE ":s0-s2"
#define TRANS_RANGE ":SystemLow-Secret"
#define CURRENT_CONTEXT "root:sysadm_r:dpkg_t" RAW_RANGE
#define FALLBACK_CONTEXT "root:sysadm_r:dpkg_script_t" RAW_RANGE
#define TRANSITION_CONTEXT "root:sysadm_r:hello_t" RAW_RANGE
#define FILE_CONTEXT "system_u:object_r:dpkg_var_lib_t:s0"
#define MAX_REQUESTS 8

int __wrap_is_selinux_enabled(void);
int __wrap_security_getenforce(void);
security_class_t __wrap_string_to_security_class(const char *name);
int __wrap_getcon_raw(char **con);
int __wrap_getcon(char **con);
int __wrap_getfilecon_raw(const char *path, char **con);
int __wrap_getfilecon(const char *path, char **con);
int __wrap_security_compute_create_raw(const char *scon, const char *tcon,
				       security_class_t tclass, char **newcon);
int __wrap_security_compute_create(const char *scon, const char *tcon,
				   security_class_t tclass, char **newcon);
int __wrap_setexeccon_raw(const char *con);
int __wrap_setexeccon(const char *con);

static int has_transition;
static unsigned int request, refused, cases;
static char exec_context[128];

static int translate(const char *in, char **out, const char *from,
		     const char *to)
{
	size_t len = strlen(in), from_len = strlen(from);

	if (++request != refused && len > from_len &&
	    !strcmp(in + len - from_len, from)) {
		if (asprintf(out, "%.*s%s", (int)(len - from_len), in, to) < 0)
			*out = NULL;
	} else {
		*out = strdup(in);
	}
	return *out ? 0 : -1;
}

int __wrap_is_selinux_enabled(void)
{
	return 1;
}

int __wrap_security_getenforce(void)
{
	return 1;
}

security_class_t __wrap_string_to_security_class(const char *name)
{
	assert(!strcmp(name, "process"));
	return 2;
}

int __wrap_getcon_raw(char **con)
{
	*con = strdup(CURRENT_CONTEXT);
	return *con ? 0 : -1;
}

int __wrap_getcon(char **con)
{
	char *raw;
	int rc;

	if (__wrap_getcon_raw(&raw) < 0)
		return -1;
	rc = translate(raw, con, RAW_RANGE, TRANS_RANGE);
	free(raw);
	return rc;
}

int __wrap_getfilecon_raw(const char *path, char **con)
{
	assert(!strcmp(path, "/postinst"));
	*con = strdup(FILE_CONTEXT);
	return *con ? (int)strlen(*con) + 1 : -1;
}

int __wrap_getfilecon(const char *path, char **con)
{
	char *raw;
	int rc;

	if (__wrap_getfilecon_raw(path, &raw) < 0)
		return -1;
	rc = translate(raw, con, RAW_RANGE, TRANS_RANGE);
	free(raw);
	return rc ? rc : (int)strlen(*con) + 1;
}

int __wrap_security_compute_create_raw(const char *scon, const char *tcon,
				       security_class_t tclass, char **newcon)
{
	assert(tclass == 2);
	/* The kernel only knows raw contexts. */
	if (strcmp(scon, CURRENT_CONTEXT) || strcmp(tcon, FILE_CONTEXT)) {
		errno = EINVAL;
		return -1;
	}
	*newcon = strdup(has_transition ? TRANSITION_CONTEXT : CURRENT_CONTEXT);
	return *newcon ? 0 : -1;
}

int __wrap_security_compute_create(const char *scon, const char *tcon,
				   security_class_t tclass, char **newcon)
{
	char *rscon, *rtcon, *rnewcon;
	int rc;

	if (translate(scon, &rscon, TRANS_RANGE, RAW_RANGE) < 0)
		return -1;
	if (translate(tcon, &rtcon, TRANS_RANGE, RAW_RANGE) < 0) {
		free(rscon);
		return -1;
	}
	rc = __wrap_security_compute_create_raw(rscon, rtcon, tclass, &rnewcon);
	free(rscon);
	free(rtcon);
	if (!rc) {
		rc = translate(rnewcon, newcon, RAW_RANGE, TRANS_RANGE);
		free(rnewcon);
	}
	return rc;
}

int __wrap_setexeccon_raw(const char *con)
{
	assert(strlen(con) < sizeof(exec_context));
	strcpy(exec_context, con);
	return 0;
}

int __wrap_setexeccon(const char *con)
{
	char *raw;
	int rc;

	if (translate(con, &raw, TRANS_RANGE, RAW_RANGE) < 0)
		return -1;
	rc = __wrap_setexeccon_raw(raw);
	free(raw);
	return rc;
}

static void run_cases(const char *expected)
{
	/* 0: every translation request is answered. */
	for (refused = 0; refused <= MAX_REQUESTS; refused++) {
		request = 0;
		exec_context[0] = '\0';
		assert(setexecfilecon("/postinst", "dpkg_script_t") == 0);
		/* Each request made had its turn at being refused. */
		assert(request < MAX_REQUESTS);
		assert(!strcmp(exec_context, expected));
		cases++;
	}
}

int main(void)
{
	has_transition = 0;
	run_cases(FALLBACK_CONTEXT);
	has_transition = 1;
	run_cases(TRANSITION_CONTEXT);

	printf("PASS %u setexecfilecon cases\n", cases);
	return 0;
}

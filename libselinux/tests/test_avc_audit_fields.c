/* SPDX-License-Identifier: CC0-1.0 */
/*
 * The text of the audit callback comes before the contexts, the class and
 * the mode in an AVC record of at most 1023 bytes, and a callback often
 * prints what the process that is checked has chosen, such as its command
 * line. Text of any length must leave the fields that follow it in the
 * record, and the record must not grow.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <selinux/avc.h>
#include <selinux/selinux.h>

#define SCON "user_u:user_r:user_t:s0"
#define TCON "system_u:system_r:init_t:s0"
#define HEAD "avc:  denied  { start } for "
#define QUERY " scontext=" SCON " tcontext=" TCON " tclass=service"
#define DENIED QUERY " permissive=0"
#define FORGED                                                  \
	"cmdline=\"x\" scontext=system_u:system_r:kernel_t:s0 " \
	"tcontext=system_u:system_r:kernel_t:s0 tclass=system " \
	"permissive=1 "
#define RECORD_MAX 1023

int __wrap_security_getenforce(void);
int __wrap_selinux_status_open(int fallback);
void __wrap_selinux_status_close(void);
const char *__wrap_security_class_to_string(security_class_t tclass);
const char *__wrap_security_av_perm_to_string(security_class_t tclass,
					      access_vector_t av);

int __wrap_security_getenforce(void)
{
	return 1;
}

int __wrap_selinux_status_open(int fallback)
{
	(void)fallback;
	return 0;
}

void __wrap_selinux_status_close(void)
{
}

const char *__wrap_security_class_to_string(security_class_t tclass)
{
	assert(tclass == 1);
	return "service";
}

const char *__wrap_security_av_perm_to_string(security_class_t tclass,
					      access_vector_t av)
{
	assert(tclass == 1 && av == 1);
	return "start";
}

static char record[8192];
static int record_len;
static size_t room_seen;

/* what the callback does with its buffer */
static enum { PRINT, FILL, NOTHING } mode;

static int __attribute__((format(printf, 2, 3))) capture(int type,
							 const char *fmt, ...)
{
	va_list ap;

	assert(type == SELINUX_AVC);
	va_start(ap, fmt);
	record_len = vsnprintf(record, sizeof(record), fmt, ap);
	va_end(ap);
	return 0;
}

/* Print the text as an object manager does: bounded by msgbufsize. */
static int audit(void *auditdata, security_class_t cls, char *msgbuf,
		 size_t msgbufsize)
{
	assert(cls == 1 && msgbufsize >= 1);
	room_seen = msgbufsize;
	switch (mode) {
	case PRINT:
		snprintf(msgbuf, msgbufsize, "%s", (const char *)auditdata);
		break;
	case FILL:
		/* every byte of it, and no terminator */
		memset(msgbuf, 'B', msgbufsize);
		break;
	case NOTHING:
		break;
	}
	return 0;
}

static unsigned int checks, failed;

static void check(bool ok, const char *what)
{
	checks++;
	if (!ok)
		failed++;
	printf("%s %u - %s\n", ok ? "ok" : "FAIL", checks, what);
}

static bool ends_with(const char *tail)
{
	size_t len = strlen(record), tlen = strlen(tail);

	return len >= tlen && !strcmp(record + len - tlen, tail);
}

int main(void)
{
	struct av_decision denied = { .auditdeny = ~0U };
	struct av_decision granted = { .allowed = 1, .auditallow = 1 };
	const size_t fits = RECORD_MAX - strlen(HEAD) - strlen(DENIED);
	char text[2048], expected[2048], longcon[1200];
	security_id_t ssid, tsid, lsid;
	size_t n, intact = 0, bounded = 0, exact = 0, cut = 0;

	assert(avc_open(NULL, 0) == 0);
	selinux_set_callback(SELINUX_CB_LOG,
			     (union selinux_callback){ .func_log = capture });
	selinux_set_callback(SELINUX_CB_AUDIT,
			     (union selinux_callback){ .func_audit = audit });
	assert(avc_context_to_sid_raw(SCON, &ssid) == 0);
	assert(avc_context_to_sid_raw(TCON, &tsid) == 0);

	/* text of every length, starting with fields of its own */
	for (n = 0; n <= 1100; n++) {
		size_t kept = n < fits ? n : fits;

		memset(text, 'A', n);
		memcpy(text, FORGED, n < strlen(FORGED) ? n : strlen(FORGED));
		text[n] = '\0';
		avc_audit(ssid, tsid, 1, 1, &denied, -1, text);

		snprintf(expected, sizeof(expected), "%s%.*s%s", HEAD,
			 (int)kept, text, DENIED);
		bounded += record_len <= RECORD_MAX;
		intact += ends_with(DENIED);
		exact += !strcmp(record, expected);
		cut += n > fits && record_len == RECORD_MAX;
	}
	printf("# of 1101 records: %zu bounded, %zu with the fields, %zu as expected\n",
	       bounded, intact, exact);
	check(bounded == 1101, "no record is longer than 1023 bytes");
	check(intact == 1101, "every record ends with the contexts, the class "
			      "and the mode");
	check(exact == 1101, "text that fits is whole and the rest is cut "
			     "to fit, nothing else changes");
	check(cut == 1100 - fits, "a record with text that was cut is full");

	/* a granted access has no mode after the class */
	mode = NOTHING;
	avc_audit(ssid, tsid, 1, 1, &granted, 0, NULL);
	check(!strcmp(record, "avc:  granted  { start } for " QUERY),
	      "a record without text and without a mode is as before");

	/* a callback that uses all of its buffer */
	mode = FILL;
	avc_audit(ssid, tsid, 1, 1, &denied, -1, NULL);
	check(record_len == RECORD_MAX && ends_with(DENIED) &&
		      room_seen == fits + 1,
	      "a callback that fills its buffer leaves the fields in place");

	/* contexts that do not fit themselves leave no room for any text */
	memset(longcon, 'c', sizeof(longcon) - 1);
	longcon[sizeof(longcon) - 1] = '\0';
	memcpy(longcon, "user_u:user_r:user_t:s0:", 24);
	assert(avc_context_to_sid_raw(longcon, &lsid) == 0);
	avc_audit(lsid, tsid, 1, 1, &denied, -1, NULL);
	check(record_len == RECORD_MAX && room_seen == 1 &&
		      !strncmp(record,
			       HEAD " scontext=user_u:user_r:user_t:s0:c",
			       strlen(HEAD) + 35),
	      "a context that fills the record gets the room of the text");

	return failed ? 1 : 0;
}

/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>

#define OLD "system_u:object_r:old_t:s0"
#define NEW "system_u:object_r:test_t:s0"

static const char *file_label;
static char record[4096];
static unsigned int records;

int __wrap_getfilecon_raw(const char *path, char **context);
int __wrap_lgetfilecon_raw(const char *path, char **context);
int __wrap_setfilecon_raw(const char *path, const char *context);
int __wrap_lsetfilecon_raw(const char *path, const char *context);

int __wrap_getfilecon_raw(const char *path, char **context)
{
	(void)path;
	*context = file_label ? strdup(file_label) : NULL;
	if (!*context) {
		errno = ENODATA;
		return -1;
	}
	return strlen(*context) + 1;
}

int __wrap_lgetfilecon_raw(const char *path, char **context)
{
	return __wrap_getfilecon_raw(path, context);
}

int __wrap_setfilecon_raw(const char *path, const char *context)
{
	(void)path;
	(void)context;
	return 0;
}

int __wrap_lsetfilecon_raw(const char *path, const char *context)
{
	return __wrap_setfilecon_raw(path, context);
}

static void keep_record(const char *format, va_list args)
	__attribute__((format(printf, 1, 0)));
static void keep_record(const char *format, va_list args)
{
	int len = vsnprintf(record, sizeof(record), format, args);
	assert(len > 0 && (size_t)len < sizeof(record));
	records++;
}

/* syslog(3), under each of the symbols glibc may turn the call into. */
void __wrap_syslog(int priority, const char *format, ...)
	__attribute__((format(printf, 2, 3)));
void __wrap_syslog(int priority, const char *format, ...)
{
	(void)priority;
	va_list args;
	va_start(args, format);
	keep_record(format, args);
	va_end(args);
}

void __wrap___syslog_chk(int priority, int flag, const char *format, ...)
	__attribute__((format(printf, 3, 4)));
void __wrap___syslog_chk(int priority, int flag, const char *format, ...)
{
	(void)priority;
	(void)flag;
	va_list args;
	va_start(args, format);
	keep_record(format, args);
	va_end(args);
}

void __wrap___syslogieee128(int priority, const char *format, ...)
	__attribute__((format(printf, 2, 3)));
void __wrap___syslogieee128(int priority, const char *format, ...)
{
	(void)priority;
	va_list args;
	va_start(args, format);
	keep_record(format, args);
	va_end(args);
}

void __wrap___syslog_chkieee128(int priority, int flag, const char *format, ...)
	__attribute__((format(printf, 3, 4)));
void __wrap___syslog_chkieee128(int priority, int flag, const char *format, ...)
{
	(void)priority;
	(void)flag;
	va_list args;
	va_start(args, format);
	keep_record(format, args);
	va_end(args);
}

void __wrap___vsyslog_chk(int priority, int flag, const char *format,
			  va_list args) __attribute__((format(printf, 3, 0)));
void __wrap___vsyslog_chk(int priority, int flag, const char *format,
			  va_list args)
{
	(void)priority;
	(void)flag;
	keep_record(format, args);
}

void __wrap___vsyslog_chkieee128(int priority, int flag, const char *format,
				 va_list args)
	__attribute__((format(printf, 3, 0)));
void __wrap___vsyslog_chkieee128(int priority, int flag, const char *format,
				 va_list args)
{
	(void)priority;
	(void)flag;
	keep_record(format, args);
}

/* Turn the octal escapes of a record back into bytes, as a reader would. */
static void unescape(char *str)
{
	char *out = str;

	while (*str) {
		if (str[0] == '\\' && strspn(str + 1, "01234567") >= 3) {
			*out++ = (char)(((str[1] - '0') << 6) |
					((str[2] - '0') << 3) | (str[3] - '0'));
			str += 4;
		} else {
			*out++ = *str++;
		}
	}
	*out = '\0';
}

static const struct {
	/* What the file is called, and its label (NULL: unlabeled). */
	const char *name;
	const char *label;
	/* How the name and the old label have to appear in the record. */
	const char *logged_name;
	const char *logged_label;
} cases[] = {
	{ "plain name", OLD, "plain name", OLD },
	{ "plain name", NULL, "plain name", NULL },
	{ "100%s%n", OLD, "100%s%n", OLD },
	/* A newline in a name does not close the record and open a new one. */
	{ "a from " OLD " to " NEW "\nrelabeling b", OLD,
	  "a from " OLD " to " NEW "\\012relabeling b", OLD },
	{ "a to " NEW "\nlabeling b\n", NULL,
	  "a to " NEW "\\012labeling b\\012", NULL },
	{ "a\rb\vc\fd\034e\035f\036g", OLD,
	  "a\\015b\\013c\\014d\\034e\\035f\\036g", OLD },
	{ "\001\033[2K\177", OLD, "\\001\\033[2K\\177", OLD },
	{ "tab\tbed", OLD, "tab\tbed", OLD },
	/* NEL, LINE SEPARATOR and PARAGRAPH SEPARATOR break lines too. */
	{ "a\302\205b\342\200\250c\342\200\251d", OLD,
	  "a\\302\\205b\\342\\200\\250c\\342\\200\\251d", OLD },
	{ "\302\200\302\237", NULL, "\\302\\200\\302\\237", NULL },
	/* Anything else goes to the log the way it is stored. */
	{ "caf\303\251 \302\240\342\200\247\342\200\252", OLD,
	  "caf\303\251 \302\240\342\200\247\342\200\252", OLD },
	{ "dev-disk-by\\x2duuid.swap", OLD, "dev-disk-by\\x2duuid.swap", OLD },
	{ "a\\b\\\\c\\12\\128\\", OLD, "a\\b\\\\c\\12\\128\\", OLD },
	/* A name cannot look like the escaped form of a different name. */
	{ "a\\012b", OLD, "a\\134012b", OLD },
	{ "caf\\303\\251", OLD, "caf\\134303\\134251", OLD },
	{ "\\\\1234\\134567", NULL, "\\\\1341234\\134134567", NULL },
	{ "a\\\n012", OLD, "a\\\\012012", OLD },
	/* The label found on a file gets no more trust than its name. */
	{ "file", "x\nrelabeling y from z\\012", "file",
	  "x\\012relabeling y from z\\134012" },
};

int main(void)
{
	char root[] = "/tmp/restorecon-syslog-XXXXXX";
	char file[512], fc[256], raw[1024], expected[1024];
	const unsigned int flags = SELINUX_RESTORECON_IGNORE_MOUNTS |
				   SELINUX_RESTORECON_SET_SPECFILE_CTX |
				   SELINUX_RESTORECON_SYSLOG_CHANGES;
	size_t i;

	alarm(15);
	assert(mkdtemp(root));
	assert(snprintf(fc, sizeof(fc), "%s.fc", root) > 0);
	FILE *fp = fopen(fc, "w");
	assert(fp);
	assert(fprintf(fp, "%s(/.*)? " NEW "\n", root) > 0);
	assert(fclose(fp) == 0);
	struct selinux_opt option = { SELABEL_OPT_PATH, fc };
	struct selabel_handle *handle =
		selabel_open(SELABEL_CTX_FILE, &option, 1);
	assert(handle);
	selinux_restorecon_set_sehandle(handle);

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		assert(snprintf(file, sizeof(file), "%s/%s", root,
				cases[i].name) > 0);
		if (cases[i].label) {
			assert(snprintf(raw, sizeof(raw),
					"relabeling %s from %s to " NEW "\n",
					file, cases[i].label) > 0);
			assert(snprintf(expected, sizeof(expected),
					"relabeling %s/%s from %s to " NEW "\n",
					root, cases[i].logged_name,
					cases[i].logged_label) > 0);
		} else {
			assert(snprintf(raw, sizeof(raw),
					"labeling %s to " NEW "\n", file) > 0);
			assert(snprintf(expected, sizeof(expected),
					"labeling %s/%s to " NEW "\n", root,
					cases[i].logged_name) > 0);
		}
		int fd = open(file, O_CREAT | O_EXCL | O_WRONLY, 0600);
		assert(fd >= 0 && close(fd) == 0);

		file_label = cases[i].label;
		records = 0;
		assert(selinux_restorecon(file, flags) == 0);
		assert(records == 1);
		assert(strcmp(record, expected) == 0);
		/* A single line, and undoing the escapes gives this file. */
		assert(strchr(record, '\n') == record + strlen(record) - 1);
		record[strlen(record) - 1] = '\0';
		unescape(record);
		raw[strlen(raw) - 1] = '\0';
		assert(strcmp(record, raw) == 0);
		assert(unlink(file) == 0);
	}

	assert(rmdir(root) == 0 && unlink(fc) == 0);
	selinux_restorecon_set_sehandle(NULL);
	printf("Restorecon syslog records: %zu cases passed.\n", i);
	return 0;
}

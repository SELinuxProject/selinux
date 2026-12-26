/* SPDX-License-Identifier: CC0-1.0 */
#undef NDEBUG
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include "handle.h"
#include "parse_utils.h"
#include "debug.h"

#define UNSET -42

/* No message callback is set, so the expected errors are not printed. */
static struct semanage_handle handle;
static unsigned cases;

static int fetch(const char *text, char delim, int *num, const char **rest)
{
	static char line[128];
	parse_info_t info;
	int status;

	assert(strlen(text) < sizeof(line));
	strcpy(line, text);
	memset(&info, 0, sizeof(info));
	info.filename = "test";
	info.lineno = 1;
	info.orig_line = line;
	info.ptr = line;

	*num = UNSET;
	status = parse_fetch_int(&handle, &info, num, delim);
	*rest = info.ptr;
	cases++;
	return status;
}

static void expect_value(const char *text, char delim, int value,
			 const char *unparsed)
{
	const char *rest;
	int num;

	assert(fetch(text, delim, &num, &rest) == STATUS_SUCCESS);
	assert(num == value);
	assert(!strcmp(rest, unparsed));
}

static void expect_error(const char *text, char delim)
{
	const char *rest;
	int num;

	assert(fetch(text, delim, &num, &rest) == STATUS_ERR);
	assert(num == UNSET);
}

int main(void)
{
	expect_value("0", ' ', 0, "");
	expect_value("1", ' ', 1, "");
	expect_value("80", ' ', 80, "");
	expect_value("80 port_t", '-', 80, " port_t");
	expect_value("80-443 port_t", '-', 80, "-443 port_t");
	expect_value("443 port_t", ' ', 443, " port_t");
	expect_value("65535", ' ', 65535, "");
	expect_value("65616", ' ', 65616, "");
	expect_value("0000000000000000000080", ' ', 80, "");
	expect_value("2147483647", ' ', INT_MAX, "");

	/* INT_MAX + 1 */
	expect_error("2147483648", ' ');
	/* 2^32, 2^32 + 1 and 2^32 + 80 used to be read as 0, 1 and 80 */
	expect_error("4294967296", ' ');
	expect_error("4294967297", ' ');
	expect_error("4294967376", ' ');
	expect_error("4294967376-4294967739 port_t", '-');
	/* 2^63 - 1 used to be read as -1 */
	expect_error("9223372036854775807", ' ');
	/* 2^63 and 2^64 + 80 do not fit in a 64-bit long either */
	expect_error("9223372036854775808", ' ');
	expect_error("18446744073709551696", ' ');
	expect_error("99999999999999999999999999999999999999", ' ');

	/* Not a non-negative decimal number */
	expect_error("-1", ' ');
	expect_error("+1", ' ');
	expect_error("x80", ' ');
	expect_error("80x", ' ');
	expect_error("0x50", ' ');

	printf("parse_fetch_int: %u cases passed.\n", cases);
	return 0;
}

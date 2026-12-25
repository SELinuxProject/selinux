#include "test-kernel-to-conf.h"

#include "helpers.h"
#include "parse_util.h"

#include <sepol/context_record.h>
#include <sepol/ibpkey_record.h>
#include <sepol/ibpkeys.h>
#include <sepol/kernel_to_conf.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>
#include <sepol/port_record.h>
#include <sepol/ports.h>

#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define TEST_NAME "test-kernel-to-conf"

extern int mls;

int kernel_to_conf_test_init(void)
{
	return 0;
}

int kernel_to_conf_test_cleanup(void)
{
	return 0;
}

/* Turn a parsed base policy into a kernel policy and release the former. */
static void expand_policy(policydb_t *base, policydb_t *kern)
{
	if (link_modules(NULL, base, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (policydb_init(kern))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, base, kern, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	policydb_destroy(base);
}

/* Write a kernel policy as policy.conf and compile that one again. */
static void roundtrip_policy(policydb_t *kern, policydb_t *again)
{
	char path[] = "/tmp/libsepol-tests-XXXXXX";
	policydb_t base;
	FILE *out;
	int fd, rc;

	fd = mkstemp(path);
	CU_ASSERT_FATAL(fd >= 0);
	out = fdopen(fd, "w");
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(sepol_kernel_policydb_to_conf(out, kern) == 0);
	CU_ASSERT_FATAL(fclose(out) == 0);

	if (policydb_init(&base))
		CU_FAIL_FATAL("Failed to initialize policy");
	base.policy_type = POLICY_BASE;
	base.mls = mls;
	rc = read_source_policy(&base, path, TEST_NAME);
	unlink(path);
	if (rc)
		CU_FAIL_FATAL("Failed to read the written policy.conf");

	expand_policy(&base, again);
}

/* The type of the first port context matching, as the kernel looks it up. */
static const char *tcp_port_type(const policydb_t *p, uint16_t port)
{
	const ocontext_t *c;

	for (c = p->ocontexts[OCON_PORT]; c; c = c->next) {
		if (c->u.port.protocol == IPPROTO_TCP &&
		    c->u.port.low_port <= port && c->u.port.high_port >= port)
			return p->p_type_val_to_name[c->context[0].type - 1];
	}

	return "";
}

/* Likewise for pkeys; the test policy uses a single subnet prefix. */
static const char *ibpkey_type(const policydb_t *p, uint16_t pkey)
{
	const ocontext_t *c;

	for (c = p->ocontexts[OCON_IBPKEY]; c; c = c->next) {
		if (c->u.ibpkey.low_pkey <= pkey &&
		    c->u.ibpkey.high_pkey >= pkey)
			return p->p_type_val_to_name[c->context[0].type - 1];
	}

	return "";
}

/*
 * checkpolicy keeps portcon and ibpkeycon statements in the order they are
 * written and the first matching entry is used, so the policy.conf writer
 * must not reorder overlapping ranges, neither in its output nor in the
 * policy it is given.
 */
static void test_kernel_to_conf_ocontext_order(void)
{
	policydb_t base, kern, again;

	if (test_load_policy(&base, POLICY_BASE, mls, TEST_NAME,
			     "ocontext-order.conf"))
		CU_FAIL_FATAL("Failed to load policy");
	expand_policy(&base, &kern);

	CU_ASSERT_STRING_EQUAL(tcp_port_type(&kern, 8995), "wide_t");
	CU_ASSERT_STRING_EQUAL(ibpkey_type(&kern, 0x8ff8), "wide_t");

	roundtrip_policy(&kern, &again);

	CU_ASSERT_STRING_EQUAL(tcp_port_type(&kern, 8995), "wide_t");
	CU_ASSERT_STRING_EQUAL(ibpkey_type(&kern, 0x8ff8), "wide_t");

	CU_ASSERT_STRING_EQUAL(tcp_port_type(&again, 8000), "wide_t");
	CU_ASSERT_STRING_EQUAL(tcp_port_type(&again, 8995), "wide_t");
	CU_ASSERT_STRING_EQUAL(tcp_port_type(&again, 9005), "narrow_t");
	CU_ASSERT_STRING_EQUAL(ibpkey_type(&again, 0x8000), "wide_t");
	CU_ASSERT_STRING_EQUAL(ibpkey_type(&again, 0x8ff8), "wide_t");
	CU_ASSERT_STRING_EQUAL(ibpkey_type(&again, 0x9005), "narrow_t");

	policydb_destroy(&kern);
	policydb_destroy(&again);
}

/*
 * sepol_port_modify() and sepol_ibpkey_modify() put the local entries of
 * libsemanage in front of the ones of the policy, which they may cover
 * completely. checkpolicy rejects entries hidden that way, so they must be
 * left out instead of being moved in front of the local entry.
 */
static void test_kernel_to_conf_hidden_ocontext(void)
{
	const char *context = mls ? "sys_user:sys_role:local_t:s0" :
				    "sys_user:sys_role:local_t";
	policydb_t base, again;
	sepol_policydb_t kern;
	sepol_context_t *con;
	sepol_port_key_t *port_key;
	sepol_port_t *port;
	sepol_ibpkey_key_t *ibpkey_key;
	sepol_ibpkey_t *ibpkey;

	if (test_load_policy(&base, POLICY_BASE, mls, TEST_NAME,
			     "ocontext-order.conf"))
		CU_FAIL_FATAL("Failed to load policy");
	expand_policy(&base, &kern.p);

	CU_ASSERT_FATAL(sepol_context_from_string(NULL, context, &con) == 0);

	CU_ASSERT_FATAL(sepol_port_key_create(NULL, 8990, 9010, SEPOL_PROTO_TCP,
					      &port_key) == 0);
	CU_ASSERT_FATAL(sepol_port_create(NULL, &port) == 0);
	sepol_port_set_proto(port, SEPOL_PROTO_TCP);
	sepol_port_set_range(port, 8990, 9010);
	CU_ASSERT_FATAL(sepol_port_set_con(NULL, port, con) == 0);
	CU_ASSERT_FATAL(sepol_port_modify(NULL, &kern, port_key, port) == 0);
	sepol_port_free(port);
	sepol_port_key_free(port_key);

	CU_ASSERT_FATAL(sepol_ibpkey_key_create(NULL, "fe80::", 0x8000, 0x9010,
						&ibpkey_key) == 0);
	CU_ASSERT_FATAL(sepol_ibpkey_create(NULL, &ibpkey) == 0);
	CU_ASSERT_FATAL(
		sepol_ibpkey_set_subnet_prefix(NULL, ibpkey, "fe80::") == 0);
	sepol_ibpkey_set_range(ibpkey, 0x8000, 0x9010);
	CU_ASSERT_FATAL(sepol_ibpkey_set_con(NULL, ibpkey, con) == 0);
	CU_ASSERT_FATAL(sepol_ibpkey_modify(NULL, &kern, ibpkey_key, ibpkey) ==
			0);
	sepol_ibpkey_free(ibpkey);
	sepol_ibpkey_key_free(ibpkey_key);

	sepol_context_free(con);

	roundtrip_policy(&kern.p, &again);

	CU_ASSERT_STRING_EQUAL(tcp_port_type(&again, 8000), "wide_t");
	CU_ASSERT_STRING_EQUAL(tcp_port_type(&again, 8995), "local_t");
	CU_ASSERT_STRING_EQUAL(tcp_port_type(&again, 9005), "local_t");
	CU_ASSERT_STRING_EQUAL(ibpkey_type(&again, 0x8000), "local_t");
	CU_ASSERT_STRING_EQUAL(ibpkey_type(&again, 0x8ff8), "local_t");
	CU_ASSERT_STRING_EQUAL(ibpkey_type(&again, 0x9005), "local_t");

	policydb_destroy(&kern.p);
	policydb_destroy(&again);
}

/* The entries of a file system in their order, separated by spaces */
static void genfs_names(const policydb_t *p, const char *fstype, char *names,
			size_t size)
{
	const genfs_t *genfs;
	const ocontext_t *c;

	names[0] = '\0';
	for (genfs = p->genfs; genfs; genfs = genfs->next) {
		if (strcmp(genfs->fstype, fstype) != 0)
			continue;
		for (c = genfs->head; c; c = c->next) {
			if (names[0])
				strncat(names, " ", size - strlen(names) - 1);
			strncat(names, c->u.name, size - strlen(names) - 1);
		}
	}
}

/*
 * With genfs_seclabel_wildcard the first of the patterns of one length that
 * matches a path is used, and checkpolicy keeps the statements in the order
 * in which they are written: the policy.conf writer must not reorder them.
 */
static void test_kernel_to_conf_genfs_wildcard_order(void)
{
	static const char debugfs[] = "/usb/xhci* /usb/?hci* /usb*";
	static const char proc[] = "/sys/fs* /sys/*s*";
	policydb_t base, kern, again;
	char names[128];

	if (test_load_policy(&base, POLICY_BASE, mls, TEST_NAME,
			     "genfs-wildcard.conf"))
		CU_FAIL_FATAL("Failed to load policy");
	expand_policy(&base, &kern);

	genfs_names(&kern, "debugfs", names, sizeof(names));
	CU_ASSERT_STRING_EQUAL(names, debugfs);
	genfs_names(&kern, "proc", names, sizeof(names));
	CU_ASSERT_STRING_EQUAL(names, proc);

	roundtrip_policy(&kern, &again);

	genfs_names(&again, "debugfs", names, sizeof(names));
	CU_ASSERT_STRING_EQUAL(names, debugfs);
	genfs_names(&again, "proc", names, sizeof(names));
	CU_ASSERT_STRING_EQUAL(names, proc);

	policydb_destroy(&kern);
	policydb_destroy(&again);
}

int kernel_to_conf_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "kernel_to_conf_ocontext_order",
				test_kernel_to_conf_ocontext_order)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "kernel_to_conf_genfs_wildcard_order",
				test_kernel_to_conf_genfs_wildcard_order)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "kernel_to_conf_hidden_ocontext",
				test_kernel_to_conf_hidden_ocontext)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}

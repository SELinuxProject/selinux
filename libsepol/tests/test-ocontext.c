#define _GNU_SOURCE /* vasprintf(3) */
#include "test-ocontext.h"

#include "helpers.h"

#include <sepol/context_record.h>
#include <sepol/debug.h>
#include <sepol/node_record.h>
#include <sepol/nodes.h>
#include <sepol/policydb.h>

#include <arpa/inet.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int mls;

int ocontext_test_init(void)
{
	return 0;
}

int ocontext_test_cleanup(void)
{
	return 0;
}

/*
 * IPv4 node contexts are ordered from the most to the least specific mask.
 * The masks are stored in network byte order, so they must be compared as
 * such, also on little-endian hosts and for non-contiguous masks.
 */
static void test_ocontext_nodecon_order(void)
{
	policydb_t p;
	const ocontext_t *c;

	if (test_load_policy(&p, POLICY_BASE, mls, "test-ocontext",
			     "nodecon-order.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	c = p.ocontexts[OCON_NODE];
	CU_ASSERT_PTR_NOT_NULL_FATAL(c);
	CU_ASSERT_EQUAL(c->u.node.mask, htonl(0xffff0000));

	c = c->next;
	CU_ASSERT_PTR_NOT_NULL_FATAL(c);
	CU_ASSERT_EQUAL(c->u.node.mask, htonl(0xff00ff00));

	CU_ASSERT_PTR_NULL(c->next);

	policydb_destroy(&p);
}

static char *node_msg;

__attribute__((format(printf, 3, 4))) static void
node_msg_handler(void *varg __attribute__((unused)),
		 sepol_handle_t *handle __attribute__((unused)),
		 const char *fmt, ...)
{
	va_list ap;

	/* Keep only the last message: the one naming the node. */
	free(node_msg);
	node_msg = NULL;
	va_start(ap, fmt);
	if (vasprintf(&node_msg, fmt, ap) < 0)
		node_msg = NULL;
	va_end(ap);
}

static void node_modify_bad_context(int proto, const char *addr,
				    const char *mask, const char *expected)
{
	sepol_handle_t *handle;
	sepol_policydb_t *p = NULL;
	sepol_node_key_t *key = NULL;
	sepol_node_t *node = NULL;
	sepol_context_t *con = NULL;

	handle = sepol_handle_create();
	CU_ASSERT_PTR_NOT_NULL_FATAL(handle);
	sepol_msg_set_callback(handle, node_msg_handler, NULL);

	CU_ASSERT_FATAL(sepol_policydb_create(&p) == 0);
	CU_ASSERT_FATAL(
		sepol_node_key_create(handle, addr, mask, proto, &key) == 0);
	CU_ASSERT_FATAL(sepol_node_create(handle, &node) == 0);
	CU_ASSERT_FATAL(sepol_node_set_addr(handle, node, proto, addr) == 0);
	CU_ASSERT_FATAL(sepol_node_set_mask(handle, node, proto, mask) == 0);
	sepol_node_set_proto(node, proto);

	/* An empty policy defines no user, so loading the node fails. */
	CU_ASSERT_FATAL(sepol_context_create(handle, &con) == 0);
	CU_ASSERT_FATAL(sepol_context_set_user(handle, con, "nouser_u") == 0);
	CU_ASSERT_FATAL(sepol_context_set_role(handle, con, "object_r") == 0);
	CU_ASSERT_FATAL(sepol_context_set_type(handle, con, "node_t") == 0);
	CU_ASSERT_FATAL(sepol_node_set_con(handle, node, con) == 0);

	CU_ASSERT(sepol_node_modify(handle, p, key, node) < 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(node_msg);
	CU_ASSERT_STRING_EQUAL(node_msg, expected);

	free(node_msg);
	node_msg = NULL;
	sepol_context_free(con);
	sepol_node_free(node);
	sepol_node_key_free(key);
	sepol_policydb_free(p);
	sepol_handle_destroy(handle);
}

/*
 * The node key holds the address and mask as raw bytes, without a
 * terminating NUL.  The error message must print them as text, not
 * read the raw bytes as a string (and past the end of the buffer).
 */
static void test_ocontext_node_modify_error_msg(void)
{
	node_modify_bad_context(
		SEPOL_PROTO_IP4, "10.20.30.40", "255.255.255.255",
		"could not load node 10.20.30.40/255.255.255.255 (ipv4)");
	node_modify_bad_context(
		SEPOL_PROTO_IP6, "2001:db8::1", "ffff:ffff:ffff:ffff::",
		"could not load node 2001:db8::1/ffff:ffff:ffff:ffff:: (ipv6)");
}

int ocontext_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "ocontext_nodecon_order",
				test_ocontext_nodecon_order)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "ocontext_node_modify_error_msg",
				test_ocontext_node_modify_error_msg)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}

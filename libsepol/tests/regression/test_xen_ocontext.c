#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <sepol/cil/cil.h>
#include <sepol/sepol.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/services.h>

/* 0x414141414000: not a valid pointer, so using it as a name faults. */
#define IOMEM_LOW 71748523475968ULL

#define CONTEXT "(system_u test_r test_t ((s0) (s0)))"

static const char *const base =
	"(handleunknown deny) (mls false) "
	"(sid kernel) (sidorder (kernel)) "
	"(sensitivity s0) (sensitivityorder (s0)) "
	"(user system_u) (role test_r) (type test_t) "
	"(userrole system_u test_r) (roletype test_r test_t) "
	"(userlevel system_u (s0)) (userrange system_u ((s0) (s0))) "
	"(sidcontext kernel " CONTEXT ") "
	"(class file (read write)) (classorder (file)) "
	"(allow test_t self (file (read))) ";

/* One entry in each ocontext slot that the two targets share. */
static const char *const selinux_ocontexts =
	"(portcon tcp 22 " CONTEXT ") "
	"(netifcon eth0 " CONTEXT " " CONTEXT ") "
	"(nodecon (127.0.0.1) (255.255.255.255) " CONTEXT ") "
	"(fsuse xattr ext4 " CONTEXT ")";
static const char *const xen_ocontexts =
	"(pirqcon 33 " CONTEXT ") "
	"(ioportcon (22 22) " CONTEXT ") "
	"(iomemcon (71748523475968 71748523480063) " CONTEXT ") "
	"(pcidevicecon 2130706433 " CONTEXT ") "
	"(devicetreecon \"ext4\" " CONTEXT ")";

static unsigned int seen;

static int count_iface(const sepol_iface_t *iface, void *arg)
{
	assert(!strcmp(sepol_iface_get_name(iface), arg));
	seen++;
	return 0;
}

static int count_port(const sepol_port_t *port, void *arg)
{
	assert(sepol_port_get_low(port) == *(int *)arg);
	seen++;
	return 0;
}

static int count_node(const sepol_node_t *node, void *arg)
{
	assert(sepol_node_get_proto(node) == *(int *)arg);
	seen++;
	return 0;
}

static sepol_policydb_t *compile(int target, const char *ocontexts)
{
	char text[2048];
	cil_db_t *db;
	sepol_policydb_t *policy;
	int n;

	n = snprintf(text, sizeof(text), "%s%s", base, ocontexts);
	assert(n > 0 && (size_t)n < sizeof(text));
	cil_db_init(&db);
	cil_set_target_platform(db, target);
	assert(cil_add_file(db, "xen-ocontext.cil", text, (size_t)n) == 0);
	assert(cil_compile(db) == 0);
	assert(cil_build_policydb(db, &policy) == 0);
	cil_db_destroy(&db);
	return policy;
}

static void check_ifaces(sepol_handle_t *handle, sepol_policydb_t *policy,
			 sepol_context_t *con, int ok)
{
	sepol_iface_key_t *key;
	sepol_iface_t *iface, *found = NULL;
	const int rc = ok ? 0 : -1;
	unsigned int count = 0;
	int exists = 0;
	char name[] = "eth0";

	assert(sepol_iface_key_create(handle, name, &key) == 0);
	assert(sepol_iface_create(handle, &iface) == 0);
	assert(sepol_iface_set_name(handle, iface, name) == 0);
	assert(sepol_iface_set_ifcon(handle, iface, con) == 0);
	assert(sepol_iface_set_msgcon(handle, iface, con) == 0);

	seen = 0;
	assert(sepol_iface_count(handle, policy, &count) == rc);
	assert(sepol_iface_exists(handle, policy, key, &exists) == rc);
	assert(sepol_iface_query(handle, policy, key, &found) == rc);
	assert(sepol_iface_iterate(handle, policy, count_iface, name) == rc);
	assert(sepol_iface_modify(handle, policy, key, iface) == rc);
	assert(count == (unsigned int)ok && exists == ok && !found == !ok &&
	       seen == (unsigned int)ok);

	sepol_iface_free(found);
	sepol_iface_free(iface);
	sepol_iface_key_free(key);
}

static void check_ports(sepol_handle_t *handle, sepol_policydb_t *policy,
			sepol_context_t *con, int ok)
{
	sepol_port_key_t *key;
	sepol_port_t *port, *found = NULL;
	const int rc = ok ? 0 : -1;
	unsigned int count = 0;
	int exists = 0, low = 22;

	assert(sepol_port_key_create(handle, low, low, SEPOL_PROTO_TCP, &key) ==
	       0);
	assert(sepol_port_create(handle, &port) == 0);
	sepol_port_set_port(port, low);
	sepol_port_set_proto(port, SEPOL_PROTO_TCP);
	assert(sepol_port_set_con(handle, port, con) == 0);

	seen = 0;
	assert(sepol_port_count(handle, policy, &count) == rc);
	assert(sepol_port_exists(handle, policy, key, &exists) == rc);
	assert(sepol_port_query(handle, policy, key, &found) == rc);
	assert(sepol_port_iterate(handle, policy, count_port, &low) == rc);
	assert(sepol_port_modify(handle, policy, key, port) == rc);
	assert(count == (unsigned int)ok && exists == ok && !found == !ok &&
	       seen == (unsigned int)ok);

	sepol_port_free(found);
	sepol_port_free(port);
	sepol_port_key_free(key);
}

static void check_nodes(sepol_handle_t *handle, sepol_policydb_t *policy,
			sepol_context_t *con, int ok)
{
	sepol_node_key_t *key;
	sepol_node_t *node, *found = NULL;
	const int rc = ok ? 0 : -1;
	unsigned int count = 0;
	int exists = 0, proto = SEPOL_PROTO_IP4;
	const char *addr = "127.0.0.1", *mask = "255.255.255.255";

	assert(sepol_node_key_create(handle, addr, mask, proto, &key) == 0);
	assert(sepol_node_create(handle, &node) == 0);
	assert(sepol_node_set_addr(handle, node, proto, addr) == 0);
	assert(sepol_node_set_mask(handle, node, proto, mask) == 0);
	assert(sepol_node_set_con(handle, node, con) == 0);

	seen = 0;
	assert(sepol_node_count(handle, policy, &count) == rc);
	assert(sepol_node_exists(handle, policy, key, &exists) == rc);
	assert(sepol_node_query(handle, policy, key, &found) == rc);
	assert(sepol_node_iterate(handle, policy, count_node, &proto) == rc);
	assert(sepol_node_modify(handle, policy, key, node) == rc);
	assert(count == (unsigned int)ok && exists == ok && !found == !ok &&
	       seen == (unsigned int)ok);

	sepol_node_free(found);
	sepol_node_free(node);
	sepol_node_key_free(key);
}

static void check_sids(sepol_policydb_t *policy, int ok)
{
	const int rc = ok ? 0 : -EINVAL;
	sepol_security_id_t sid, sid2;
	sidtab_t sidtab;
	unsigned int behavior;
	uint32_t addr = htonl(INADDR_LOOPBACK);
	char netif[] = "eth0", fs[] = "sda1";

	assert(policydb_load_isids(&policy->p, &sidtab) == 0);
	assert(sepol_set_policydb(&policy->p) == 0);
	assert(sepol_set_sidtab(&sidtab) == 0);

	assert(sepol_fs_sid(fs, &sid, &sid2) == rc);
	assert(sepol_port_sid(0, 0, IPPROTO_TCP, 22, &sid) == rc);
	assert(sepol_netif_sid(netif, &sid, &sid2) == rc);
	assert(sepol_node_sid(AF_INET, &addr, sizeof(addr), &sid) == rc);
	assert(sepol_fs_use("ext4", &behavior, &sid) == rc);

	sepol_sidtab_destroy(&sidtab);
}

static void check_target(int target, const char *ocontexts)
{
	const int ok = target == SEPOL_TARGET_SELINUX;
	sepol_handle_t *handle;
	sepol_policydb_t *policy;
	sepol_context_t *con;
	const ocontext_t *saved[OCON_NUM];

	handle = sepol_handle_create();
	assert(handle);
	/* The rejections below are expected, do not report them. */
	sepol_msg_set_callback(handle, NULL, NULL);
	assert(sepol_context_from_string(handle, "system_u:test_r:test_t",
					 &con) == 0);

	policy = compile(target, ocontexts);
	assert(policy->p.target_platform == target);
	/* The same slots hold different union members for the two targets. */
	assert(policy->p.ocontexts[OCON_FS] || ok);
	assert(policy->p.ocontexts[OCON_PORT]);
	assert(policy->p.ocontexts[OCON_NETIF]);
	assert(policy->p.ocontexts[OCON_NODE]);
	assert(policy->p.ocontexts[OCON_FSUSE]);
	if (!ok)
		assert(policy->p.ocontexts[OCON_XEN_IOMEM]->u.iomem.low_iomem ==
		       IOMEM_LOW);
	memcpy(saved, policy->p.ocontexts, sizeof(saved));

	check_ifaces(handle, policy, con, ok);
	check_ports(handle, policy, con, ok);
	check_nodes(handle, policy, con, ok);
	check_sids(policy, ok);
	/* A rejected modify must leave the Xen ocontexts alone. */
	if (!ok)
		assert(!memcmp(saved, policy->p.ocontexts, sizeof(saved)));

	sepol_context_free(con);
	sepol_policydb_free(policy);
	sepol_handle_destroy(handle);
}

int main(void)
{
	check_target(SEPOL_TARGET_SELINUX, selinux_ocontexts);
	check_target(SEPOL_TARGET_XEN, xen_ocontexts);
	puts("xen ocontext: netif, port and node lookups rejected for a Xen policy");
	return 0;
}

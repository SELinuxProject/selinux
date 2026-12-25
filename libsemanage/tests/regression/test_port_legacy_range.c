/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <ftw.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <semanage/semanage.h>
#include <sepol/policydb.h>
#include <sepol/policydb/policydb.h>

#define CON "system_u:object_r:first_port_t:s0"
#define TCP SEMANAGE_PROTO_TCP
#define UDP SEMANAGE_PROTO_UDP

/* test_port.cil has this many portcon statements */
#define MODULE_PORTS 3

static char root[] = "/tmp/semanage-port-range-XXXXXX";

static FILE *open_file(const char *file, const char *mode)
{
	char path[256];
	FILE *fp;

	snprintf(path, sizeof(path), "%s%s", root, file);
	fp = fopen(path, mode);
	assert(fp);
	return fp;
}

static void write_file(const char *file, const char *text)
{
	FILE *fp = open_file(file, "w");

	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

static void make_dir(const char *dir)
{
	char path[256];

	snprintf(path, sizeof(path), "%s%s", root, dir);
	assert(mkdir(path, 0700) == 0);
}

static int remove_entry(const char *path, const struct stat *sb, int type,
			struct FTW *ftw)
{
	(void)sb;
	(void)type;
	(void)ftw;
	return remove(path);
}

static semanage_handle_t *begin(void)
{
	semanage_handle_t *sh = semanage_handle_create();

	assert(sh);
	semanage_msg_set_callback(sh, NULL, NULL);
	semanage_select_store(sh, "store", SEMANAGE_CON_DIRECT);
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 0);
	semanage_set_check_contexts(sh, 0);
	assert(semanage_connect(sh) >= 0);
	assert(semanage_begin_transaction(sh) >= 0);
	return sh;
}

static void end(semanage_handle_t *sh)
{
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
}

/* Put @ports into the store as its ports.local and rebuild the policy. */
static int rebuild(const char *ports)
{
	semanage_handle_t *sh;
	int rc;

	write_file("/rw/store/active/ports.local", ports);
	sh = begin();
	semanage_set_rebuild(sh, 1);
	rc = semanage_commit(sh);
	end(sh);
	return rc;
}

static void check_count(unsigned int expect_local, unsigned int expect_merged)
{
	semanage_handle_t *sh = begin();
	unsigned int local, policy;

	assert(semanage_port_count_local(sh, &local) >= 0);
	assert(semanage_port_count(sh, &policy) >= 0);
	assert(local == expect_local);
	assert(policy == MODULE_PORTS + expect_merged);
	end(sh);
}

static void check_port(int low, int high, int proto, int expect_local,
		       int expect_policy)
{
	semanage_handle_t *sh = begin();
	semanage_port_key_t *key;
	int local, policy;

	assert(semanage_port_key_create(sh, low, high, proto, &key) >= 0);
	assert(semanage_port_exists_local(sh, key, &local) >= 0);
	assert(semanage_port_exists(sh, key, &policy) >= 0);
	assert(local == expect_local);
	assert(policy == expect_policy);
	semanage_port_key_free(key);
	end(sh);
}

static int add_local(int low, int high, int proto)
{
	semanage_handle_t *sh = begin();
	semanage_context_t *con;
	semanage_port_key_t *key;
	semanage_port_t *port;
	int rc;

	assert(semanage_context_from_string(sh, CON, &con) >= 0);
	assert(semanage_port_create(sh, &port) >= 0);
	semanage_port_set_proto(port, proto);
	semanage_port_set_range(port, low, high);
	assert(semanage_port_set_con(sh, port, con) >= 0);
	assert(semanage_port_key_extract(sh, port, &key) >= 0);
	rc = semanage_port_modify_local(sh, key, port);
	assert(semanage_commit(sh) >= 0);
	semanage_port_key_free(key);
	semanage_port_free(port);
	semanage_context_free(con);
	end(sh);
	return rc;
}

static void del_local(int low, int high, int proto)
{
	semanage_handle_t *sh = begin();
	semanage_port_key_t *key;

	assert(semanage_port_key_create(sh, low, high, proto, &key) >= 0);
	assert(semanage_port_del_local(sh, key) >= 0);
	assert(semanage_commit(sh) >= 0);
	semanage_port_key_free(key);
	end(sh);
}

/* Make the TCP range that begins at port 1 begin at port 0 in the store's
 * kernel policy. */
static void write_port_zero_policy(void)
{
	sepol_policy_file_t *pf;
	sepol_policydb_t *policy;
	ocontext_t *c;
	FILE *fp;

	assert(sepol_policydb_create(&policy) == 0);
	assert(sepol_policy_file_create(&pf) == 0);

	fp = open_file("/rw/store/active/policy.kern", "r");
	sepol_policy_file_set_fp(pf, fp);
	assert(sepol_policydb_read(policy, pf) == 0);
	assert(fclose(fp) == 0);

	for (c = policy->p.ocontexts[OCON_PORT]; c; c = c->next) {
		if (c->u.port.protocol == IPPROTO_TCP &&
		    c->u.port.low_port == 1)
			c->u.port.low_port = 0;
	}

	fp = open_file("/rw/store/active/policy.kern", "w");
	sepol_policy_file_set_fp(pf, fp);
	assert(sepol_policydb_write(policy, pf) == 0);
	assert(fclose(fp) == 0);

	sepol_policy_file_free(pf);
	sepol_policydb_free(policy);
}

int main(void)
{
	semanage_handle_t *sh;

	assert(mkdtemp(root));
	make_dir("/etc");
	make_dir("/etc/selinux");
	write_file("/etc/selinux/semanage.conf",
		   "store-root = /rw\n"
		   "disable-genhomedircon = true\n"
		   "[sefcontext_compile]\n"
		   "path = /bin/true\n"
		   "args = $@\n"
		   "[end]\n");
	assert(semanage_set_root(root) == 0);

	sh = begin();
	assert(semanage_module_install_file(sh, "test_port.cil") >= 0);
	assert(semanage_commit(sh) >= 0);
	end(sh);

	/*
	 * A record for port 0 that a release up to 3.11 wrote is left in the
	 * store as it is.  Of a range from port 0 the other ports go into
	 * the policy, of port 0 alone nothing.
	 */
	assert(rebuild("portcon udp 0 " CON "\n"
		       "portcon tcp 0 - 999 " CON "\n"
		       "portcon tcp 8080 " CON "\n") >= 0);
	check_count(3, 2);
	check_port(0, 999, TCP, 1, 0);
	check_port(1, 999, TCP, 0, 1);
	check_port(8080, 8080, TCP, 1, 1);
	check_port(0, 0, UDP, 1, 0);

	/* Writing the file anew keeps them, and each can be deleted. */
	assert(add_local(9090, 9090, TCP) >= 0);
	check_count(4, 3);
	del_local(0, 0, UDP);
	check_count(3, 3);
	del_local(0, 999, TCP);
	check_count(2, 2);
	check_port(1, 999, TCP, 0, 0);

	/* A kernel policy with port 0 in it is replaced by a rebuild. */
	assert(rebuild("portcon tcp 0 - 999 " CON "\n") >= 0);
	write_port_zero_policy();
	assert(rebuild("portcon tcp 0 - 999 " CON "\n") >= 0);
	check_port(0, 999, TCP, 1, 0);
	check_port(1, 999, TCP, 0, 1);
	del_local(0, 999, TCP);
	check_count(0, 0);

	/* Other records that are not valid are refused as before. */
	assert(rebuild("portcon tcp 999 - 1 " CON "\n") < 0);
	assert(rebuild("portcon tcp 1 - 65536 " CON "\n") < 0);
	assert(rebuild("portcon tcp 65537 " CON "\n") < 0);
	assert(rebuild("portcon udp 65600 - 100 " CON "\n") < 0);
	assert(rebuild("portcon dccp 0 - 65536 " CON "\n") < 0);
	assert(rebuild("portcon tcp -1 - 10 " CON "\n") < 0);
	assert(rebuild("portcon tcp 0 <<none>>\n") < 0);

	/* And no range that is not valid can be added, port 0 included. */
	assert(rebuild("") >= 0);
	assert(add_local(0, 0, TCP) < 0);
	assert(add_local(0, 999, TCP) < 0);
	assert(add_local(999, 1, TCP) < 0);
	assert(add_local(65537, 65538, TCP) < 0);
	assert(add_local(-1, 65535, TCP) < 0);
	check_count(0, 0);
	assert(add_local(1, 65535, TCP) >= 0);
	check_count(1, 1);

	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	puts("Port 0 records of earlier releases passed.");
	return 0;
}

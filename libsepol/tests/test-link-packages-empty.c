#include "test-link-packages-empty.h"

#include "helpers.h"

#include <sepol/module.h>
#include <sepol/policydb.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Section magic numbers of a module package, see libsepol/src/module.c */
#define SECTION_FC 0xf97cff90
#define SECTION_NETFILTER 0x97cff93

extern int mls;

int link_packages_empty_test_init(void)
{
	return 0;
}

int link_packages_empty_test_cleanup(void)
{
	return 0;
}

static uint32_t get_le32(const char *buf)
{
	const unsigned char *b = (const unsigned char *)buf;

	return b[0] | (b[1] << 8) | (b[2] << 16) | ((uint32_t)b[3] << 24);
}

static void put_le32(char *buf, uint32_t val)
{
	buf[0] = val & 0xff;
	buf[1] = (val >> 8) & 0xff;
	buf[2] = (val >> 16) & 0xff;
	buf[3] = (val >> 24) & 0xff;
}

/* Create a package holding a test-linker policy and nothing else. */
static sepol_module_package_t *load_package(int policy_type, const char *name)
{
	sepol_module_package_t *pkg;
	policydb_t *p;

	CU_ASSERT_FATAL(sepol_module_package_create(&pkg) == 0);

	/* test_load_policy() initializes the policy itself. */
	p = &sepol_module_package_get_policy(pkg)->p;
	policydb_destroy(p);
	if (test_load_policy(p, policy_type, mls, "test-linker", name))
		CU_FAIL_FATAL("Failed to load policy");

	return pkg;
}

static void write_package(sepol_module_package_t *pkg, char **data, size_t *len)
{
	sepol_policy_file_t *pf;
	FILE *fp;

	fp = open_memstream(data, len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(fp);
	CU_ASSERT_FATAL(sepol_policy_file_create(&pf) == 0);
	sepol_policy_file_set_fp(pf, fp);
	CU_ASSERT_FATAL(sepol_module_package_write(pkg, pf) == 0);
	sepol_policy_file_free(pf);
	CU_ASSERT_FATAL(fclose(fp) == 0);
}

static sepol_module_package_t *read_package(char *data, size_t len)
{
	sepol_module_package_t *pkg;
	sepol_policy_file_t *pf;

	CU_ASSERT_FATAL(sepol_module_package_create(&pkg) == 0);
	CU_ASSERT_FATAL(sepol_policy_file_create(&pf) == 0);
	sepol_policy_file_set_mem(pf, data, len);
	CU_ASSERT_FATAL(sepol_module_package_read(pkg, pf, 0) == 0);
	sepol_policy_file_free(pf);

	return pkg;
}

/*
 * Give a package image that only has a policy section a file contexts and a
 * netfilter contexts section, both without payload.
 */
static void add_empty_sections(char **data, size_t *len)
{
	const size_t word = sizeof(uint32_t);
	/* magic, version, number of sections and one offset per section */
	const size_t old_hdr = 4 * word, new_hdr = 6 * word;
	size_t policy_len, new_len;
	char *buf;

	CU_ASSERT_FATAL(*len > old_hdr);
	CU_ASSERT_FATAL(get_le32(*data + 2 * word) == 1);
	policy_len = *len - old_hdr;
	new_len = new_hdr + policy_len + 2 * word;

	buf = malloc(new_len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	/* magic and version */
	memcpy(buf, *data, 2 * word);
	/* number of sections and their offsets */
	put_le32(buf + 2 * word, 3);
	put_le32(buf + 3 * word, new_hdr);
	put_le32(buf + 4 * word, new_hdr + policy_len);
	put_le32(buf + 5 * word, new_hdr + policy_len + word);
	/* the sections */
	memcpy(buf + new_hdr, *data + old_hdr, policy_len);
	put_le32(buf + new_hdr + policy_len, SECTION_FC);
	put_le32(buf + new_hdr + policy_len + word, SECTION_NETFILTER);

	free(*data);
	*data = buf;
	*len = new_len;
}

static void check_no_contexts(sepol_module_package_t *pkg)
{
	CU_ASSERT(sepol_module_package_get_file_contexts_len(pkg) == 0);
	CU_ASSERT(sepol_module_package_get_netfilter_contexts_len(pkg) == 0);
}

/*
 * The result of linking packages without file contexts and netfilter contexts
 * can be written, read back and used as the base of another link.
 */
static void test_link_packages_relink(void)
{
	sepol_module_package_t *base, *linked, *mod;
	char *data = NULL;
	size_t len = 0;

	base = load_package(POLICY_BASE, "small-base.conf");
	mod = load_package(POLICY_MOD, "module1.conf");
	CU_ASSERT_FATAL(sepol_link_packages(NULL, base, &mod, 1, 0) == 0);
	check_no_contexts(base);
	sepol_module_package_free(mod);

	write_package(base, &data, &len);
	sepol_module_package_free(base);
	linked = read_package(data, len);

	mod = load_package(POLICY_MOD, "module2.conf");
	CU_ASSERT_FATAL(sepol_link_packages(NULL, linked, &mod, 1, 0) == 0);
	check_no_contexts(linked);
	sepol_module_package_free(mod);

	sepol_module_package_free(linked);
	free(data);
}

/*
 * Packages written after an earlier sepol_link_packages() may carry empty
 * file contexts and netfilter contexts sections. Such a base links with a
 * module that has no such contexts either.
 */
static void test_link_packages_empty_sections(void)
{
	sepol_module_package_t *base, *mod;
	char *data = NULL;
	size_t len = 0;

	base = load_package(POLICY_BASE, "small-base.conf");
	write_package(base, &data, &len);
	sepol_module_package_free(base);

	add_empty_sections(&data, &len);
	base = read_package(data, len);
	check_no_contexts(base);

	/* With no module there is nothing to add to the empty sections. */
	CU_ASSERT_FATAL(sepol_link_packages(NULL, base, &mod, 0, 0) == 0);
	check_no_contexts(base);

	mod = load_package(POLICY_MOD, "module1.conf");
	CU_ASSERT_FATAL(sepol_link_packages(NULL, base, &mod, 1, 0) == 0);
	check_no_contexts(base);
	sepol_module_package_free(mod);

	sepol_module_package_free(base);
	free(data);
}

/* Contexts of a module are still appended to a base that has none. */
static void test_link_packages_module_contexts(void)
{
	sepol_module_package_t *base, *mod;
	char fc[] = "/module1 system_u:object_r:g_m1_type_1\n";
	char nc[] = "# module1 netfilter contexts\n";
	size_t len;
	int rc;

	base = load_package(POLICY_BASE, "small-base.conf");
	mod = load_package(POLICY_MOD, "module1.conf");
	rc = sepol_module_package_set_file_contexts(mod, fc, strlen(fc));
	CU_ASSERT_FATAL(rc == 0);
	rc = sepol_module_package_set_netfilter_contexts(mod, nc, strlen(nc));
	CU_ASSERT_FATAL(rc == 0);

	CU_ASSERT_FATAL(sepol_link_packages(NULL, base, &mod, 1, 0) == 0);

	len = sepol_module_package_get_file_contexts_len(base);
	CU_ASSERT_FATAL(len == strlen(fc));
	CU_ASSERT(memcmp(sepol_module_package_get_file_contexts(base), fc,
			 len) == 0);
	len = sepol_module_package_get_netfilter_contexts_len(base);
	CU_ASSERT_FATAL(len == strlen(nc));
	CU_ASSERT(memcmp(sepol_module_package_get_netfilter_contexts(base), nc,
			 len) == 0);

	sepol_module_package_free(mod);
	sepol_module_package_free(base);
}

int link_packages_empty_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "link_packages_relink",
				test_link_packages_relink)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "link_packages_empty_sections",
				test_link_packages_empty_sections)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "link_packages_module_contexts",
				test_link_packages_module_contexts)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}

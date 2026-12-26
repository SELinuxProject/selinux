/*
 * Author: Karl MacMillan <kmacmillan@tresys.com>
 *
 * Copyright (C) 2006 Tresys Technology, LLC
 *
 *  This library is free software; you can redistribute it and/or
 *  modify it under the terms of the GNU Lesser General Public
 *  License as published by the Free Software Foundation; either
 *  version 2.1 of the License, or (at your option) any later version.
 *
 *  This library is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 *  Lesser General Public License for more details.
 *
 *  You should have received a copy of the GNU Lesser General Public
 *  License along with this library; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
 */

#include "test-cond.h"
#include "test-constraint-names.h"
#include "test-constraint-to-cil.h"
#include "test-cond-normalize.h"
#include "test-ebitmap.h"
#include "test-linker.h"
#include "test-linker-role-attrs.h"
#include "test-optional-deps.h"
#include "test-link-packages.h"
#include "test-module-to-cil-require.h"
#include "test-linker-bounds.h"
#include "test-filename-trans.h"
#include "test-cil-fsuse.h"
#include "test-cil-filecon.h"
#include "test-cil-userlevel.h"
#include "test-cil-resolve.h"
#include "test-bounds.h"
#include "test-cil-ibpkeycon.h"
#include "test-cil-netifcon.h"
#include "test-cil-policy-conf.h"
#include "test-cil-order.h"
#include "test-cil-call-ipaddr.h"
#include "test-expander.h"
#include "test-expander-xperms.h"
#include "test-deps.h"
#include "test-downgrade.h"
#include "test-neverallow.h"
#include "test-kernel-to-cil.h"
#include "test-module-to-cil.h"
#include "test-kernel-to-conf.h"
#include "test-ocontext.h"
#include "test-iface.h"
#include "test-cil-blockabstract.h"
#include "test-cil-declared-string.h"
#include "test-cil.h"
#include "test-cil-ast-size.h"
#include "test-cil-resolve-name.h"
#include "test-cil-macro.h"
#include "test-cil-optional.h"
#include "test-cil-copy.h"
#include "test-cil-call-args.h"
#include "test-cil-constraint.h"
#include "test-permissive.h"
#include "test-mls-cats.h"
#include "test-cil-genfscon.h"
#include "test-cil-binary.h"
#include "test-cil-write-ast.h"
#include "test-cil-policy.h"
#include "test-users.h"
#include "test-cil-policy-bounds.h"
#include "test-policy-conf-dotted-names.h"
#include "test-cil-write-ast-in.h"
#include "test-cil-write-ast-emptied.h"
#include "test-cil-in-macro.h"
#include "test-cil-levels.h"
#include "test-kernel-to-cil-cond.h"
#include "test-cil-classmap.h"
#include "test-cil-empty-cats.h"
#include "test-cil-permx-classmap.h"
#include "test-cil-ocon-range.h"
#include "test-write.h"
#include "test-cil-emptyname.h"
#include "test-cil-neverallowx.h"
#include "test-cil-sidcontext.h"
#include "test-module-to-cil-xen.h"
#include "test-cil-cats.h"
#include "test-cil-validatetrans.h"
#include "test-cil-constraint-names.h"
#include "test-cil-filecon-any.h"
#include "test-cil-tunableif.h"
#include "test-cil-userlevel-range.h"
#include "test-cil-template.h"
#include "test-cil-context.h"
#include "test-cil-cond-typerule.h"
#include "test-cil-copy-stmts.h"
#include "test-cil-target.h"
#include "test-bounds-cond.h"
#include "test-link-packages-empty.h"
#include "test-booleans.h"
#include "test-cil-write-ast-classorder.h"
#include "test-cil-write-ast-blockinherit.h"
#include "test-cil-write-ast-defaultrange.h"
#include "test-cil-write-ast-unsigned.h"
#include "test-cil-policy-conf-xen.h"
#include "test-get-user-sids.h"
#include "test-cil-policy-conf-ib.h"

#include <CUnit/Basic.h>
#include <CUnit/Console.h>
#include <CUnit/TestDB.h>

#include <stdbool.h>
#include <stdio.h>
#include <getopt.h>
#include <stdlib.h>

int mls;

#define DECLARE_SUITE(name)                                   \
	do {                                                  \
		suite = CU_add_suite(#name, name##_test_init, \
				     name##_test_cleanup);    \
		if (NULL == suite) {                          \
			CU_cleanup_registry();                \
			return CU_get_error();                \
		}                                             \
		if (name##_add_tests(suite)) {                \
			CU_cleanup_registry();                \
			return CU_get_error();                \
		}                                             \
	} while (0)

static void usage(char *progname)
{
	printf("usage:  %s [options]\n", progname);
	printf("options:\n");
	printf("\t-v, --verbose\t\t\tverbose output\n");
	printf("\t-i, --interactive\t\tinteractive console\n");
}

static bool do_tests(int interactive, int verbose)
{
	CU_pSuite suite = NULL;
	unsigned int num_failures;

	if (CUE_SUCCESS != CU_initialize_registry())
		return CU_get_error();

	DECLARE_SUITE(ebitmap);
	DECLARE_SUITE(cond);
	DECLARE_SUITE(constraint_names);
	DECLARE_SUITE(constraint_to_cil);
	DECLARE_SUITE(cond_normalize);
	DECLARE_SUITE(linker);
	DECLARE_SUITE(linker_role_attrs);
	DECLARE_SUITE(optional_deps);
	DECLARE_SUITE(link_packages);
	DECLARE_SUITE(module_to_cil_require);
	DECLARE_SUITE(linker_bounds);
	DECLARE_SUITE(filename_trans);
	DECLARE_SUITE(cil_fsuse);
	DECLARE_SUITE(cil_filecon);
	DECLARE_SUITE(cil_userlevel);
	DECLARE_SUITE(cil_resolve);
	DECLARE_SUITE(bounds);
	DECLARE_SUITE(cil_ibpkeycon);
	DECLARE_SUITE(cil_netifcon);
	DECLARE_SUITE(cil_policy_conf);
	DECLARE_SUITE(cil_order);
	DECLARE_SUITE(cil_call_ipaddr);
	DECLARE_SUITE(expander);
	DECLARE_SUITE(expander_xperms);
	DECLARE_SUITE(deps);
	DECLARE_SUITE(downgrade);
	DECLARE_SUITE(neverallow);
	DECLARE_SUITE(kernel_to_cil);
	DECLARE_SUITE(module_to_cil);
	DECLARE_SUITE(kernel_to_conf);
	DECLARE_SUITE(ocontext);
	DECLARE_SUITE(iface);
	DECLARE_SUITE(cil_blockabstract);
	DECLARE_SUITE(cil_declared_string);
	DECLARE_SUITE(cil);
	DECLARE_SUITE(cil_ast_size);
	DECLARE_SUITE(cil_resolve_name);
	DECLARE_SUITE(cil_macro);
	DECLARE_SUITE(cil_optional);
	DECLARE_SUITE(cil_copy);
	DECLARE_SUITE(cil_call_args);
	DECLARE_SUITE(cil_constraint);
	DECLARE_SUITE(permissive);
	DECLARE_SUITE(mls_cats);
	DECLARE_SUITE(cil_genfscon);
	DECLARE_SUITE(cil_binary);
	DECLARE_SUITE(cil_write_ast);
	DECLARE_SUITE(cil_policy);
	DECLARE_SUITE(users);
	DECLARE_SUITE(cil_policy_bounds);
	DECLARE_SUITE(policy_conf_dotted_names);
	DECLARE_SUITE(cil_write_ast_in);
	DECLARE_SUITE(cil_write_ast_emptied);
	DECLARE_SUITE(cil_in_macro);
	DECLARE_SUITE(cil_levels);
	DECLARE_SUITE(kernel_to_cil_cond);
	DECLARE_SUITE(cil_classmap);
	DECLARE_SUITE(cil_empty_cats);
	DECLARE_SUITE(cil_permx_classmap);
	DECLARE_SUITE(cil_ocon_range);
	DECLARE_SUITE(write);
	DECLARE_SUITE(cil_emptyname);
	DECLARE_SUITE(cil_neverallowx);
	DECLARE_SUITE(cil_sidcontext);
	DECLARE_SUITE(module_to_cil_xen);
	DECLARE_SUITE(cil_cats);
	DECLARE_SUITE(cil_validatetrans);
	DECLARE_SUITE(cil_constraint_names);
	DECLARE_SUITE(cil_filecon_any);
	DECLARE_SUITE(cil_tunableif);
	DECLARE_SUITE(cil_userlevel_range);
	DECLARE_SUITE(cil_template);
	DECLARE_SUITE(cil_context);
	DECLARE_SUITE(cil_cond_typerule);
	DECLARE_SUITE(cil_copy_stmts);
	DECLARE_SUITE(cil_target);
	DECLARE_SUITE(bounds_cond);
	DECLARE_SUITE(link_packages_empty);
	DECLARE_SUITE(booleans);
	DECLARE_SUITE(cil_write_ast_classorder);
	DECLARE_SUITE(cil_write_ast_blockinherit);
	DECLARE_SUITE(cil_write_ast_defaultrange);
	DECLARE_SUITE(cil_write_ast_unsigned);
	DECLARE_SUITE(cil_policy_conf_xen);
	DECLARE_SUITE(get_user_sids);
	DECLARE_SUITE(cil_policy_conf_ib);

	if (verbose)
		CU_basic_set_mode(CU_BRM_VERBOSE);
	else
		CU_basic_set_mode(CU_BRM_NORMAL);

	if (interactive)
		CU_console_run_tests();
	else
		CU_basic_run_tests();
	num_failures = CU_get_number_of_tests_failed();
	CU_cleanup_registry();
	return CU_get_error() == CUE_SUCCESS && num_failures == 0;
}

int main(int argc, char **argv)
{
	int i, verbose = 1, interactive = 0;

	struct option opts[] = { { "verbose", 0, NULL, 'v' },
				 { "interactive", 0, NULL, 'i' },
				 { NULL, 0, NULL, 0 } };

	while ((i = getopt_long(argc, argv, "vi", opts, NULL)) != -1) {
		switch (i) {
		case 'v':
			verbose = 1;
			break;
		case 'i':
			interactive = 1;
			break;
		case 'h':
		default: {
			usage(argv[0]);
			exit(1);
		}
		}
	}

	/* first do the non-mls tests */
	mls = 0;
	if (!do_tests(interactive, verbose))
		return -1;

	/* then with mls */
	mls = 1;
	if (!do_tests(interactive, verbose))
		return -1;

	return 0;
}

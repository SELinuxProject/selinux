/* SPDX-License-Identifier: CC0-1.0 */

#ifndef __TEST_USER_PREFIX_H__
#define __TEST_USER_PREFIX_H__

#include <CUnit/Basic.h>

int user_prefix_test_init(void);
int user_prefix_test_cleanup(void);
int user_prefix_add_tests(CU_pSuite suite);

#endif

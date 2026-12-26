/* SPDX-License-Identifier: LGPL-2.1-or-later */

#ifndef __TEST_USER_JOIN_H__
#define __TEST_USER_JOIN_H__

#include <CUnit/Basic.h>

int user_join_test_init(void);
int user_join_test_cleanup(void);
int user_join_add_tests(CU_pSuite suite);

#endif

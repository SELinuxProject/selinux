/* SPDX-License-Identifier: LGPL-2.1-or-later */

#ifndef __TEST_BOOL_DUPLICATE_H__
#define __TEST_BOOL_DUPLICATE_H__

#include <CUnit/Basic.h>
#include "semanage/semanage.h"

int boolean_duplicate_test_init(void);
int boolean_duplicate_test_cleanup(void);
int boolean_duplicate_add_tests(CU_pSuite suite);

#endif

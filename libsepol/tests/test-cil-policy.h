#ifndef TEST_CIL_POLICY_H__
#define TEST_CIL_POLICY_H__

#include <CUnit/Basic.h>

int cil_policy_test_init(void);
int cil_policy_test_cleanup(void);
int cil_policy_add_tests(CU_pSuite suite);

#endif

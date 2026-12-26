#ifndef TEST_CIL_TARGET_H__
#define TEST_CIL_TARGET_H__

#include <CUnit/Basic.h>

int cil_target_test_init(void);
int cil_target_test_cleanup(void);
int cil_target_add_tests(CU_pSuite suite);

#endif

#ifndef TEST_CIL_CONSTRAINT_H__
#define TEST_CIL_CONSTRAINT_H__

#include <CUnit/Basic.h>

int cil_constraint_test_init(void);
int cil_constraint_test_cleanup(void);
int cil_constraint_add_tests(CU_pSuite suite);

#endif

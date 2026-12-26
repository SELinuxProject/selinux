#ifndef TEST_CIL_FSUSE_H__
#define TEST_CIL_FSUSE_H__

#include <CUnit/Basic.h>

int cil_fsuse_test_init(void);
int cil_fsuse_test_cleanup(void);
int cil_fsuse_add_tests(CU_pSuite suite);

#endif

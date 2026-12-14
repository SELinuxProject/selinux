#ifndef TEST_CIL_H__
#define TEST_CIL_H__

#include <CUnit/Basic.h>

int cil_test_init(void);
int cil_test_cleanup(void);
int cil_add_tests(CU_pSuite suite);

#endif /* TEST_CIL_H__ */

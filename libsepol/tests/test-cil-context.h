#ifndef TEST_CIL_CONTEXT_H__
#define TEST_CIL_CONTEXT_H__

#include <CUnit/Basic.h>

int cil_context_test_init(void);
int cil_context_test_cleanup(void);
int cil_context_add_tests(CU_pSuite suite);

#endif

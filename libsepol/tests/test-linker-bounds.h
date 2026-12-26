#ifndef TEST_LINKER_BOUNDS_H__
#define TEST_LINKER_BOUNDS_H__

#include <CUnit/Basic.h>

int linker_bounds_test_init(void);
int linker_bounds_test_cleanup(void);
int linker_bounds_add_tests(CU_pSuite suite);

#endif

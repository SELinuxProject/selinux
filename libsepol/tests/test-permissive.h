#ifndef TEST_PERMISSIVE_H__
#define TEST_PERMISSIVE_H__

#include <CUnit/Basic.h>

int permissive_test_init(void);
int permissive_test_cleanup(void);
int permissive_add_tests(CU_pSuite suite);

#endif

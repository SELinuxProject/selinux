#ifndef TEST_USERS_H__
#define TEST_USERS_H__

#include <CUnit/Basic.h>

int users_test_init(void);
int users_test_cleanup(void);
int users_add_tests(CU_pSuite suite);

#endif

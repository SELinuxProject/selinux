#ifndef TEST_OPTIONAL_DEPS_H__
#define TEST_OPTIONAL_DEPS_H__

#include <CUnit/Basic.h>

int optional_deps_test_init(void);
int optional_deps_test_cleanup(void);
int optional_deps_add_tests(CU_pSuite suite);

#endif

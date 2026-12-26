#ifndef TEST_LINK_PACKAGES_H__
#define TEST_LINK_PACKAGES_H__

#include <CUnit/Basic.h>

int link_packages_test_init(void);
int link_packages_test_cleanup(void);
int link_packages_add_tests(CU_pSuite suite);

#endif

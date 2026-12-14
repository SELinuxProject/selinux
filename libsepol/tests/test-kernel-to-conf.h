#ifndef TEST_KERNEL_TO_CONF_H__
#define TEST_KERNEL_TO_CONF_H__

#include <CUnit/Basic.h>

int kernel_to_conf_test_init(void);
int kernel_to_conf_test_cleanup(void);
int kernel_to_conf_add_tests(CU_pSuite suite);

#endif

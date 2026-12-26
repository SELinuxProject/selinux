#ifndef TEST_MODULE_TO_CIL_REQUIRE_H__
#define TEST_MODULE_TO_CIL_REQUIRE_H__

#include <CUnit/Basic.h>

int module_to_cil_require_test_init(void);
int module_to_cil_require_test_cleanup(void);
int module_to_cil_require_add_tests(CU_pSuite suite);

#endif

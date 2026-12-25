/* SPDX-License-Identifier: LGPL-2.1-or-later */

#ifndef __TEST_COMPRESSED_FILE_H__
#define __TEST_COMPRESSED_FILE_H__

#include <CUnit/Basic.h>

int compressed_file_test_init(void);
int compressed_file_test_cleanup(void);
int compressed_file_add_tests(CU_pSuite suite);

#endif

#ifndef _SEPOL_POLICYDB_INTERNAL_H_
#define _SEPOL_POLICYDB_INTERNAL_H_

#include <sepol/policydb.h>
#include <sepol/policydb/policydb.h>

extern const char *const policydb_target_strings[];

/* Convert an expanded MLS level or range to its semantic form. */
extern int mls_level_to_semantic(mls_level_t *l, mls_semantic_level_t *sl);
extern int mls_range_to_semantic(mls_range_t *r, mls_semantic_range_t *sr);
#endif

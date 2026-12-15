#ifndef _SEPOL_NODE_INTERNAL_H_
#define _SEPOL_NODE_INTERNAL_H_

#include <sepol/node_record.h>
#include <sepol/nodes.h>
#include <arpa/inet.h>

/* Writes the address and mask of key as text into addr_str and mask_str,
 * each INET6_ADDRSTRLEN bytes long, for use in messages.  Never fails:
 * an address that cannot be converted is written as "<unknown>". */
void node_key_to_str(const sepol_node_key_t *key,
		     char addr_str[INET6_ADDRSTRLEN],
		     char mask_str[INET6_ADDRSTRLEN]);

#endif

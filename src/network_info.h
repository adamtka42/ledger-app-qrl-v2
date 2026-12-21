#pragma once

#include <stddef.h>
#include <stdint.h>
#include "network.h"

#define NETWORK_CHAIN_ID_LEN   32u
#define NETWORK_SYMBOL_MAX_LEN 8u

typedef struct {
    uint8_t chain_id[NETWORK_CHAIN_ID_LEN];
    char name[NETWORK_NAME_MAX_LEN + 1];
    char symbol[NETWORK_SYMBOL_MAX_LEN + 1];
} network_info_t;

/** Replace the volatile record only after successful validation. Returns an APDU status. */
uint16_t network_info_install(const uint8_t *data, size_t len);

/** Return the verified record for this exact big-endian chain ID, or NULL. */
const network_info_t *network_info_lookup(const uint8_t *chain_id, size_t len);

/** Forget the record on app startup, independently of transaction sessions. */
void network_info_clear(void);

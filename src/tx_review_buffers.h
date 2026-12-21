#pragma once

#include "contract_debug.h"
#include "tx_format.h"

// Only the raw review is live while APDUs are arriving. Its last block is
// consumed before STATE_PARSED lets the final review reuse this storage.
typedef struct {
    contract_debug_t debug;
    char label[16];
    char value[2 * DEBUG_WORD_BYTES + 1];
} raw_review_t;

typedef struct {
    char from_address[1 + ADDRESS_LENGTH * 2 + 1];
    char amount[TX_FORMAT_MAX_AMOUNT_LEN + 5];
    char to_address[1 + ADDRESS_LENGTH * 2 + 1];
    char max_fees[TX_FORMAT_MAX_AMOUNT_LEN + 5];
    char chain_id[TX_FORMAT_MAX_DECIMAL_DIGITS + 1];
    char nonce[21];
    char gas_limit[21];
    char gas_tip_cap[TX_FORMAT_MAX_AMOUNT_LEN + 5];
    char tx_hash[65];
} final_review_t;

typedef union {
    raw_review_t raw;
    final_review_t final;
} tx_review_buffers_t;

_Static_assert(sizeof(raw_review_t) <= sizeof(final_review_t),
               "raw review must fit in the final review buffers");

extern tx_review_buffers_t G_tx_review;

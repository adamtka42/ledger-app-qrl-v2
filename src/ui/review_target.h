#pragma once

#include "token_call.h"

typedef enum { REVIEW_TARGET_TO, REVIEW_TARGET_SPENDER } review_target_role_e;

typedef struct {
    const uint8_t *address;
    review_target_role_e role;
    bool contact_supported;
} review_target_t;

/* New clear-signing profiles must explicitly select their displayed address and
 * opt in to contact support here. Unknown clear calldata is rejected for contact
 * use, so adding NFT/staking cannot silently label a contract as its recipient. */
static inline review_target_t transaction_review_target(const zond_tx_t *tx,
                                                        const token_call_t *call,
                                                        bool blind) {
    review_target_t out = {0};
    if (tx == NULL || call == NULL || tx->to_len != ADDRESS_LENGTH) return out;
    out.address = tx->to;
    switch (call->kind) {
        case TOKEN_CALL_TRANSFER:
        case TOKEN_CALL_TRANSFER_FROM:
            out.address = call->target;
            out.contact_supported = true;
            break;
        case TOKEN_CALL_APPROVE:
            out.address = call->target;
            out.role = REVIEW_TARGET_SPENDER;
            out.contact_supported = true;
            break;
        case TOKEN_CALL_NONE:
            out.contact_supported = !tx->has_data || blind;
            break;
        default:
            break;
    }
    return out;
}

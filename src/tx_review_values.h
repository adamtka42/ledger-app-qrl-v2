#pragma once

#include "contract_call.h"
#include "nft_call.h"
#include "token_call.h"
#include "tx_format.h"

// "Q", the address in hex and a terminator.
#define ADDRESS_TEXT_SIZE (1 + ADDRESS_LENGTH * 2 + 1)
// uint256 has 78 digits. The wider fee product uses TX_FORMAT_MAX_DECIMAL_DIGITS.
#define UINT256_TEXT_SIZE 79

// NBGL retains pointers to these strings until the user decides.
typedef struct {
    char from[ADDRESS_TEXT_SIZE];
    char to[ADDRESS_TEXT_SIZE];
    char contract[ADDRESS_TEXT_SIZE];
    union {
        struct {
            char amount[TX_FORMAT_MAX_AMOUNT_LEN + TOKEN_SYMBOL_MAX + 2];
            char values[CONTRACT_CALL_MAX_FIELDS]
                       [CONTRACT_CALL_LABEL_MAX + 1 + ADDRESS_LENGTH * 2 + 2];
            char labels[CONTRACT_CALL_MAX_FIELDS][CONTRACT_CALL_LABEL_MAX + 4];
        } regular;
        struct {
            char owner[ADDRESS_TEXT_SIZE];
            char ids[NFT_BATCH_MAX][UINT256_TEXT_SIZE];
            char quantities[NFT_BATCH_MAX][UINT256_TEXT_SIZE];
            char receiver_data[2 * NFT_RECEIVER_DATA_MAX + 3];
        } nft;
    };
} tx_review_values_t;

_Static_assert(sizeof(tx_review_values_t) <= sizeof(zond_tx_t),
               "Review exceeds transaction storage");

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "qrvm_abi.h"

#define UTC_DATE_LENGTH        (sizeof("9999-12-31") - 1u)
#define UTC_DATETIME_TEXT_SIZE sizeof("9999-12-31 23:59:59 UTC")

/* Strict calendar rendering, Unix seconds 0..253402300799. No expiry sentinel. */
bool format_utc_datetime(const uint8_t word[ABI_WORD_LEN], char *out, size_t size);

/* Only the exact maximum of the declared unsigned type means Unlimited. */
static inline bool datetime_is_unlimited(const uint8_t word[ABI_WORD_LEN], uint16_t bits) {
    if (word == NULL || bits == 0 || bits > 256 || bits % 8 != 0) return false;
    const size_t start = ABI_WORD_LEN - bits / 8;
    for (size_t i = 0; i < ABI_WORD_LEN; i++) {
        if (word[i] != (i < start ? 0 : 0xff)) return false;
    }
    return true;
}

/* Signed DATETIME fields use the maximum sentinel and a two-line UTC date. */
bool format_review_datetime(const uint8_t word[ABI_WORD_LEN],
                            uint16_t bits,
                            char *out,
                            size_t size);

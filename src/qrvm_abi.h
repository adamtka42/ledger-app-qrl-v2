#pragma once

/* QRVM ABI calldata: a four-byte selector followed by 64-byte argument words. */

#include <stddef.h>
#include <stdint.h>

#include "call_checks.h"
#include "tx_types.h"

#define ABI_SELECTOR_LEN 4
#define ABI_WORD_LEN     64

/* Length of a selector followed by n argument words. */
#define ABI_CALLDATA_LEN(n) (ABI_SELECTOR_LEN + (n) * ABI_WORD_LEN)

/* A uint256 fills the low MAX_FIELD_SIZE bytes of its word. */
#define ABI_UINT256_OFFSET (ABI_WORD_LEN - MAX_FIELD_SIZE)

_Static_assert(ABI_WORD_LEN == ADDRESS_LENGTH, "an address fills one ABI word");

/* Argument word i of calldata that starts with a selector. */
static inline const uint8_t *abi_arg(const uint8_t *calldata, size_t i) {
    return calldata + ABI_SELECTOR_LEN + i * ABI_WORD_LEN;
}

/* Dynamic offsets and lengths in supported calls fit in two bytes.
 * Reject high bits before narrowing, even when the low bytes look valid. */
static inline bool abi_small_word(const uint8_t *word, size_t *value) {
    if (!all_zero(word, ABI_WORD_LEN - 2)) return false;
    *value = ((size_t) word[ABI_WORD_LEN - 2] << 8) | word[ABI_WORD_LEN - 1];
    return true;
}

/* Consume a dynamic tail at the next canonical word, never at an unchecked
 * host-supplied offset. Offsets are relative to the end of the selector.
 * Arrays contain single-word elements. A bytes payload is rounded up to
 * whole words. Advance the cursor only if the entire tail fits. */
static inline bool abi_take_tail(const uint8_t *data,
                                 size_t words,
                                 size_t *next,
                                 size_t index,
                                 bool array,
                                 size_t *length) {
    size_t offset;
    if (index >= *next || *next >= words || !abi_small_word(abi_arg(data, index), &offset) ||
        offset != *next * ABI_WORD_LEN || !abi_small_word(abi_arg(data, *next), length))
        return false;
    const size_t first = *next + 1;
    size_t count = array ? *length : (*length + ABI_WORD_LEN - 1) / ABI_WORD_LEN;
    if (count > words - first) return false;
    *next = first + count;
    return true;
}

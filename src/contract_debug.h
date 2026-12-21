#pragma once

#include "tx_types.h"

// QRVM ABI. A word can be part of a larger argument or a dynamic offset.
#define DEBUG_SELECTOR_BYTES 4u
#define DEBUG_WORD_BYTES     64u

typedef struct {
    // At most one unfinished word plus one short APDU. Never retain APDU pointers.
    uint8_t bytes[DEBUG_WORD_BYTES - 1 + UINT8_MAX];
    uint32_t offset;  /// calldata bytes already reviewed
    uint16_t length;  /// buffered bytes, including any incomplete word
    uint16_t ready;   /// bytes ready to review
    uint8_t rows;
    bool enabled;
} contract_debug_t;

/** Copy only the overlap of a parsed chunk with the RLP data payload. */
bool contract_debug_feed(contract_debug_t *debug,
                         const tx_stream_t *stream,
                         const uint8_t *chunk,
                         size_t length);

/** Return a selector, word or partial final block, in original byte order. */
size_t contract_debug_row(const contract_debug_t *debug,
                          uint8_t index,
                          const uint8_t **bytes,
                          uint32_t *offset);

/** Discard confirmed bytes, retaining a possible incomplete word. */
void contract_debug_advance(contract_debug_t *debug);

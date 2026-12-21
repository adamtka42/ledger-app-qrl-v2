#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "keccak256.h"

#ifdef SCREEN_SIZE_WALLET
#define PERSONAL_MESSAGE_MAX_LEN        2048
#define PERSONAL_MESSAGE_HEX_PAGE_BYTES 48
#else
#define PERSONAL_MESSAGE_MAX_LEN        1024
#define PERSONAL_MESSAGE_HEX_PAGE_BYTES 16
#endif
#define PERSONAL_MESSAGE_MAX_NEWLINES 32
#define PERSONAL_MESSAGE_MAX_PARTS    96

typedef size_t (*personal_message_page_length_t)(char *text);

typedef struct {
    // Extra bytes allow in-place NUL separation for review, after hashing completes.
    char text[PERSONAL_MESSAGE_MAX_LEN + PERSONAL_MESSAGE_MAX_PARTS + 1];
    uint32_t expected_len;
    size_t received_len;
    size_t newlines;
    bool finished;
    uint8_t review_parts;
    bool show_hex;
    // Hashing ends before review. Only one representation is needed at a time.
    union {
        keccak256_ctx hash_ctx;
        uint16_t offsets[PERSONAL_MESSAGE_MAX_PARTS];
        char hex_page[2 * PERSONAL_MESSAGE_HEX_PAGE_BYTES + 1];
    };
    uint8_t digest[32];
} personal_message_t;

/* Hash the QRL personal-sign prefix and decimal byte length, then receive text. */
bool personal_message_init(personal_message_t *message, uint32_t length);
/* Hash the exact bytes. Select hex review for the entire message if necessary. */
bool personal_message_feed(personal_message_t *message, const uint8_t *data, size_t length);
/* Finalize only when exactly the declared number of bytes has arrived. */
bool personal_message_finish(personal_message_t *message);
/* Prepare mandatory pages after hashing. A NULL selector disables layout checks
 * for host tests only. A non-NULL selector returns the number of bytes that fit. */
bool personal_message_prepare_review(personal_message_t *message,
                                     size_t *count,
                                     personal_message_page_length_t page_length);

/* Get a zero-based review page. A hex page is valid until the next lookup. */
const char *personal_message_page(personal_message_t *message, size_t index);

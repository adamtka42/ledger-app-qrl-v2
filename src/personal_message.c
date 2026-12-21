#include "personal_message.h"

#include <string.h>

_Static_assert(PERSONAL_MESSAGE_MAX_PARTS * sizeof(uint16_t) <= sizeof(keccak256_ctx),
               "review offsets exceed the hash workspace");
_Static_assert(2 * PERSONAL_MESSAGE_HEX_PAGE_BYTES + 1 <= sizeof(keccak256_ctx),
               "hex review exceeds the hash workspace");
_Static_assert(PERSONAL_MESSAGE_MAX_LEN <=
                   PERSONAL_MESSAGE_HEX_PAGE_BYTES * PERSONAL_MESSAGE_MAX_PARTS,
               "maximum binary message needs too many pages");

bool personal_message_init(personal_message_t *message, uint32_t length) {
    if (message == NULL) return false;
    memset(message, 0, sizeof(*message));
    if (length > PERSONAL_MESSAGE_MAX_LEN) return false;
    message->expected_len = length;
    static const uint8_t prefix[] =
        "\x19"
        "QRL Signed Message:\n";
    char decimal[10];
    size_t pos = sizeof(decimal);
    uint32_t remaining = length;
    do {
        decimal[--pos] = (char) ('0' + remaining % 10);
        remaining /= 10;
    } while (remaining != 0);
    keccak256_init(&message->hash_ctx);
    keccak256_absorb(&message->hash_ctx, prefix, sizeof(prefix) - 1);
    keccak256_absorb(&message->hash_ctx, (const uint8_t *) decimal + pos, sizeof(decimal) - pos);
    return true;
}

/* Received bytes so far are consistent with the announced length. */
static bool message_accepts(const personal_message_t *message, size_t length) {
    return !message->finished && message->expected_len <= PERSONAL_MESSAGE_MAX_LEN &&
           message->received_len <= message->expected_len &&
           length <= message->expected_len - message->received_len;
}

static bool message_is_complete(const personal_message_t *message) {
    return message->expected_len <= PERSONAL_MESSAGE_MAX_LEN &&
           message->received_len == message->expected_len;
}

bool personal_message_feed(personal_message_t *message, const uint8_t *data, size_t length) {
    if (message == NULL || (data == NULL && length != 0) || !message_accepts(message, length))
        return false;
    // Never use a C string operation on unclassified input. A late NUL or a
    // non-ASCII byte changes the review of every chunk, including earlier ones.
    for (size_t i = 0; i < length && !message->show_hex; i++) {
        if (data[i] == '\n') {
            message->show_hex = ++message->newlines > PERSONAL_MESSAGE_MAX_NEWLINES;
        } else {
            message->show_hex = data[i] < 0x20 || data[i] > 0x7e;
        }
    }
    if (length != 0) {
        memcpy(message->text + message->received_len, data, length);
        keccak256_absorb(&message->hash_ctx, data, length);
    }
    message->received_len += length;
    return true;
}

bool personal_message_finish(personal_message_t *message) {
    if (message == NULL || message->finished || !message_is_complete(message)) return false;
    keccak256_finalize(&message->hash_ctx);
    keccak256_squeeze(&message->hash_ctx, message->digest);
    keccak256_clear(&message->hash_ctx);
    message->finished = true;
    return true;
}

// Format only the requested page. The source buffer can contain embedded NULs.
static void format_hex_page(personal_message_t *message, size_t index) {
    static const char digits[] = "0123456789abcdef";
    const size_t start = index * PERSONAL_MESSAGE_HEX_PAGE_BYTES;
    size_t len = message->expected_len - start;
    if (len > PERSONAL_MESSAGE_HEX_PAGE_BYTES) len = PERSONAL_MESSAGE_HEX_PAGE_BYTES;
    for (size_t i = 0; i < len; i++) {
        uint8_t byte = (uint8_t) message->text[start + i];
        message->hex_page[2 * i] = digits[byte >> 4];
        message->hex_page[2 * i + 1] = digits[byte & 15];
    }
    message->hex_page[2 * len] = '\0';
}

const char *personal_message_page(personal_message_t *message, size_t index) {
    if (!message || index >= message->review_parts) return NULL;
    if (message->show_hex) {
        format_hex_page(message, index);
        return message->hex_page;
    }
    return message->text + message->offsets[index];
}

static bool prepare_text(personal_message_t *message, personal_message_page_length_t page_length) {
    uint16_t *offsets = message->offsets;
    size_t pos = 0, parts = 0;
    do {
        if (parts >= PERSONAL_MESSAGE_MAX_PARTS) return false;
        offsets[parts] = (uint16_t) pos;
        size_t length = message->expected_len - pos;
        if (length > 0 && page_length != NULL) {
            length = page_length(message->text + pos);
            if (length == 0 || length > message->expected_len - pos) return false;
        }
        parts++;
        pos += length;
    } while (pos < message->expected_len);
    // Move from the end so inserting terminators never overwrites unread text.
    size_t end = message->expected_len;
    for (size_t i = parts; i-- > 0;) {
        const size_t start = offsets[i];
        memmove(message->text + start + i, message->text + start, end - start);
        message->text[end + i] = '\0';
        offsets[i] = (uint16_t) (start + i);
        end = start;
    }
    message->review_parts = (uint8_t) parts;
    return true;
}

bool personal_message_prepare_review(personal_message_t *message,
                                     size_t *count,
                                     personal_message_page_length_t page_length) {
    if (count == NULL) return false;
    *count = 0;
    if (!message || !message->finished || message->review_parts || !message_is_complete(message))
        return false;
    if (message->show_hex) {
        size_t parts = (message->expected_len + PERSONAL_MESSAGE_HEX_PAGE_BYTES - 1) /
                       PERSONAL_MESSAGE_HEX_PAGE_BYTES;
        // Never allow NBGL to hide a suffix behind an optional details view.
        for (size_t i = 0; i < parts; i++) {
            format_hex_page(message, i);
            if (page_length && page_length(message->hex_page) != strlen(message->hex_page))
                return false;
        }
        message->review_parts = (uint8_t) parts;
    } else if (!prepare_text(message, page_length)) {
        return false;
    }
    *count = message->review_parts;
    return true;
}

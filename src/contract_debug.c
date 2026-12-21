#include "contract_debug.h"

#include <string.h>

bool contract_debug_feed(contract_debug_t *debug,
                         const tx_stream_t *stream,
                         const uint8_t *chunk,
                         size_t length) {
    if (debug->ready || length > UINT8_MAX || length > stream->total_len) return false;
    if (!stream->data_len) return true;
    const uint32_t start = stream->total_len - (uint32_t) length;
    const uint32_t end = stream->data_start + stream->data_len;
    const uint32_t first = start > stream->data_start ? start : stream->data_start;
    const uint32_t last = stream->total_len < end ? stream->total_len : end;
    if (first >= last) return true;
    const size_t count = last - first;
    if (debug->offset + debug->length != first - stream->data_start ||
        debug->length + count > sizeof(debug->bytes))
        return false;
    memcpy(debug->bytes + debug->length, chunk + (first - start), count);
    debug->length += count;

    // Hold a split selector or word until it is complete. At the end of data
    // show the exact remaining bytes without padding, even for non-ABI calls.
    while (debug->ready < debug->length) {
        size_t size = debug->offset + debug->ready == 0 ? DEBUG_SELECTOR_BYTES : DEBUG_WORD_BYTES;
        size_t remaining = debug->length - debug->ready;
        if (remaining < size && last < end) break;
        debug->ready += remaining < size ? remaining : size;
        debug->rows++;
    }
    return true;
}

size_t contract_debug_row(const contract_debug_t *debug,
                          uint8_t index,
                          const uint8_t **bytes,
                          uint32_t *offset) {
    if (index >= debug->rows) return 0;
    size_t pos = index * DEBUG_WORD_BYTES;
    if (!debug->offset && index) pos = DEBUG_SELECTOR_BYTES + (index - 1u) * DEBUG_WORD_BYTES;
    if (pos >= debug->ready) return 0;
    *bytes = debug->bytes + pos;
    *offset = debug->offset + pos;
    size_t size = *offset == 0 ? DEBUG_SELECTOR_BYTES : DEBUG_WORD_BYTES;
    size_t remaining = debug->ready - pos;
    return remaining < size ? remaining : size;
}

void contract_debug_advance(contract_debug_t *debug) {
    debug->offset += debug->ready;
    debug->length -= debug->ready;
    memmove(debug->bytes, debug->bytes + debug->ready, debug->length);
    debug->ready = 0;
    debug->rows = 0;
}

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <assert.h>

#include "tx_stream.h"

/*
 * The first input byte selects the APDU chunk size (1..255); the rest of the
 * input is fed to the streaming parser in chunks of that size, so RLP headers
 * and payloads get split at arbitrary boundaries.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    tx_stream_t s;
    zond_tx_t tx;

    if (size == 0) {
        return 0;
    }
    size_t chunk = (size_t) (data[0] % 255) + 1;
    data++;
    size--;

    tx_stream_t whole_stream;
    zond_tx_t whole_tx;
    tx_stream_init(&whole_stream, &whole_tx);
    const tx_stream_status_e whole = tx_stream_feed(&whole_stream, &whole_tx, data, size);
    tx_stream_status_e status = TX_STREAM_PROCESSING;
    tx_stream_init(&s, &tx);
    while (size > 0) {
        size_t n = size < chunk ? size : chunk;
        status = tx_stream_feed(&s, &tx, data, n);
        if (status == TX_STREAM_ERROR) {
            break;
        }
        data += n;
        size -= n;
    }
    assert(status == whole);
    if (status == TX_STREAM_FINISHED) {
        assert(memcmp(&tx, &whole_tx, sizeof(tx)) == 0);
        assert(tx.has_access_list == (tx.access_list_addresses != 0));
        assert(tx.access_list_storage_keys == 0 || tx.access_list_addresses != 0);
    }
    return 0;
}

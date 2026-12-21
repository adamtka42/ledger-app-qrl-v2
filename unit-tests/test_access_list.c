#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <string.h>
#include <cmocka.h>

#include "tx_stream.h"

#define CAPACITY (TX_MAX_TOTAL_LEN + 2048)
static uint8_t access[CAPACITY], raw[CAPACITY], body[CAPACITY], key_payload[CAPACITY];
static const size_t chunks[] = {1, 2, 3, 5, 7, 31, 64, 255, 4096};

static size_t header(uint8_t *out, bool list, size_t len) {
    const uint8_t base = list ? 0xc0 : 0x80;
    if (len < 56) {
        out[0] = (uint8_t) (base + len);
        return 1;
    }
    size_t bytes = 0;
    for (size_t value = len; value != 0; value >>= 8) bytes++;
    out[0] = (uint8_t) (base + 55 + bytes);
    for (size_t i = 0; i < bytes; i++) out[1 + i] = (uint8_t) (len >> (8 * (bytes - i - 1)));
    return 1 + bytes;
}

static size_t item(uint8_t *out, bool list, const uint8_t *value, size_t len) {
    size_t n = header(out, list, len);
    memcpy(out + n, value, len);
    return n + len;
}

static size_t transaction(const uint8_t *list, size_t len) {
    const uint8_t prefix[] = {1, 0x80, 0x80, 1, 0x83, 7, 0xa1, 0x20, 0xb8, 64};
    size_t n = sizeof(prefix);
    memcpy(body, prefix, n);
    memset(body + n, 0x22, ADDRESS_LENGTH);
    n += ADDRESS_LENGTH;
    body[n++] = 1;     // native value
    body[n++] = 0x80;  // empty calldata
    assert_true(n + len + 5 < sizeof(body));
    memcpy(body + n, list, len);
    n += len;
    memcpy(body + n, (uint8_t[]) {0x83, 1, 0, 0, 0x80}, 5);
    n += 5;
    raw[0] = 2;
    return 1 + item(raw + 1, true, body, n);
}

static size_t access_list(size_t entries, size_t keys) {
    uint8_t h[3];
    const size_t keys_bytes = keys * 33;
    const size_t keys_header = header(h, true, keys_bytes);
    const size_t tuple_bytes = 66 + keys_header + keys_bytes;
    const size_t tuple_header = header(h, true, tuple_bytes);
    const size_t payload = entries * (tuple_header + tuple_bytes);
    size_t n = header(access, true, payload);
    assert_true(n + payload < sizeof(access));
    for (size_t e = 0; e < entries; e++) {
        n += header(access + n, true, tuple_bytes);
        access[n++] = 0xb8;
        access[n++] = 64;
        memset(access + n, 0x33, ADDRESS_LENGTH);
        n += ADDRESS_LENGTH;
        n += header(access + n, true, keys_bytes);
        for (size_t k = 0; k < keys; k++) {
            access[n++] = 0xa0;
            memset(access + n, 0x44, 32);
            n += 32;
        }
    }
    return n;
}

static tx_stream_status_e feed(tx_stream_t *s, zond_tx_t *tx, size_t len, size_t chunk) {
    tx_stream_status_e status = TX_STREAM_PROCESSING;
    for (size_t pos = 0; pos < len; pos += chunk) {
        const size_t n = chunk < len - pos ? chunk : len - pos;
        status = tx_stream_feed(s, tx, raw + pos, n);
        if (status == TX_STREAM_ERROR) break;
    }
    return status;
}

static void rejected(size_t list_len) {
    const size_t len = transaction(access, list_len);
    for (size_t c = 0; c < sizeof(chunks) / sizeof(chunks[0]); c++) {
        tx_stream_t s;
        zond_tx_t tx;
        tx_stream_init(&s, &tx);
        assert_int_equal(feed(&s, &tx, len, chunks[c]), TX_STREAM_ERROR);
        // Failure is sticky, even for a subsequently well-formed transaction.
        assert_int_equal(tx_stream_feed(&s, &tx, raw, 1), TX_STREAM_ERROR);
    }
}

static void test_valid_lists_and_chunk_boundaries(void **state) {
    (void) state;
    const size_t cases[][2] =
        {{0, 0}, {1, 0}, {1, 1}, {2, 2}, {10, 0}, {1, 96}, {1, 1980}, {940, 0}};
    for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        const size_t entries = cases[c][0], keys = cases[c][1];
        const size_t al_len = access_list(entries, keys);
        const size_t len = transaction(access, al_len);
        assert_true(len <= TX_MAX_TOTAL_LEN);
        for (size_t split = 0; split < sizeof(chunks) / sizeof(chunks[0]); split++) {
            tx_stream_t s;
            zond_tx_t tx;
            tx_stream_init(&s, &tx);
            assert_int_equal(feed(&s, &tx, len, chunks[split]), TX_STREAM_FINISHED);
            assert_int_equal(tx.access_list_addresses, entries);
            assert_int_equal(tx.access_list_storage_keys, entries * keys);
            assert_int_equal(tx.has_access_list, entries != 0);
            assert_memory_equal(tx.descriptor, ((uint8_t[]) {1, 0, 0}), 3);
            assert_int_equal(s.list_remaining, 0);
        }
        // Try every APDU split for the smaller vectors, not just fixed chunk sizes.
        if (len < 500) {
            for (size_t split = 1; split < len; split++) {
                tx_stream_t s;
                zond_tx_t tx;
                tx_stream_init(&s, &tx);
                assert_int_equal(tx_stream_feed(&s, &tx, raw, split), TX_STREAM_PROCESSING);
                assert_int_equal(tx_stream_feed(&s, &tx, raw + split, len - split),
                                 TX_STREAM_FINISHED);
                assert_int_equal(tx.access_list_addresses, entries);
                assert_int_equal(tx.access_list_storage_keys, entries * keys);
            }
        }
    }
    // Repeated addresses and storage keys above are deliberately accepted and counted.
    size_t len = access_list(950, 0);
    rejected(len);  // larger than the existing whole-transaction cap
}

static void test_invalid_shapes(void **state) {
    (void) state;
    const uint8_t cases[][4] = {
        {0x80},
        {0x00},
        {0xc1, 0x80},
        {0xc1, 1},
        {0xc1, 0xc0},
        {0xc1, 0xf8},
        {0xf8, 1, 0xc0},
        {0xc2, 0xf8, 0x40},
        {0xc2, 0xc1, 0xc0},
    };
    const size_t lengths[] = {1, 1, 2, 2, 2, 2, 3, 3, 3};
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        memcpy(access, cases[i], lengths[i]);
        rejected(lengths[i]);
    }
}

static void test_entry_encoded_as_bytes(void **state) {
    (void) state;
    // A 64-byte address forces long-form RLP. Change only the tuple's type.
    size_t len = access_list(1, 0);
    assert_int_equal(access[2], 0xf8);
    assert_int_equal(access[3], 0x43);
    access[2] = 0xb8;
    rejected(len);

    // A short string cannot fit the address, even with no keys.
    const uint8_t short_entry[] = {0xc3, 0x82, 0x80, 0xc0};
    memcpy(access, short_entry, sizeof(short_entry));
    rejected(sizeof(short_entry));
}

static void test_invalid_tuple_fields(void **state) {
    (void) state;
    for (unsigned mutation = 0; mutation < 21; mutation++) {
        uint8_t address[80], keys[100], tuple[220], value[80];
        memset(value, 0, sizeof(value));
        size_t a = item(address, false, value, ADDRESS_LENGTH);
        size_t key = item(key_payload, false, value, 32);
        size_t k = item(keys, true, key_payload, key);
        bool extra = false;
        switch (mutation) {
            case 0:
                a = item(address, false, value, 0);
                break;
            case 1:
                a = item(address, false, value, 20);
                break;
            case 2:
                a = item(address, false, value, 63);
                break;
            case 3:
                a = item(address, false, value, 65);
                break;
            case 4:
                a = item(address, true, value, 64);
                break;
            case 5:
                memmove(address + 3, address + 2, 64);
                memcpy(address, (uint8_t[]) {0xb9, 0, 64}, 3);
                a++;
                break;
            case 6:
                keys[0] = 0x80;
                k = 1;
                break;
            case 7:
                keys[0] = 1;
                k = 1;
                break;
            case 8:
                keys[0] = 0xa1;
                break;  // key list encoded as a string
            case 9:
                key = item(key_payload, false, value, 0);
                break;
            case 10:
                key_payload[0] = 1;
                key = 1;
                break;
            case 11:
                key = item(key_payload, false, value, 31);
                break;
            case 12:
                key = item(key_payload, false, value, 33);
                break;
            case 13:
                key = item(key_payload, false, value, 64);
                break;
            case 14:
                key = item(key_payload, true, value, 32);
                break;
            case 15:
                key_payload[0] = 0xb8;
                key_payload[1] = 32;
                memcpy(key_payload + 2, value, 32);
                key = 34;
                break;
            case 16:
                key_payload[0] = 0xb9;
                key_payload[1] = 0;
                key_payload[2] = 32;
                memcpy(key_payload + 3, value, 32);
                key = 35;
                break;
            case 17:
                key_payload[0] = 0xb8;
                key = 1;
                break;  // unfinished key header
            case 18:
                extra = true;
                break;
            case 19:
                k = 0;
                break;  // missing key list
            case 20:
                keys[0] = 0xf8;
                keys[1] = 0;
                k = 2;
                break;
        }
        if (mutation >= 9 && mutation <= 17) k = item(keys, true, key_payload, key);
        memcpy(tuple, address, a);
        memcpy(tuple + a, keys, k);
        size_t n = a + k;
        if (extra) tuple[n++] = 0x80;
        n = item(body, true, tuple, n);
        n = item(access, true, body, n);
        rejected(n);
    }
}

static void test_nested_lengths_and_reset(void **state) {
    (void) state;
    // Canonical reference: f8 66 f8 64 b8 40 <64B address> e1 a0 <32B key>.
    const size_t indexes[] = {3, 3, 70, 70, 71, 71};
    const uint8_t values[] = {99, 101, 0xe0, 0xe2, 0x9f, 0xa1};
    for (size_t i = 0; i < sizeof(indexes) / sizeof(indexes[0]); i++) {
        const size_t len = access_list(1, 1);
        access[indexes[i]] = values[i];
        rejected(len);
    }
    tx_stream_t s;
    zond_tx_t tx;
    access[0] = 0xc1;
    access[1] = 0xc0;
    size_t len = transaction(access, 2);
    tx_stream_init(&s, &tx);
    assert_int_equal(feed(&s, &tx, len, 1), TX_STREAM_ERROR);
    len = access_list(2, 2);
    len = transaction(access, len);
    tx_stream_init(&s, &tx);
    assert_int_equal(feed(&s, &tx, len, 1), TX_STREAM_FINISHED);
    assert_int_equal(tx.access_list_addresses, 2);
    assert_int_equal(tx.access_list_storage_keys, 4);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_valid_lists_and_chunk_boundaries),
        cmocka_unit_test(test_invalid_shapes),
        cmocka_unit_test(test_entry_encoded_as_bytes),
        cmocka_unit_test(test_invalid_tuple_fields),
        cmocka_unit_test(test_nested_lengths_and_reset),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

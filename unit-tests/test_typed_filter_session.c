#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "permit.h"
#include <cmocka.h>
#include "cx.h"
#include "globals.h"
#include "sw.h"
#include "typed_data_filters.h"
#include "handler/provide_typed_filter.h"

global_ctx_t G_context;
const internal_storage_t N_storage_real = {0};
static internal_storage_t mock_storage;
static unsigned resets, hashes, checks;
static uint16_t status;
static enum { GOOD, HASH_FAIL, KEY_FAIL, SIGNATURE_FAIL } fault;

void *test_pic(const void *p) {
    return p == &N_storage_real ? &mock_storage : (void *) p;
}

void nvm_write(void *out, const void *in, size_t n) {
    if (in)
        memmove(out, in, n);
    else
        memset(out, 0, n);
}

void reset_request_context(void) {
    resets++;
    typed_data_storage_clear();
    memset(&G_context, 0, sizeof(G_context));
    mock_storage.is_sending_signature = 0;
}

int io_send_sw(uint16_t sw) {
    status = sw;
    return sw;
}

size_t cx_hash_sha256(const uint8_t *bytes, size_t n, uint8_t *out, size_t size) {
    hashes++;
    assert_true(n > sizeof(TYPED_FILTER_DOMAIN) - 1);
    assert_memory_equal(bytes, TYPED_FILTER_DOMAIN, sizeof(TYPED_FILTER_DOMAIN) - 1);
    assert_int_equal(size, 32);
    memset(out, 0x55, size);
    return fault == HASH_FAIL ? 0 : size;
}

cx_err_t cx_ecfp_init_public_key_no_throw(uint32_t curve,
                                          const uint8_t *key,
                                          size_t n,
                                          cx_ecfp_public_key_t *out) {
    assert_int_equal(curve, CX_CURVE_SECP256R1);
    assert_int_equal(n, 65);
    assert_int_equal(key[0], 4);
    out->marker = 1;
    return fault == KEY_FAIL ? CX_INTERNAL_ERROR : CX_OK;
}

bool cx_ecdsa_verify_no_throw(const cx_ecfp_public_key_t *key,
                              const uint8_t *digest,
                              size_t n,
                              const uint8_t *sig,
                              size_t size) {
    checks++;
    assert_int_equal(key->marker, 1);
    assert_int_equal(n, 32);
    assert_int_equal(digest[0], 0x55);
    assert_int_equal(sig[0], 0x30);
    assert_true(size >= DER_ECDSA_SIG_MIN_LEN && size <= DER_ECDSA_SIG_MAX_LEN);
    assert_int_equal(sig[1] + 2, size);
    return fault != SIGNATURE_FAIL;
}

static size_t packet(uint8_t *bytes, char index) {
    memset(bytes, 0, 255);
    bytes[0] = 1;
    size_t n = TYPED_FILTER_PREFIX_LEN;
    const uint8_t field[] = {2, 'f', (uint8_t) index, TYPED_FILTER_RAW, 5, 'L', 'a', 'b', 'e', 'l'};
    memcpy(bytes + n, field, sizeof(field));
    n += sizeof(field);
    const uint8_t sig[] = {0x30, 6, 2, 1, 1, 2, 1, 1};
    memcpy(bytes + n, sig, sizeof(sig));
    return n + sizeof(sig);
}

static void setup(void) {
    reset_request_context();
    hashes = checks = resets = 0;
    fault = GOOD;
    G_context.req_type = CONFIRM_TYPED_DATA;
    G_context.state = STATE_RECEIVING;
    assert_true(typed_data_session_init(&G_context.typed_data, 100));
}

static void discarded(uint16_t expected) {
    assert_int_equal(status, expected);
    assert_int_equal(resets, 1);
    assert_int_equal(G_context.state, STATE_NONE);
    assert_null(typed_data_filters());
    assert_false(mock_storage.is_sending_signature);
}

static void test_authentication_and_lifecycle(void **unused) {
    (void) unused;
    uint8_t bytes[255];
    size_t n = packet(bytes, '0');
    assert_int_equal(PROVIDE_TYPED_FILTER, 0x13);
#ifndef TYPED_FILTER_TEST_KEY
    setup();
    handler_provide_typed_filter(bytes, n, 0, 0);
    discarded(SW_TYPED_FILTER_NO_ISSUER);
    assert_int_equal(hashes, 0);
#else
    setup();
    handler_provide_typed_filter(bytes, n, 0, 0);
    assert_int_equal(status, SW_OK);
    assert_int_equal(hashes, 1);
    assert_int_equal(checks, 1);
    assert_int_equal(G_context.typed_data.filter_count, 1);
    assert_int_equal(typed_data_filters()->count, 1);
    handler_provide_typed_filter(bytes, n, 0, 0);
    discarded(SW_TYPED_FILTER_INVALID);
    for (unsigned failure = HASH_FAIL; failure <= SIGNATURE_FAIL; failure++) {
        setup();
        fault = failure;
        mock_storage.is_sending_signature = 1;
        handler_provide_typed_filter(bytes, n, 0, 0);
        discarded(SW_TYPED_FILTER_UNTRUSTED);
    }
    setup();
    for (unsigned i = 0; i < TYPED_FILTER_MAX_COUNT; i++) {
        n = packet(bytes, '0' + i);
        handler_provide_typed_filter(bytes, n, 0, 0);
        assert_int_equal(status, SW_OK);
    }
    n = packet(bytes, '9');
    handler_provide_typed_filter(bytes, n, 0, 0);
    discarded(SW_TYPED_FILTER_INVALID);
#endif
}

static void test_state_errors(void **unused) {
    (void) unused;
    uint8_t bytes[255];
    size_t n = packet(bytes, '0');
    for (unsigned change = 0; change < 5; change++) {
        setup();
        if (change == 0) G_context.req_type = CONFIRM_TRANSACTION;
        if (change == 1) G_context.state = STATE_PARSED;
        if (change == 2) {
            uint8_t b = 1;
            assert_true(typed_data_session_feed(&G_context.typed_data, &b, 1));
        }
        handler_provide_typed_filter(bytes, n, change == 3 ? 1 : 0, change == 4 ? 1 : 0);
        discarded(change < 3 ? SW_BAD_STATE : SW_WRONG_P1P2);
        assert_int_equal(hashes, 0);
    }
    setup();
    handler_provide_typed_filter(bytes, n - 1, 0, 0);
    discarded(SW_TYPED_FILTER_INVALID);
}

#ifdef TYPED_FILTER_TEST_KEY
static size_t decode(const char *text, uint8_t *out) {
    size_t n = strlen(text) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned b;
        assert_int_equal(sscanf(text + i * 2, "%2x", &b), 1);
        out[i] = b;
    }
    return n;
}

static void test_formats_take_precedence_over_permit(void **unused) {
    (void) unused;
    FILE *f = fopen(TYPED_FILTER_VECTOR_FILE, "r");
    assert_non_null(f);
    char name[40], hash[65], payload[TYPED_DATA_MAX_PAYLOAD * 2 + 1], record[2048];
    bool found = false;
    while (fscanf(f, "%39s %64s %8192s %2047s", name, hash, payload, record) == 4)
        if (strcmp(name, "permit") == 0) {
            found = true;
            break;
        }
    fclose(f);
    assert_true(found);
    uint8_t message[TYPED_DATA_MAX_PAYLOAD], packet[255];
    size_t n = decode(payload, message), packet_len = decode(record, packet);
    setup();
    assert_true(typed_data_session_init(&G_context.typed_data, n));
    handler_provide_typed_filter(packet, packet_len, 0, 0);
    assert_int_equal(status, SW_OK);
    token_metadata_t *metadata = &G_context.typed_data.token_metadata;
    metadata->verified = true;
    metadata->chain_id[31] = 1;
    memset(metadata->contract, 0x22, ADDRESS_LENGTH);
    strcpy(metadata->symbol, "TKN");
    metadata->decimals = 6;
    assert_true(typed_data_session_feed(&G_context.typed_data, message, n));
    assert_true(typed_data_session_finish(&G_context.typed_data, NULL));
    assert_true(G_context.typed_data.filtered);
    assert_int_equal(G_context.typed_data.permit_kind, PERMIT_NONE);
    // Check the stored review itself. Setting filtered alone must not pass.
    const char *review = typed_data_review();
    bool formatted = false;
    for (size_t i = 0; i < G_context.typed_data.pair_count; i++) {
        const typed_review_pair_t *pair = &G_context.typed_data.pairs[i];
        if (strcmp(review + pair->value, "25 TKN") != 0) continue;
        assert_string_equal(review + pair->label, "Value 7");
        formatted = true;
    }
    assert_true(formatted);
    token_metadata_t saved = *metadata;
    assert_true(typed_data_session_init(&G_context.typed_data, n));
    G_context.typed_data.token_metadata = saved;
    assert_true(typed_data_session_feed(&G_context.typed_data, message, n));
    assert_true(typed_data_session_finish(&G_context.typed_data, NULL));
    assert_false(G_context.typed_data.filtered);
    assert_int_equal(G_context.typed_data.permit_kind, PERMIT_LIMITED);
}
#endif

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_authentication_and_lifecycle),
        cmocka_unit_test(test_state_errors),
#ifdef TYPED_FILTER_TEST_KEY
        cmocka_unit_test(test_formats_take_precedence_over_permit),
#endif
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <string.h>
#include <cmocka.h>
#include "globals.h"
#include "request_context.h"
#include "signed_metadata.h"
#include "trusted_name.h"
#include "trusted_name_commands.h"
#include "sw.h"
#include "cx.h"

global_ctx_t G_context;
const internal_storage_t N_storage_real = {0};
static internal_storage_t storage;
static uint16_t status;
static uint8_t reply[32];
static size_t reply_len;
static unsigned random_calls, verify_calls;
static bool random_ok, signature_ok;
void *test_pic(const void *p) {
    assert_ptr_equal(p, &N_storage_real);
    return &storage;
}
void nvm_write(void *dst, const void *src, size_t n) {
    memcpy(dst, src, n);
}
int io_send_sw(uint16_t sw) {
    status = sw;
    reply_len = 0;
    return 0;
}
int io_send_response_pointer(const uint8_t *data, size_t n, uint16_t sw) {
    assert_int_equal(n, 32);
    memcpy(reply, data, n);
    reply_len = n;
    status = sw;
    return 0;
}
cx_err_t cx_get_random_bytes(void *out, size_t n) {
    assert_int_equal(n, 32);
    memset(out, 0xa5, n);
    random_calls++;
    return random_ok ? CX_OK : CX_INTERNAL_ERROR;
}
bool signed_metadata_verify(const uint8_t *key,
                            size_t key_len,
                            const char *domain,
                            size_t domain_len,
                            const uint8_t *data,
                            size_t len,
                            size_t body_len) {
    (void) data;
    verify_calls++;
    assert_int_equal(key_len, 65);
    assert_int_equal(key[0], 4);
    assert_int_equal(domain_len, strlen(TRUSTED_NAME_DOMAIN));
    assert_string_equal(domain, TRUSTED_NAME_DOMAIN);
    assert_int_equal(body_len, len - 8);
    return signature_ok;
}
static void receiving(void) {
    memset(&G_context, 0, sizeof(G_context));
    memset(&storage, 0, sizeof(storage));
    G_context.req_type = CONFIRM_TRANSACTION;
    G_context.state = STATE_RECEIVING;
    random_ok = signature_ok = true;
    random_calls = verify_calls = 0;
    status = 0;
    reply_len = 0;
}
static void reset_expected(void) {
    const global_ctx_t zero = {0};
    assert_memory_equal(&G_context, &zero, sizeof(zero));
    assert_int_equal(storage.is_sending_signature, 0);
}
static size_t payload(uint8_t data[255]) {
    memset(data, 0, 255);
    data[0] = 1;
    data[32] = 1;
    memset(data + 33, 0x11, 64);
    data[97] = 9;
    memcpy(data + 98, "alice.qrl", 9);
    memset(data + 107, 0xa5, 32);
    const uint8_t sig[] = {0x30, 6, 2, 1, 1, 2, 1, 1};
    memcpy(data + 139, sig, 8);
    return 147;
}
static void test_state_guards(void **unused) {
    (void) unused;
    for (unsigned mode = 0; mode < 6; mode++) {
        receiving();
        storage.is_sending_signature = 1;
        switch (mode) {
            case 0:
                G_context.req_type = CONFIRM_ADDRESS;
                break;
            case 1:
                G_context.state = STATE_PARSED;
                break;
            case 2:
                G_context.tx_info.stream.total_len = 1;
                break;
            case 3:
                G_context.tx_info.contact.verified = true;
                break;
            case 4:
                G_context.tx_info.name_challenge_pending = true;
                break;
            default:
                G_context.state = STATE_APPROVED;
                break;
        }
        handler_get_name_challenge(NULL, 0, 0, 0);
        assert_int_equal(status, SW_BAD_STATE);
        reset_expected();
        assert_int_equal(random_calls, 0);
    }
    receiving();
    handler_get_name_challenge(NULL, 0, 1, 0);
    assert_int_equal(status, SW_WRONG_P1P2);
    reset_expected();
    receiving();
    handler_get_name_challenge(NULL, 0, 0, 1);
    assert_int_equal(status, SW_WRONG_P1P2);
    reset_expected();
    receiving();
    handler_get_name_challenge(NULL, 1, 0, 0);
    assert_int_equal(status, SW_WRONG_DATA_LENGTH);
    reset_expected();
    receiving();
    handler_provide_trusted_name(NULL, 0, 0, 0);
    assert_int_equal(status, SW_BAD_STATE);
    reset_expected();
}
#ifdef QNS_NAME_TEST_KEY
static void test_challenge_and_authentication(void **unused) {
    (void) unused;
    uint8_t data[255];
    const size_t n = payload(data);
    receiving();
    handler_get_name_challenge(NULL, 0, 0, 0);
    assert_int_equal(status, SW_OK);
    assert_int_equal(reply_len, 32);
    assert_int_equal(random_calls, 1);
    assert_memory_equal(reply, G_context.tx_info.name_challenge, 32);
    assert_true(G_context.tx_info.name_challenge_pending);
    handler_provide_trusted_name(data, n, 0, 0);
    assert_int_equal(status, SW_OK);
    assert_true(G_context.tx_info.contact.verified);
    assert_true(G_context.tx_info.contact.qns);
    assert_false(G_context.tx_info.name_challenge_pending);
    const uint8_t zero[32] = {0};
    assert_memory_equal(G_context.tx_info.name_challenge, zero, 32);
    assert_int_equal(verify_calls, 1);
    handler_provide_trusted_name(data, n, 0, 0);
    assert_int_equal(status, SW_BAD_STATE);
    reset_expected();
    for (size_t i = 0; i < 32; i++) {
        receiving();
        handler_get_name_challenge(NULL, 0, 0, 0);
        data[107 + i] ^= 1;
        handler_provide_trusted_name(data, n, 0, 0);
        assert_int_equal(status, SW_TRUSTED_NAME_UNTRUSTED);
        assert_int_equal(verify_calls, 0);
        reset_expected();
        data[107 + i] ^= 1;
    }
    receiving();
    handler_get_name_challenge(NULL, 0, 0, 0);
    signature_ok = false;
    handler_provide_trusted_name(data, n, 0, 0);
    assert_int_equal(status, SW_TRUSTED_NAME_UNTRUSTED);
    reset_expected();
    receiving();
    random_ok = false;
    handler_get_name_challenge(NULL, 0, 0, 0);
    assert_int_equal(status, SW_NAME_CHALLENGE_FAIL);
    reset_expected();
    receiving();
    handler_get_name_challenge(NULL, 0, 0, 0);
    handler_provide_trusted_name(data, n - 1, 0, 0);
    assert_int_equal(status, SW_TRUSTED_NAME_INVALID);
    reset_expected();
    receiving();
    handler_get_name_challenge(NULL, 0, 0, 0);
    handler_provide_trusted_name(data, n, 0, 1);
    assert_int_equal(status, SW_WRONG_P1P2);
    reset_expected();
}
#else
static void test_missing_issuer(void **unused) {
    (void) unused;
    receiving();
    handler_get_name_challenge(NULL, 0, 0, 0);
    assert_int_equal(status, SW_TRUSTED_NAME_NO_ISSUER);
    assert_int_equal(random_calls, 0);
    reset_expected();
    uint8_t data[255];
    size_t n = payload(data);
    receiving();
    G_context.tx_info.name_challenge_pending = true;
    handler_provide_trusted_name(data, n, 0, 0);
    assert_int_equal(status, SW_TRUSTED_NAME_NO_ISSUER);
    reset_expected();
}
#endif
int main(void) {
    const struct CMUnitTest tests[] = {cmocka_unit_test(test_state_guards),
#ifdef QNS_NAME_TEST_KEY
                                       cmocka_unit_test(test_challenge_and_authentication)
#else
                                       cmocka_unit_test(test_missing_issuer)
#endif
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

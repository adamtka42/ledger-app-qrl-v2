#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <string.h>
#include <cmocka.h>
#include "os.h"
#include "nbgl_use_case.h"
#include "globals.h"
#include "contact_auth.h"
#include "contact_commands.h"
#include "address_format.h"
#include "request_context.h"
#include "display.h"
#include "sw.h"

const uint8_t C_app_qrl_64px = 0;
global_ctx_t G_context;
const internal_storage_t N_storage_real = {0};
static internal_storage_t storage;
static uint8_t data[CONTACT_BODY_MAX + CONTACT_PROOF_LEN], reply[32];
static size_t len, reply_len;
static uint16_t status;
static unsigned seed_wipes, derives, reviews, homes;
static void (*review_callback)(bool);
static const char *status_text;
static const char *expected_name;
static bool status_success;
enum { OK, DERIVE_FAIL, HMAC_FAIL, ADDRESS_FAIL, DECIMAL_FAIL };
static int fault;

void *test_pic(const void *address) {
    assert_ptr_equal(address, &N_storage_real);
    return &storage;
}
void nvm_write(void *destination, const void *source, size_t length) {
    assert_ptr_equal(destination, &storage.is_sending_signature);
    assert_int_equal(length, 1);
    const global_ctx_t zero = {0};
    assert_memory_equal(&G_context, &zero, sizeof(zero));
    memcpy(destination, source, length);
}
void ui_menu_main(void) {
    homes++;
}
int io_send_sw(uint16_t sw) {
    status = sw;
    reply_len = 0;
    return 0;
}
int io_send_response_pointer(const uint8_t *bytes, size_t n, uint16_t sw) {
    assert_int_equal(n, 32);
    memcpy(reply, bytes, n);
    reply_len = n;
    status = sw;
    return 0;
}
void __real_explicit_bzero(void *buffer, size_t size);
void __wrap_explicit_bzero(void *buffer, size_t size) {
    __real_explicit_bzero(buffer, size);
    const uint8_t *bytes = buffer;
    for (size_t i = 0; i < size; i++) assert_int_equal(bytes[i], 0);
    if (size == 64) seed_wipes++;
}
cx_err_t os_derive_bip32_no_throw(unsigned curve,
                                  const uint32_t *path,
                                  size_t n,
                                  uint8_t *key,
                                  uint8_t *chain) {
    static const uint32_t expected[] = {0x8000002c, 0x800000ee, 0x80000000, 0x80000000, 0x80000000};
    assert_int_equal(curve, CX_CURVE_SECP256K1);
    assert_int_equal(n, 5);
    assert_memory_equal(path, expected, sizeof(expected));
    assert_false(is_valid_zond_bip32_path(path, n));
    assert_null(chain);
    memset(key, 0x55, 64);
    derives++;
    return fault == DERIVE_FAIL ? CX_INTERNAL_ERROR : CX_OK;
}
size_t cx_hmac_sha256(const uint8_t *key,
                      size_t key_len,
                      const uint8_t *message,
                      size_t n,
                      uint8_t *out,
                      size_t out_len) {
    static const char domain[] = CONTACT_PROOF_DOMAIN;
    assert_int_equal(key_len, 32);
    for (size_t i = 0; i < key_len; i++) assert_int_equal(key[i], 0x55);
    assert_int_equal(n, sizeof(domain) - 1 + len);
    assert_memory_equal(message, domain, sizeof(domain) - 1);
    assert_memory_equal(message + sizeof(domain) - 1, data, len);
    assert_int_equal(out_len, 32);
    for (size_t i = 0; i < out_len; i++) out[i] = 0xa5 ^ i;
    return fault == HMAC_FAIL ? 16 : 32;
}
bool __real_format_checksummed_address(const uint8_t *, char *, size_t);
bool __wrap_format_checksummed_address(const uint8_t *in, char *out, size_t n) {
    return fault != ADDRESS_FAIL && __real_format_checksummed_address(in, out, n);
}
bool __real_uint8_array_to_decimal(const uint8_t *, size_t, char *, size_t);
bool __wrap_uint8_array_to_decimal(const uint8_t *in, size_t n, char *out, size_t size) {
    return fault != DECIMAL_FAIL && __real_uint8_array_to_decimal(in, n, out, size);
}
void nbgl_useCaseReviewLight(int type,
                             const nbgl_contentTagValueList_t *pairs,
                             const void *icon,
                             const char *title,
                             const char *subtitle,
                             const char *finish,
                             void (*choice)(bool)) {
    (void) icon;
    (void) subtitle;
    assert_int_equal(type, TYPE_OPERATION | ADDRESS_BOOK_OPERATION);
    assert_string_equal(title, "Approve contact");
    assert_string_equal(finish, "Trust contact");
    assert_int_equal(pairs->nbPairs, 3);
    assert_string_equal(pairs->pairs[0].item, "Name");
    assert_string_equal(pairs->pairs[0].value, expected_name);
    assert_string_equal(pairs->pairs[1].item, "Address");
    char expected_address[130];
    expected_address[0] = 'Q';
    memset(expected_address + 1, '1', 128);
    expected_address[129] = '\0';
    assert_string_equal(pairs->pairs[1].value, expected_address);
    assert_string_equal(pairs->pairs[2].item, "Chain ID");
    assert_string_equal(pairs->pairs[2].value, "1");
    review_callback = choice;
    reviews++;
}
void nbgl_useCaseStatus(const char *text, bool ok, void (*done)(void)) {
    status_text = text;
    status_success = ok;
    assert_ptr_equal(done, ui_menu_main);
}
static void init(void) {
    memset(&G_context, 0, sizeof(G_context));
    memset(&storage, 0, sizeof(storage));
    memset(data, 0, sizeof(data));
    data[0] = 1;
    data[32] = 1;
    memset(data + 33, 0x11, 64);
    data[97] = 5;
    memcpy(data + 98, "Alice", 5);
    len = 103;
    fault = OK;
    status = 0;
    reply_len = 0;
    seed_wipes = derives = reviews = homes = 0;
    status_text = NULL;
    expected_name = "Alice";
    review_callback = NULL;
}
static void receiving(void) {
    reset_request_context();
    G_context.req_type = CONFIRM_TRANSACTION;
    G_context.state = STATE_RECEIVING;
}
static void assert_reset(void) {
    const global_ctx_t zero = {0};
    assert_memory_equal(&G_context, &zero, sizeof(zero));
    assert_int_equal(storage.is_sending_signature, 0);
}
static void test_approval_and_rejection(void **unused) {
    (void) unused;
    init();
    storage.is_sending_signature = 1;
    G_context.state = STATE_APPROVED;
    handler_register_contact(data, len, 0, 0);
    assert_int_equal(reviews, 1);
    assert_int_equal(derives, 0);  // No secret is touched before user approval.
    assert_int_equal(reply_len, 0);
    review_callback(true);
    assert_int_equal(status, SW_OK);
    assert_int_equal(reply_len, 32);
    assert_int_equal(seed_wipes, 1);
    assert_string_equal(status_text, "Contact approved");
    assert_true(status_success);
    assert_reset();
    assert_false(validate_contact(true));
    assert_int_equal(status, SW_BAD_STATE);
    init();
    handler_register_contact(data, len, 0, 0);
    review_callback(false);
    assert_int_equal(status, SW_DENY);
    assert_int_equal(derives, 0);
    assert_string_equal(status_text, "Contact rejected");
    assert_false(status_success);
    assert_reset();
}
static void test_failures(void **unused) {
    (void) unused;
    for (int mode = DERIVE_FAIL; mode <= DECIMAL_FAIL; mode++) {
        init();
        fault = mode;
        handler_register_contact(data, len, 0, 0);
        if (mode == ADDRESS_FAIL || mode == DECIMAL_FAIL) {
            assert_int_equal(
                status,
                mode == ADDRESS_FAIL ? SW_DISPLAY_ADDRESS_FAIL : SW_DISPLAY_AMOUNT_FAIL);
            assert_int_equal(reviews, 0);
            assert_int_equal(homes, 1);
        } else {
            review_callback(true);
            assert_int_equal(status, SW_CONTACT_AUTH_FAIL);
            assert_int_equal(reply_len, 0);
            assert_int_equal(seed_wipes, 1);
            assert_string_equal(status_text, "Contact approval failed");
            assert_false(status_success);
        }
        assert_reset();
    }
}
static void test_provisioning(void **unused) {
    (void) unused;
    init();
    for (size_t i = 0; i < 32; i++) data[len + i] = 0xa5 ^ i;
    receiving();
    handler_provide_contact(data, len + 32, 0, 0);
    assert_int_equal(status, SW_OK);
    assert_true(G_context.tx_info.contact.verified);
    assert_string_equal(G_context.tx_info.contact.name, "Alice");
    assert_int_equal(seed_wipes, 1);
    handler_provide_contact(data, len + 32, 0, 0);
    assert_int_equal(status, SW_BAD_STATE);
    assert_reset();
    for (size_t i = 0; i < 32; i++) {
        receiving();
        data[len + i] ^= 1;
        handler_provide_contact(data, len + 32, 0, 0);
        assert_int_equal(status, SW_CONTACT_UNTRUSTED);
        assert_reset();
        data[len + i] ^= 1;
    }
    receiving();
    G_context.tx_info.stream.total_len = 1;
    handler_provide_contact(data, len + 32, 0, 0);
    assert_int_equal(status, SW_BAD_STATE);
    assert_reset();
    receiving();
    fault = HMAC_FAIL;
    handler_provide_contact(data, len + 32, 0, 0);
    assert_int_equal(status, SW_CONTACT_AUTH_FAIL);
    assert_reset();
}
static void test_parameters(void **unused) {
    (void) unused;
    init();
    handler_register_contact(data, len, 1, 0);
    assert_int_equal(status, SW_WRONG_P1P2);
    assert_reset();
    handler_register_contact(data, len, 0, 1);
    assert_int_equal(status, SW_WRONG_P1P2);
    handler_register_contact(data, len - 1, 0, 0);
    assert_int_equal(status, SW_CONTACT_INVALID);
    assert_reset();
    receiving();
    handler_provide_contact(data, len, 1, 0);
    assert_int_equal(status, SW_WRONG_P1P2);
    receiving();
    handler_provide_contact(NULL, len, 0, 0);
    assert_int_equal(status, SW_CONTACT_INVALID);
    uint8_t a[32] = {0};
    assert_true(contact_proof_equal(a, a));
    assert_false(contact_proof_equal(NULL, a));
    assert_false(contact_proof_equal(a, NULL));
    memset(a, 0x55, sizeof(a));
    assert_false(contact_make_proof(NULL, a));
    for (size_t i = 0; i < sizeof(a); i++) assert_int_equal(a[i], 0);
    assert_false(contact_make_proof(NULL, NULL));
}
static void set_name(const char *name) {
    const size_t n = strlen(name);
    assert_true(n <= CONTACT_NAME_MAX);
    memset(data + CONTACT_BODY_FIXED_LEN, 0, CONTACT_NAME_MAX);
    data[CONTACT_BODY_FIXED_LEN - 1] = n;
    memcpy(data + CONTACT_BODY_FIXED_LEN, name, n);
    len = CONTACT_BODY_FIXED_LEN + n;
    expected_name = name;
}

static void test_reserved_qns_suffix(void **unused) {
    (void) unused;
    for (unsigned variant = 0; variant < 10; variant++) {
        char name[CONTACT_NAME_MAX + 1] = "binance.qrl";
        if (variant < 8) {
            for (size_t i = 0; i < 3; i++) {
                if (variant & (1u << i)) name[8 + i] -= 'a' - 'A';
            }
        } else {
            strcpy(name, variant == 8 ? "a.qrl" : "abcdefghijklmnopqrst.qrl");
        }
        init();
        set_name(name);
        // The shared codec still accepts this body for the QNS path.
        trusted_contact_t parsed;
        assert_true(trusted_contact_parse(data, len, &parsed));
        assert_false(parsed.verified);
        storage.is_sending_signature = 1;
        handler_register_contact(data, len, 0, 0);
        assert_int_equal(status, SW_CONTACT_INVALID);
        assert_int_equal(reviews, 0);
        assert_int_equal(derives, 0);
        assert_reset();

        // The exact proof the mocked authenticator would produce. A previous
        // approval must not bypass the new personal-contact namespace policy.
        init();
        set_name(name);
        for (size_t i = 0; i < CONTACT_PROOF_LEN; i++) data[len + i] = 0xa5 ^ i;
        receiving();
        storage.is_sending_signature = 1;
        handler_provide_contact(data, len + CONTACT_PROOF_LEN, 0, 0);
        assert_int_equal(status, SW_CONTACT_INVALID);
        assert_int_equal(derives, 0);  // Rejected before deriving the HMAC key.
        assert_int_equal(seed_wipes, 0);
        assert_reset();
    }
}

static void test_nonreserved_names(void **unused) {
    (void) unused;
    const char *names[] = {"QRL", "binance.qrl.wallet", "binance.qrlx", "binance.QRL2"};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        init();
        set_name(names[i]);
        handler_register_contact(data, len, 0, 0);
        assert_int_equal(reviews, 1);
        review_callback(true);
        assert_int_equal(status, SW_OK);
        assert_int_equal(reply_len, CONTACT_PROOF_LEN);
        assert_reset();
        // Normal HMAC receipts remain accepted by the provisioning path too.
        for (size_t j = 0; j < CONTACT_PROOF_LEN; j++) data[len + j] = 0xa5 ^ j;
        receiving();
        handler_provide_contact(data, len + CONTACT_PROOF_LEN, 0, 0);
        assert_int_equal(status, SW_OK);
        assert_true(G_context.tx_info.contact.verified);
        assert_false(G_context.tx_info.contact.qns);
        assert_string_equal(G_context.tx_info.contact.name, names[i]);
    }
}

int main(void) {
    const struct CMUnitTest tests[] = {cmocka_unit_test(test_approval_and_rejection),
                                       cmocka_unit_test(test_failures),
                                       cmocka_unit_test(test_provisioning),
                                       cmocka_unit_test(test_parameters),
                                       cmocka_unit_test(test_reserved_qns_suffix),
                                       cmocka_unit_test(test_nonreserved_names)};
    return cmocka_run_group_tests(tests, NULL, NULL);
}

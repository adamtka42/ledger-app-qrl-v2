#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <string.h>
#include <cmocka.h>
#include "trusted_contact.h"
#include "review_target.h"

static size_t body(uint8_t out[CONTACT_BODY_MAX]) {
    memset(out, 0, CONTACT_BODY_MAX);
    out[0] = 1;
    out[32] = 1;
    memset(out + 33, 0x11, ADDRESS_LENGTH);
    out[97] = 5;
    memcpy(out + 98, "Alice", 5);
    return 103;
}

static void test_encoding(void **unused) {
    (void) unused;
    uint8_t data[CONTACT_BODY_MAX], encoded[CONTACT_BODY_MAX];
    size_t len = body(data);
    trusted_contact_t contact;
    assert_true(trusted_contact_parse(data, len, &contact));
    assert_false(contact.verified);
    assert_string_equal(contact.name, "Alice");
    assert_int_equal(contact.chain_id[31], 1);
    assert_memory_equal(contact.address, data + 33, 64);
    assert_int_equal(trusted_contact_encode(&contact, encoded), len);
    assert_memory_equal(encoded, data, len);
    data[97] = CONTACT_NAME_MAX;
    memset(data + 98, 'A', CONTACT_NAME_MAX);
    assert_true(trusted_contact_parse(data, sizeof(data), &contact));
    assert_int_equal(strlen(contact.name), CONTACT_NAME_MAX);
    for (size_t n = 0; n < CONTACT_BODY_FIXED_LEN + 1; n++)
        assert_false(trusted_contact_parse(data, n, &contact));
    assert_false(trusted_contact_parse(NULL, len, &contact));
    assert_false(trusted_contact_parse(data, len, NULL));
    assert_int_equal(trusted_contact_encode(NULL, encoded), 0);
    memset(&contact, 'A', sizeof(contact));
    assert_int_equal(trusted_contact_encode(&contact, encoded), 0);
    memset(&contact, 0, sizeof(contact));
    assert_int_equal(trusted_contact_encode(&contact, encoded), 0);
    assert_int_equal(trusted_contact_encode(&contact, NULL), 0);
}

static void test_name_and_bounds(void **unused) {
    (void) unused;
    uint8_t data[CONTACT_BODY_MAX + 33];
    trusted_contact_t contact;
    for (unsigned c = 0; c < 256; c++) {
        size_t len = body(data);
        data[100] = c;
        bool allowed = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                       c == ' ' || c == '.' || c == '_' || c == '-';
        assert_int_equal(trusted_contact_parse(data, len, &contact), allowed);
        bool endpoint = allowed && c != ' ' && c != '.' && c != '_' && c != '-';
        body(data);
        data[98] = c;
        assert_int_equal(trusted_contact_parse(data, len, &contact), endpoint);
        body(data);
        data[102] = c;
        assert_int_equal(trusted_contact_parse(data, len, &contact), endpoint);
    }
    size_t len = body(data);
    assert_false(trusted_contact_parse(data, len - 1, &contact));
    assert_false(trusted_contact_parse(data, len + 1, &contact));
    data[0] = 2;
    assert_false(trusted_contact_parse(data, len, &contact));
    body(data);
    memset(data + 1, 0, 32);
    assert_false(trusted_contact_parse(data, len, &contact));
    body(data);
    data[97] = 0;
    assert_false(trusted_contact_parse(data, CONTACT_BODY_FIXED_LEN, &contact));
    body(data);
    data[97] = CONTACT_NAME_MAX + 1;
    memset(data + 98, 'A', CONTACT_NAME_MAX + 1);
    assert_false(trusted_contact_parse(data, CONTACT_BODY_MAX + 1, &contact));
}

static void test_binding(void **unused) {
    (void) unused;
    uint8_t data[CONTACT_BODY_MAX];
    size_t len = body(data);
    trusted_contact_t contact;
    assert_true(trusted_contact_parse(data, len, &contact));
    zond_tx_t tx = {0};
    tx.to_len = ADDRESS_LENGTH;
    memcpy(tx.to, contact.address, ADDRESS_LENGTH);
    tx.chain_id_len = 1;
    tx.chain_id[0] = 1;
    assert_false(trusted_contact_matches(&contact, &tx, tx.to));
    contact.verified = true;
    assert_true(trusted_contact_matches(&contact, &tx, tx.to));
    for (size_t i = 0; i < ADDRESS_LENGTH; i++) {
        tx.to[i] ^= 1;
        assert_false(trusted_contact_matches(&contact, &tx, tx.to));
        tx.to[i] ^= 1;
    }
    for (size_t i = 0; i < MAX_FIELD_SIZE; i++) {
        contact.chain_id[i] ^= 1;
        assert_false(trusted_contact_matches(&contact, &tx, tx.to));
        contact.chain_id[i] ^= 1;
    }
    tx.chain_id_len = 32;
    memset(tx.chain_id, 0xff, 32);
    memcpy(contact.chain_id, tx.chain_id, 32);
    assert_true(trusted_contact_matches(&contact, &tx, tx.to));
    tx.to_len = 0;
    assert_false(trusted_contact_matches(&contact, &tx, tx.to));
    tx.to_len = ADDRESS_LENGTH;
    tx.chain_id_len = 0;
    assert_false(trusted_contact_matches(&contact, &tx, tx.to));
    tx.chain_id_len = 33;
    assert_false(trusted_contact_matches(&contact, &tx, tx.to));
    assert_false(trusted_contact_matches(NULL, &tx, tx.to));
    assert_false(trusted_contact_matches(&contact, NULL, tx.to));
    assert_false(trusted_contact_matches(&contact, &tx, NULL));
}

static void test_review_target_roles(void **unused) {
    (void) unused;
    zond_tx_t tx = {0};
    token_call_t call = {0};
    tx.to_len = ADDRESS_LENGTH;
    review_target_t target = transaction_review_target(&tx, &call, false);
    assert_ptr_equal(target.address, tx.to);
    assert_true(target.contact_supported);
    assert_int_equal(target.role, REVIEW_TARGET_TO);
    tx.has_data = true;
    assert_false(transaction_review_target(&tx, &call, false).contact_supported);
    assert_true(transaction_review_target(&tx, &call, true).contact_supported);
    for (unsigned kind = TOKEN_CALL_TRANSFER; kind <= TOKEN_CALL_TRANSFER_FROM; kind++) {
        call.kind = kind;
        target = transaction_review_target(&tx, &call, false);
        assert_ptr_equal(target.address, call.target);
        assert_true(target.contact_supported);
        assert_int_equal(target.role,
                         kind == TOKEN_CALL_APPROVE ? REVIEW_TARGET_SPENDER : REVIEW_TARGET_TO);
    }
    call.kind = (token_call_kind_e) 99;
    assert_false(transaction_review_target(&tx, &call, false).contact_supported);
    tx.to_len = 0;
    target = transaction_review_target(&tx, &call, false);
    assert_null(target.address);
    assert_false(target.contact_supported);
    assert_false(transaction_review_target(NULL, &call, false).contact_supported);
    assert_false(transaction_review_target(&tx, NULL, false).contact_supported);
}

int main(void) {
    const struct CMUnitTest tests[] = {cmocka_unit_test(test_encoding),
                                       cmocka_unit_test(test_name_and_bounds),
                                       cmocka_unit_test(test_binding),
                                       cmocka_unit_test(test_review_target_roles)};
    return cmocka_run_group_tests(tests, NULL, NULL);
}

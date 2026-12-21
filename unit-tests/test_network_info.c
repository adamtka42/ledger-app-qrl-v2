#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "network_info.h"
#include "signed_metadata.h"
#include "sw.h"

static const uint8_t test_key[] = {SIGNED_METADATA_TEST_PUBLIC_KEY_BYTES};
static const uint8_t der[] = {0x30, 6, 2, 1, 1, 2, 1, 1};
static bool authenticated;
static unsigned checks;

// The SDK verification itself is covered in test_signed_metadata and Speculos.
bool signed_metadata_verify(const uint8_t *issuer_key,
                            size_t issuer_key_len,
                            const char *domain,
                            size_t domain_len,
                            const uint8_t *data,
                            size_t len,
                            size_t body_len) {
    checks++;
    assert_int_equal(issuer_key_len, sizeof(test_key));
    assert_memory_equal(issuer_key, test_key, sizeof(test_key));
    assert_int_equal(domain_len, strlen("QRL-NETWORK-INFO-V1"));
    assert_memory_equal(domain, "QRL-NETWORK-INFO-V1", domain_len);
    assert_int_equal(body_len + sizeof(der), len);
    assert_memory_equal(data + body_len, der, sizeof(der));
    return authenticated;
}

static size_t encode(uint8_t *out, const char *name, const char *symbol) {
    memset(out, 0, 256);
    out[0] = 1;
    out[32] = 42;
    size_t pos = 33;
    out[pos++] = (uint8_t) strlen(name);
    memcpy(out + pos, name, strlen(name));
    pos += strlen(name);
    out[pos++] = (uint8_t) strlen(symbol);
    memcpy(out + pos, symbol, strlen(symbol));
    pos += strlen(symbol);
    memcpy(out + pos, der, sizeof(der));
    return pos + sizeof(der);
}

static void test_cache(void **state) {
    (void) state;
    uint8_t data[256];
    const uint8_t id[] = {42};
    const uint8_t padded[] = {0, 0, 42};
    network_info_clear();
    const uint8_t zero[] = {0};
    assert_null(network_info_lookup(zero, sizeof(zero)));
    assert_null(network_info_lookup(id, 1));
    size_t len = encode(data, "Development 1234", "ABCD1234");
    authenticated = true;
    checks = 0;
    assert_int_equal(network_info_install(data, len), SW_OK);
    assert_int_equal(checks, 1);
    const network_info_t *info = network_info_lookup(id, 1);
    assert_non_null(info);
    assert_string_equal(info->name, "Development 1234");
    assert_string_equal(info->symbol, "ABCD1234");
    assert_ptr_equal(info, network_info_lookup(padded, sizeof(padded)));
    assert_null(network_info_lookup(NULL, 1));
    assert_null(network_info_lookup(id, 0));
    assert_null(network_info_lookup(data, 33));

    len = encode(data, "A", "B");
    data[1] = 1;  // 2^248 + 42, same low bytes
    authenticated = false;
    assert_int_equal(network_info_install(data, len), SW_NETWORK_INFO_UNTRUSTED);
    assert_int_equal(checks, 2);
    assert_null(network_info_lookup(data + 1, 32));
    assert_string_equal(network_info_lookup(id, 1)->name, "Development 1234");
    authenticated = true;
    assert_int_equal(network_info_install(data, len), SW_OK);
    assert_null(network_info_lookup(id, 1));
    assert_string_equal(network_info_lookup(data + 1, 32)->name, "A");
    assert_string_equal(network_info_lookup(data + 1, 32)->symbol, "B");
    network_info_clear();
    assert_null(network_info_lookup(data + 1, 32));
}

static void test_fields(void **state) {
    (void) state;
    const char *names[] = {"",
                           "ABCDEFGHIJKLMNOPQ",
                           " A",
                           "A ",
                           "A  B",
                           "1A",
                           "A(B)",
                           "A\nB",
                           "Mainnet",
                           "TESTNET",
                           "betanet",
                           "A\xff"};
    const char *symbols[] = {"", "ABCDEFGHI", "D E", "A\n", "a", "1", "AZ!", "1DEV"};
    uint8_t data[256];
    checks = 0;
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
        const size_t len = encode(data, names[i], "DEV");
        assert_int_equal(network_info_install(data, len), SW_NETWORK_INFO_INVALID);
    }
    for (size_t i = 0; i < sizeof(symbols) / sizeof(*symbols); i++) {
        const size_t len = encode(data, "Other", symbols[i]);
        assert_int_equal(network_info_install(data, len), SW_NETWORK_INFO_INVALID);
    }
    const size_t len = encode(data, "Other", "QRL");
    const unsigned ids[] = {0, 1, 1337, 32382};
    for (size_t i = 0; i < sizeof(ids) / sizeof(*ids); i++) {
        data[31] = (uint8_t) (ids[i] >> 8);
        data[32] = (uint8_t) ids[i];
        assert_int_equal(network_info_install(data, len), SW_NETWORK_INFO_INVALID);
    }
    assert_int_equal(checks, 0);
}

static void test_framing(void **state) {
    (void) state;
    uint8_t data[256];
    size_t len = encode(data, "Demo", "DEV");
    checks = 0;
    assert_int_equal(network_info_install(NULL, len), SW_NETWORK_INFO_INVALID);
    assert_int_equal(network_info_install(data, 0), SW_NETWORK_INFO_INVALID);
    // Long fields let even a prefix ending inside the name pass the minimum
    // packet length check. Give ASan a real allocation boundary at each cut.
    len = encode(data, "Development 1234", "ABCD1234");
    for (size_t i = 1; i < len; i++) {
        uint8_t *prefix = malloc(i);
        assert_non_null(prefix);
        memcpy(prefix, data, i);
        assert_int_equal(network_info_install(prefix, i), SW_NETWORK_INFO_INVALID);
        free(prefix);
    }
    len = encode(data, "Demo", "DEV");
    assert_int_equal(network_info_install(data, len + 1), SW_NETWORK_INFO_INVALID);
    const size_t offsets[] = {0, 33, 38, len - 8, len - 7};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(*offsets); i++) {
        len = encode(data, "Demo", "DEV");
        data[offsets[i]] = 0xff;
        assert_int_equal(network_info_install(data, len), SW_NETWORK_INFO_INVALID);
    }
    // A plausible DER sequence whose length is outside the P-256 bounds.
    len = encode(data, "Demo", "DEV");
    data[len - 7] = 5;
    assert_int_equal(network_info_install(data, len - 1), SW_NETWORK_INFO_INVALID);
    data[len - 7] = 71;
    assert_int_equal(network_info_install(data, len - 8 + 73), SW_NETWORK_INFO_INVALID);
    assert_int_equal(checks, 0);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_cache),
        cmocka_unit_test(test_fields),
        cmocka_unit_test(test_framing),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

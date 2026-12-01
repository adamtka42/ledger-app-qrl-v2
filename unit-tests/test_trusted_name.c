#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <string.h>
#include <cmocka.h>
#include "trusted_name.h"

static size_t packet(uint8_t *data, const char *name) {
    const size_t n = strlen(name);
    memset(data, 0, 255);
    data[0] = 1;
    data[32] = 1;
    memset(data + 33, 0x11, 64);
    data[97] = n;
    memcpy(data + 98, name, n);
    memset(data + 98 + n, 0x55, 32);
    static const uint8_t sig[] = {0x30, 6, 2, 1, 1, 2, 1, 1};
    memcpy(data + 130 + n, sig, sizeof(sig));
    return 138 + n;
}
static void test_names(void **unused) {
    (void) unused;
    uint8_t data[255];
    trusted_contact_t out;
    size_t body_len;
    const char *valid[] =
        {"a.qrl", "alice.qrl", "sub.alice.qrl", "a-b.qrl", "123.qrl", "abcdefghijklmnopqrst.qrl"};
    for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        size_t len = packet(data, valid[i]);
        assert_true(trusted_name_parse(data, len, &out, &body_len));
        assert_string_equal(out.name, valid[i]);
        assert_false(out.verified);
        assert_false(out.qns);
        assert_int_equal(body_len, len - 8);
        assert_int_equal(out.chain_id[31], 1);
        assert_memory_equal(out.address, data + 33, 64);
    }
    const char *invalid[] = {"qrl",
                             ".qrl",
                             "alice.eth",
                             "Alice.qrl",
                             "a..qrl",
                             "-a.qrl",
                             "a-.qrl",
                             "a_b.qrl",
                             "a b.qrl",
                             "a.qrl.",
                             "abcdefghijklmnopqrstu.qrl",
                             "a\n.qrl"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        size_t len = packet(data, invalid[i]);
        memset(&out, 0xff, sizeof(out));
        body_len = 123;
        assert_false(trusted_name_parse(data, len, &out, &body_len));
        const trusted_contact_t zero = {0};
        assert_memory_equal(&out, &zero, sizeof(out));
        assert_int_equal(body_len, 0);
    }
}
static void test_bounds(void **unused) {
    (void) unused;
    uint8_t data[255];
    trusted_contact_t out;
    size_t body_len;
    size_t len = packet(data, "alice.qrl");
    for (size_t n = 0; n < len; n++) assert_false(trusted_name_parse(data, n, &out, &body_len));
    assert_false(trusted_name_parse(data, len + 1, &out, &body_len));
    data[len - 8] = 0x31;
    assert_false(trusted_name_parse(data, len, &out, &body_len));
    len = packet(data, "alice.qrl");
    data[0] = 2;
    assert_false(trusted_name_parse(data, len, &out, &body_len));
    len = packet(data, "alice.qrl");
    memset(data + 1, 0, 32);
    assert_false(trusted_name_parse(data, len, &out, &body_len));
    len = packet(data, "alice.qrl");
    assert_false(trusted_name_parse(NULL, len, &out, &body_len));
    assert_false(trusted_name_parse(data, len, NULL, &body_len));
    assert_false(trusted_name_parse(data, len, &out, NULL));
}
int main(void) {
    const struct CMUnitTest tests[] = {cmocka_unit_test(test_names), cmocka_unit_test(test_bounds)};
    return cmocka_run_group_tests(tests, NULL, NULL);
}

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <string.h>
#include <cmocka.h>
#include "contract_call.h"
#include "contract_format.h"
#include "datetime_format.h"

static uint8_t packet[255];
static contract_descriptor_t d;
static zond_tx_t tx;
static token_metadata_t metadata;
static char text[160];

static void word64(uint8_t *word, uint64_t value) {
    memset(word, 0, 64);
    for (size_t i = 0; i < 8; i++) {
        word[63 - i] = value & 255;
        value >>= 8;
    }
}
static size_t payload(void) {
    memset(packet, 0, sizeof(packet));
    packet[0] = 2;
    packet[32] = 1;
    memset(packet + 33, 0x44, 64);
    memset(packet + 97, 0x12, 4);
    static const uint8_t fields[] = {3,   'S', 'e', 't', 3,   4,   6,   'A', 'm', 'o', 'u', 'n',
                                     't', 255, 5,   4,   'W', 'h', 'e', 'n', 6,   4,   'M', 'o',
                                     'd', 'e', 3,   0,   4,   'O', 'p', 'e', 'n', 1,   4,   'D',
                                     'o', 'n', 'e', 2,   4,   'H', 'o', 'l', 'd'};
    memcpy(packet + 101, fields, sizeof(fields));
    const uint8_t sig[] = {0x30, 6, 2, 1, 1, 2, 1, 1};
    memcpy(packet + 101 + sizeof(fields), sig, 8);
    return 109 + sizeof(fields);
}
static void setup(void) {
    size_t body;
    size_t n = payload();
    assert_true(contract_descriptor_parse(packet, n, &d, &body));
    assert_false(d.verified);
    assert_int_equal(d.version, 2);
    assert_int_equal(d.choice_count, 3);
    d.verified = true;
    memset(&tx, 0, sizeof(tx));
    tx.chain_id[0] = 1;
    tx.chain_id_len = 1;
    tx.to_len = 64;
    memset(tx.to, 0x44, 64);
    tx.has_data = true;
    tx.data_len = 196;
    memset(tx.data, 0x12, 4);
    word64(tx.data + 4, 12500000);
    word64(tx.data + 68, 1800000000);
    word64(tx.data + 132, 2);
    memset(&metadata, 0, sizeof(metadata));
    metadata.verified = true;
    metadata.chain_id[31] = 1;
    memset(metadata.contract, 0x44, 64);
    metadata.decimals = 6;
    strcpy(metadata.symbol, "TKN");
}
static void test_formats(void **unused) {
    (void) unused;
    setup();
    assert_true(contract_descriptor_uses_token(&d));
    assert_true(contract_call_matches(&tx, &d));
    assert_true(contract_call_metadata_matches(&tx, &d, &metadata));
    assert_true(contract_format_value(&tx, &d, &metadata, 0, text, sizeof(text)));
    assert_string_equal(text, "12.5 TKN");
    assert_true(contract_format_value(&tx, &d, &metadata, 1, text, sizeof(text)));
    assert_string_equal(text, "2027-01-15\n08:00:00 UTC");
    assert_true(contract_format_value(&tx, &d, &metadata, 2, text, sizeof(text)));
    assert_string_equal(text, "Hold (2)");
    word64(tx.data + 4, 0);
    assert_true(contract_format_value(&tx, &d, &metadata, 0, text, sizeof(text)));
    assert_string_equal(text, "0 TKN");
    word64(tx.data + 4, 1);
    metadata.decimals = 0;
    assert_true(contract_format_value(&tx, &d, &metadata, 0, text, sizeof(text)));
    assert_string_equal(text, "1 TKN");
    metadata.decimals = 77;
    assert_true(contract_format_value(&tx, &d, &metadata, 0, text, sizeof(text)));
    assert_int_equal(strlen(text), 83);
    assert_string_equal(text + strlen(text) - 5, "1 TKN");
    metadata.decimals = 0;
    memset(tx.data + 36, 0xff, 32);
    assert_true(contract_format_value(&tx, &d, &metadata, 0, text, sizeof(text)));
    assert_string_equal(
        text,
        "115792089237316195423570985008687907853269984665640564039457584007913129639935 TKN");
    assert_false(contract_format_value(&tx, &d, &metadata, 0, text, 4));
    assert_false(contract_format_value(&tx, &d, &metadata, 3, text, sizeof(text)));
    assert_false(contract_format_value(&tx, &d, &metadata, 0, NULL, sizeof(text)));
    assert_false(contract_format_value(&tx, &d, &metadata, 0, text, 0));
}
static void test_bindings_and_invalid_values(void **unused) {
    (void) unused;
    setup();
    metadata.verified = false;
    assert_false(contract_call_metadata_matches(&tx, &d, &metadata));
    metadata.verified = true;
    metadata.chain_id[0] = 1;
    assert_false(contract_call_metadata_matches(&tx, &d, &metadata));
    metadata.chain_id[0] = 0;
    metadata.contract[0] ^= 1;
    assert_false(contract_call_metadata_matches(&tx, &d, &metadata));
    setup();
    d.fields[0].format.token_index = 1;
    d.fields[1].kind = CONTRACT_FIELD_ADDRESS;
    memset(tx.data + 68, 0x22, 64);
    memcpy(metadata.contract, tx.data + 68, 64);
    assert_true(contract_call_metadata_matches(&tx, &d, &metadata));
    assert_true(contract_call_matches(&tx, &d));
    tx.data[68] ^= 1;
    assert_false(contract_call_metadata_matches(&tx, &d, &metadata));
    setup();
    tx.data[4] = 1;
    assert_false(contract_call_matches(&tx, &d));
    setup();
    uint8_t *date = tx.data + 68;
    word64(date, CONTRACT_DATETIME_MAX);
    assert_true(format_utc_datetime(date, text, UTC_DATETIME_TEXT_SIZE));
    assert_string_equal(text, "9999-12-31 23:59:59 UTC");
    assert_false(format_utc_datetime(date, text, UTC_DATETIME_TEXT_SIZE - 1));
    word64(date, CONTRACT_DATETIME_MAX + 1);
    assert_false(format_utc_datetime(date, text, sizeof(text)));
    assert_false(contract_call_matches(&tx, &d));
    word64(date, UINT64_C(1) << 40);
    assert_false(format_utc_datetime(date, text, sizeof(text)));
    memset(date + ABI_UINT256_OFFSET, 0xff, MAX_FIELD_SIZE);
    assert_false(format_utc_datetime(date, text, sizeof(text)));
    assert_true(contract_call_matches(&tx, &d));
    assert_true(contract_format_value(&tx, &d, &metadata, 1, text, sizeof("Unlimited")));
    assert_string_equal(text, "Unlimited");
    assert_false(contract_format_value(&tx, &d, &metadata, 1, text, sizeof("Unlimited") - 1));
    date[0] = 1;
    assert_false(contract_call_matches(&tx, &d));
    date[0] = 0;
    date[ABI_WORD_LEN - 1] = 0xfe;
    assert_false(contract_call_matches(&tx, &d));
    setup();
    tx.data[68] = 1;
    assert_false(contract_call_matches(&tx, &d));
    setup();
    word64(tx.data + 132, 3);
    assert_false(contract_call_matches(&tx, &d));
    setup();
    word64(tx.data + 132, 258);
    assert_false(contract_call_matches(&tx, &d));
    setup();
    d.fields[0].kind = CONTRACT_FIELD_UINT256;
    assert_false(contract_descriptor_uses_token(&d));
    assert_false(contract_call_metadata_matches(&tx, &d, &metadata));
    metadata.verified = false;
    assert_true(contract_call_metadata_matches(&tx, &d, &metadata));
    assert_false(contract_call_metadata_matches(NULL, &d, &metadata));
    assert_false(contract_call_metadata_matches(&tx, NULL, &metadata));
    assert_false(contract_call_metadata_matches(&tx, &d, NULL));
}
static void test_parser_mutations(void **unused) {
    (void) unused;
    size_t n = payload(), body;
    for (size_t len = 0; len < n; len++)
        assert_false(contract_descriptor_parse(packet, len, &d, &body));
    const struct {
        size_t at;
        uint8_t value;
    } changes[] = {{0, 3},
                   {105, 0},
                   {105, 4},
                   {106, 7},
                   {114, 1},
                   {114, 254},
                   {114, 3},
                   {127, 0},
                   {127, 5},
                   {134, 0},
                   {134, 3},

                   {146, 0x31},
                   {147, 5}};
    for (size_t i = 0; i < sizeof(changes) / sizeof(changes[0]); i++) {
        n = payload();
        packet[changes[i].at] = changes[i].value;
        assert_false(contract_descriptor_parse(packet, n, &d, &body));
        assert_false(d.verified);
        assert_int_equal(body, 0);
    }
    n = payload();
    memcpy(packet + 136, "Open", 4);
    assert_false(contract_descriptor_parse(packet, n, &d, &body));
    n = payload();
    packet[114] = 1;
    packet[115] = CONTRACT_FIELD_ADDRESS;
    assert_true(contract_descriptor_parse(packet, n, &d, &body));
    assert_int_equal(d.fields[0].format.token_index, 1);
    n = payload();
    packet[0] = 1;
    assert_false(contract_descriptor_parse(packet, n, &d, &body));
}
static void test_total_body_budget(void **unused) {
    (void) unused;
    for (size_t caption = 10; caption <= 11; caption++) {
        payload();
        size_t pos = 101;
        packet[pos++] = 24;
        memset(packet + pos, 'A', 24);
        pos += 24;
        packet[pos++] = 3;
        for (unsigned kind = 4; kind <= 6; kind++) {
            packet[pos++] = kind;
            packet[pos++] = 12;
            memset(packet + pos, 'B', 12);
            pos += 12;
            if (kind == 4) packet[pos++] = 255;
            if (kind == 6) {
                packet[pos++] = 1;
                packet[pos++] = 0;
                packet[pos++] = caption;
                memset(packet + pos, 'C', caption);
                pos += caption;
            }
        }
        assert_int_equal(pos, 173 + caption);
        size_t body;
        if (caption == 10) {
            packet[pos] = 0x30;
            packet[pos + 1] = 70;
            memset(packet + pos + 2, 0, 70);
            assert_true(contract_descriptor_parse(packet, pos + 72, &d, &body));
            assert_int_equal(body, 183);
        } else {
            // Use an 8-byte signature to isolate body budget from the 255-byte APDU limit.
            const uint8_t sig[] = {0x30, 6, 2, 1, 1, 2, 1, 1};
            memcpy(packet + pos, sig, 8);
            assert_false(contract_descriptor_parse(packet, pos + 8, &d, &body));
        }
    }
}
static void test_calendar_vectors(void **unused) {
    (void) unused;
    const struct {
        uint64_t seconds;
        const char *text;
    } cases[] = {
        {UINT64_C(0), "1970-01-01\n00:00:00 UTC"},
        {UINT64_C(68255999), "1972-02-29\n23:59:59 UTC"},
        {UINT64_C(951782400), "2000-02-29\n00:00:00 UTC"},
        {UINT64_C(4107542400), "2100-03-01\n00:00:00 UTC"},
        {UINT64_C(13574608496), "2400-02-29\n12:34:56 UTC"},
        {UINT64_C(253402300799), "9999-12-31\n23:59:59 UTC"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        setup();
        word64(tx.data + 68, cases[i].seconds);
        assert_true(contract_format_value(&tx, &d, &metadata, 1, text, sizeof(text)));
        assert_string_equal(text, cases[i].text);
    }
}
/* Build complete packets, including a valid signature suffix, so a failed
 * parser assertion isolates the intended bound rather than malformed leftovers. */
static size_t custom_payload(const uint8_t *fields, size_t length, uint8_t count) {
    payload();
    const size_t count_at =
        CONTRACT_DESCRIPTOR_FIXED_LEN + 1 + packet[CONTRACT_DESCRIPTOR_FIXED_LEN];
    packet[count_at] = count;
    memcpy(packet + count_at + 1, fields, length);
    const uint8_t sig[] = {0x30, 6, 2, 1, 1, 2, 1, 1};
    memcpy(packet + count_at + 1 + length, sig, sizeof(sig));
    return count_at + 1 + length + sizeof(sig);
}

static void test_two_enums(void **unused) {
    (void) unused;
    setup();
    const uint8_t fields[] = {CONTRACT_FIELD_ENUM,
                              5,
                              'F',
                              'i',
                              'r',
                              's',
                              't',
                              2,
                              7,
                              4,
                              'O',
                              'p',
                              'e',
                              'n',
                              9,
                              4,
                              'D',
                              'o',
                              'n',
                              'e',
                              CONTRACT_FIELD_ENUM,
                              6,
                              'S',
                              'e',
                              'c',
                              'o',
                              'n',
                              'd',
                              2,
                              1,
                              4,
                              'O',
                              'p',
                              'e',
                              'n',
                              7,
                              4,
                              'H',
                              'o',
                              'l',
                              'd'};
    const size_t n = custom_payload(fields, sizeof(fields), 2);
    size_t body;
    assert_true(contract_descriptor_parse(packet, n, &d, &body));
    assert_int_equal(d.choice_count, 4);
    assert_int_equal(d.fields[0].format.enumeration.start, 0);
    assert_int_equal(d.fields[1].format.enumeration.start, 2);
    assert_int_equal(d.fields[0].format.enumeration.count, 2);
    assert_int_equal(d.fields[1].format.enumeration.count, 2);
    assert_string_equal(contract_enum_label(&d, 0, 7), "Open");
    assert_string_equal(contract_enum_label(&d, 1, 7), "Hold");
    assert_null(contract_enum_label(&d, 0, 1));
    assert_null(contract_enum_label(&d, 1, 9));
    assert_null(contract_enum_label(&d, 2, 7));
    assert_null(contract_enum_label(NULL, 0, 7));
    d.verified = true;
    metadata.verified = false;
    tx.data_len = ABI_CALLDATA_LEN(2);
    word64(tx.data + ABI_SELECTOR_LEN, 9);
    word64(tx.data + ABI_SELECTOR_LEN + ABI_WORD_LEN, 7);
    assert_true(contract_call_matches(&tx, &d));
    assert_true(contract_format_value(&tx, &d, &metadata, 0, text, sizeof(text)));
    assert_string_equal(text, "Done (9)");
    assert_true(contract_format_value(&tx, &d, &metadata, 1, text, sizeof(text)));
    assert_string_equal(text, "Hold (7)");
    assert_false(contract_format_value(&tx, &d, &metadata, 1, text, 4));
    word64(tx.data + ABI_SELECTOR_LEN, 1);
    assert_false(contract_call_matches(&tx, &d));
    word64(tx.data + ABI_SELECTOR_LEN, 9);
    word64(tx.data + ABI_SELECTOR_LEN + ABI_WORD_LEN, 9);
    assert_false(contract_call_matches(&tx, &d));
    d.fields[1].format.enumeration.count = 0;
    assert_null(contract_enum_label(&d, 1, 7));
    d.fields[1].format.enumeration.count = 3;
    assert_null(contract_enum_label(&d, 1, 7));
    d.fields[1].format.enumeration.count = 2;
    d.choice_count = CONTRACT_ENUM_MAX_CHOICES + 1;
    assert_null(contract_enum_label(&d, 1, 7));
}

static void test_enum_pool_limits(void **unused) {
    (void) unused;
    const uint8_t five[] =
        {CONTRACT_FIELD_ENUM, 1, 'M', 5, 0, 1, 'A', 1, 1, 'B', 2, 1, 'C', 3, 1, 'D', 4, 1, 'E'};
    const uint8_t split[] = {CONTRACT_FIELD_ENUM,
                             1,
                             'M',
                             2,
                             0,
                             1,
                             'A',
                             1,
                             1,
                             'B',
                             CONTRACT_FIELD_ENUM,
                             1,
                             'N',
                             3,
                             0,
                             1,
                             'A',
                             1,
                             1,
                             'B',
                             2,
                             1,
                             'C'};
    const uint8_t empty[] = {CONTRACT_FIELD_ENUM, 1, 'M', 0};
    const struct {
        const uint8_t *fields;
        size_t length;
        uint8_t count;
    } cases[] = {{five, sizeof(five), 1}, {split, sizeof(split), 2}, {empty, sizeof(empty), 1}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const size_t n = custom_payload(cases[i].fields, cases[i].length, cases[i].count);
        size_t body = 123;
        assert_false(contract_descriptor_parse(packet, n, &d, &body));
        assert_false(d.verified);
        assert_int_equal(body, 0);
    }
}

static void test_later_and_multiple_amounts(void **unused) {
    (void) unused;
    setup();
    const uint8_t fields[] = {CONTRACT_FIELD_ADDRESS,
                              5,
                              'T',
                              'o',
                              'k',
                              'e',
                              'n',
                              CONTRACT_FIELD_TOKEN_AMOUNT,
                              4,
                              'S',
                              'e',
                              'l',
                              'l',
                              0,
                              CONTRACT_FIELD_TOKEN_AMOUNT,
                              3,
                              'B',
                              'u',
                              'y',
                              CONTRACT_TOKEN_SELF};
    const size_t n = custom_payload(fields, sizeof(fields), 3);
    size_t body;
    assert_true(contract_descriptor_parse(packet, n, &d, &body));
    d.verified = true;
    memset(tx.data + ABI_SELECTOR_LEN, 0x44, ADDRESS_LENGTH);
    word64(tx.data + ABI_SELECTOR_LEN + ABI_WORD_LEN, 12500000);
    word64(tx.data + ABI_SELECTOR_LEN + ABI_WORD_LEN * 2, 7500000);
    assert_true(contract_descriptor_uses_token(&d));
    assert_true(contract_call_matches(&tx, &d));
    assert_true(contract_call_metadata_matches(&tx, &d, &metadata));
    assert_true(contract_format_value(&tx, &d, &metadata, 1, text, sizeof(text)));
    assert_string_equal(text, "12.5 TKN");
    assert_true(contract_format_value(&tx, &d, &metadata, 2, text, sizeof(text)));
    assert_string_equal(text, "7.5 TKN");
    // First amount matches metadata for 0x22; second still references target 0x44.
    memset(tx.data + ABI_SELECTOR_LEN, 0x22, ADDRESS_LENGTH);
    memset(metadata.contract, 0x22, ADDRESS_LENGTH);
    assert_false(contract_call_metadata_matches(&tx, &d, &metadata));
    assert_false(contract_format_value(&tx, &d, &metadata, 2, text, sizeof(text)));
    // Conversely only the second amount matches: both bindings are required.
    memset(metadata.contract, 0x44, ADDRESS_LENGTH);
    assert_false(contract_call_metadata_matches(&tx, &d, &metadata));
    d.fields[1].kind = CONTRACT_FIELD_UINT256;
    assert_true(contract_descriptor_uses_token(&d));
    assert_true(contract_call_metadata_matches(&tx, &d, &metadata));
}

int main(void) {
    const struct CMUnitTest tests[] = {cmocka_unit_test(test_formats),
                                       cmocka_unit_test(test_bindings_and_invalid_values),
                                       cmocka_unit_test(test_parser_mutations),
                                       cmocka_unit_test(test_total_body_budget),
                                       cmocka_unit_test(test_calendar_vectors),
                                       cmocka_unit_test(test_two_enums),
                                       cmocka_unit_test(test_enum_pool_limits),
                                       cmocka_unit_test(test_later_and_multiple_amounts)};
    return cmocka_run_group_tests(tests, NULL, NULL);
}

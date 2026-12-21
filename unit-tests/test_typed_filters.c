#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>
#include "typed_data_filters.h"
#include "datetime_format.h"

static typed_data_t parsed;
static typed_filter_set_t formats;
static token_metadata_t metadata;
static uint8_t expected[32], payload[TYPED_DATA_MAX_PAYLOAD];
static size_t payload_len;

static size_t decode(const char *text, uint8_t *out, size_t capacity) {
    size_t n = strlen(text) / 2;
    assert_true(strlen(text) % 2 == 0 && n <= capacity);
    for (size_t i = 0; i < n; i++) {
        unsigned b;
        assert_int_equal(sscanf(text + 2 * i, "%2x", &b), 1);
        out[i] = (uint8_t) b;
    }
    return n;
}

static void load(const char *wanted) {
    FILE *f = fopen(TYPED_FILTER_VECTOR_FILE, "r");
    assert_non_null(f);
    char name[40], hash[65], bytes[TYPED_DATA_MAX_PAYLOAD * 2 + 1], records[2048];
    bool found = false;
    while (fscanf(f, "%39s %64s %8192s %2047s", name, hash, bytes, records) == 4) {
        if (strcmp(name, wanted) == 0) {
            found = true;
            break;
        }
    }
    fclose(f);
    assert_true(found);
    decode(hash, expected, sizeof(expected));
    payload_len = decode(bytes, payload, sizeof(payload));
    memset(&formats, 0, sizeof(formats));
    char *save;
    for (char *text = strtok_r(records, ",", &save); text != NULL;
         text = strtok_r(NULL, ",", &save)) {
        uint8_t packet[255];
        size_t body, n = decode(text, packet, sizeof(packet));
        typed_filter_record_t record;
        assert_true(typed_filter_parse(packet, n, &record, &body));
        assert_true(body < n);
        assert_true(typed_filter_add(&formats, &record));
    }
    memset(&metadata, 0, sizeof(metadata));
    metadata.verified = true;
    metadata.chain_id[31] = 1;
    memset(metadata.contract, 0x22, ADDRESS_LENGTH);
    strcpy(metadata.symbol, "TKN");
    metadata.decimals = 6;
}

static void input(void) {
    assert_true(typed_data_init(&parsed, payload_len));
    assert_true(typed_data_feed(&parsed, payload, payload_len));
}

static bool finish(void) {
    input();
    return typed_data_finish_filtered(&parsed, NULL, &formats, &metadata);
}

static bool contains(const char *text) {
    for (size_t i = 0; i < parsed.review_used; i += strlen(parsed.review + i) + 1)
        if (strstr(parsed.review + i, text) != NULL) return true;
    return false;
}

static void test_review_and_hash(void **unused) {
    (void) unused;
    load("permission");
    assert_true(finish());
    assert_true(parsed.finished);
    assert_null(parsed.filters);
    assert_memory_equal(parsed.digest, expected, 32);
    assert_true(contains("Authorized spender"));
    assert_true(contains("Spending limit"));
    assert_true(contains("25 TKN"));
    bool found_limit = false;
    for (size_t i = 0; i < parsed.pair_count; i++) {
        if (strcmp(parsed.review + parsed.pairs[i].value, "25 TKN") != 0) continue;
        assert_string_equal(parsed.review + parsed.pairs[i].label, "Value 6");
        found_limit = true;
    }
    assert_true(found_limit);
    assert_true(contains("2027-01-15\n08:00:00 UTC"));
    assert_true(contains("domain.name"));
    assert_true(contains("message.nonce"));
    assert_false(contains("25000000"));
    assert_int_equal(parsed.permit_kind, 0);
    input();
    assert_true(typed_data_finish(&parsed, NULL));
    assert_memory_equal(parsed.digest, expected, 32);
    assert_true(contains("25000000"));
    assert_false(contains("Spending limit"));
}

static void test_bindings(void **unused) {
    (void) unused;
    for (unsigned mutation = 0; mutation < 9; mutation++) {
        load("permission");
        switch (mutation) {
            case 0:
                formats.schema_hash[0] ^= 1;
                break;
            case 1:
                formats.domain_hash[0] ^= 1;
                break;
            case 2:
                metadata.chain_id[0] = 1;
                break;
            case 3:
                metadata.chain_id[31] = 2;
                break;
            case 4:
                metadata.contract[0] ^= 1;
                break;
            case 5:
                metadata.verified = false;
                break;
            case 6:
                strcpy(formats.fields[0].field, "unknown");
                break;
            case 7:
                formats.fields[0].kind = TYPED_FILTER_AMOUNT;
                break;
            case 8:
                formats.count = TYPED_FILTER_MAX_COUNT + 1;
                break;
        }
        assert_false(finish());
        assert_false(parsed.finished);
        assert_null(parsed.filters);
    }
    load("raw_amount");
    assert_false(finish());  // An unrelated token annotation must not be silently ignored.
    metadata.verified = false;
    assert_true(finish());
    assert_true(contains("Raw limit"));
    assert_true(contains("25000000"));
}

// Exercise the binder in isolation. Keep hashes, payload words and metadata
// matched so that a different check cannot mask a missing field-type guard.
static size_t index_of(uint8_t type, const char *name) {
    const typed_type_t *root = &parsed.types[type];
    for (size_t i = 0; i < root->field_count; i++) {
        const size_t j = root->first_field + i;
        const typed_span_t span = parsed.fields[j].name;
        if (span.length == strlen(name) && !memcmp(parsed.payload + span.offset, name, span.length))
            return j;
    }
    fail_msg("Missing fixture field %s", name);
    return 0;
}

static bool bind_records(void) {
    typed_filter_context_t context;
    return typed_filter_bind(&parsed, &formats, &metadata, &context);
}

static void test_numeric_targets(void **unused) {
    (void) unused;
    load("permission");
    input();
    assert_true(typed_data_finish(&parsed, NULL));
    typed_field_t *limit = &parsed.fields[index_of(parsed.primary_type, "limit")];
    const typed_kind_t invalid[] = {TYPED_INT,
                                    TYPED_BOOL,
                                    TYPED_STRING,
                                    TYPED_FIXED_BYTES,
                                    TYPED_ADDRESS};
    // The limit's word is a valid low address, token amount and Unix timestamp.
    formats.fields[0] = formats.fields[1];
    formats.count = 1;
    const uint8_t kinds[] = {TYPED_FILTER_AMOUNT, TYPED_FILTER_DATETIME};
    for (size_t i = 0; i < sizeof(kinds); i++) {
        formats.fields[0].kind = kinds[i];
        metadata.verified = kinds[i] == TYPED_FILTER_AMOUNT;
        limit->kind = TYPED_UINT;
        limit->width = 256;
        assert_true(bind_records());
        for (size_t j = 0; j < sizeof(invalid) / sizeof(invalid[0]); j++) {
            limit->kind = invalid[j];
            assert_false(bind_records());
        }
        limit->kind = TYPED_UINT;
        limit->width = 512;
        assert_false(bind_records());
    }
}

static void test_token_reference_type(void **unused) {
    (void) unused;
    load("token_field_after_amount");
    memset(metadata.contract, 0x33, sizeof(metadata.contract));
    input();
    assert_true(typed_data_finish(&parsed, NULL));
    typed_field_t *asset = &parsed.fields[index_of(parsed.primary_type, "asset")];
    assert_true(bind_records());
    asset->kind = TYPED_FIXED_BYTES;
    assert_false(bind_records());
    asset->kind = TYPED_ADDRESS;
    asset->array = true;
    assert_false(bind_records());
}

static void test_raw_target_and_domain(void **unused) {
    (void) unused;
    load("raw_amount");
    metadata.verified = false;
    input();
    assert_true(typed_data_finish(&parsed, NULL));
    assert_true(bind_records());
    typed_field_t *limit = &parsed.fields[index_of(parsed.primary_type, "limit")];
    limit->kind = TYPED_STRUCT;
    assert_false(bind_records());
    limit->kind = TYPED_UINT;
    const char *names[] = {"chainId", "verifyingContract"};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        const size_t index = index_of(parsed.domain_type, names[i]);
        uint8_t *word = parsed.payload + parsed.value_offset[index];
        assert_true(bind_records());
        memset(word, 0, ABI_WORD_LEN);
        assert_false(bind_records());
        memcpy(word, payload + parsed.value_offset[index], ABI_WORD_LEN);
    }
}

static void test_amount_sources_and_unfiltered_values(void **unused) {
    (void) unused;
    load("token_field_after_amount");
    memset(metadata.contract, 0x33, ADDRESS_LENGTH);
    assert_true(finish());
    assert_memory_equal(parsed.digest, expected, 32);
    assert_true(contains("25 TKN"));
    assert_true(contains("message.asset"));
    strcpy(formats.fields[0].token_field, "spender");
    assert_false(finish());
    load("two_tokens");
    assert_false(finish());  // First references 0x33, second the domain's 0x22 token.
    memset(metadata.contract, 0x33, ADDRESS_LENGTH);
    assert_false(finish());  // Both amounts, not only the first, must match.
    strcpy(formats.fields[1].token_field, "asset");
    assert_true(finish());
    assert_true(contains("25 TKN"));
    assert_true(contains("7.5 TKN"));
    load("unfiltered_values");
    assert_true(finish());
    assert_memory_equal(parsed.digest, expected, 32);
    assert_true(contains("message.contacts[1]"));
    assert_true(contains("message.notes"));
    assert_true(contains("_WWWWWW"));
    strcpy(formats.fields[0].field, "contacts");
    assert_false(finish());  // Array filters are explicitly outside this first version.
}

static size_t packet(uint8_t *out,
                     const char *name,
                     const char *label,
                     unsigned kind,
                     const char *token) {
    memset(out, 0, 255);
    out[0] = 1;
    size_t n = TYPED_FILTER_PREFIX_LEN;
    out[n++] = strlen(name);
    memcpy(out + n, name, strlen(name));
    n += strlen(name);
    out[n++] = kind;
    out[n++] = strlen(label);
    memcpy(out + n, label, strlen(label));
    n += strlen(label);
    if (kind == TYPED_FILTER_AMOUNT) {
        out[n++] = strlen(token);
        memcpy(out + n, token, strlen(token));
        n += strlen(token);
    }
    const uint8_t sig[] = {0x30, 6, 2, 1, 1, 2, 1, 1};
    memcpy(out + n, sig, sizeof(sig));
    return n + sizeof(sig);
}

static void test_record_limits(void **unused) {
    (void) unused;
    uint8_t bytes[255];
    size_t body, n = packet(bytes, "limit", "Limit", TYPED_FILTER_AMOUNT, "");
    typed_filter_record_t record;
    assert_true(typed_filter_parse(bytes, n, &record, &body));
    for (size_t i = 0; i < n; i++) assert_false(typed_filter_parse(bytes, i, &record, &body));
    bytes[0] = 2;
    assert_false(typed_filter_parse(bytes, n, &record, &body));
    assert_int_equal(body, 0);

    // Keep exactly one byte less than the declared field length. The remaining
    // characters are valid, so ASan detects a read beyond this exact allocation.
    uint8_t short_record[TYPED_FILTER_PREFIX_LEN + 1 + 16] = {TYPED_FILTER_VERSION};
    short_record[TYPED_FILTER_PREFIX_LEN] = 17;
    memset(short_record + TYPED_FILTER_PREFIX_LEN + 1, 'a', 16);
    assert_false(typed_filter_parse(short_record, sizeof(short_record), &record, &body));
    assert_int_equal(body, 0);

    const char *bad_names[] =
        {"", "message.limit", "1limit", "abcdefghijklmnopqrstuvwxy", "with space", "line\nname"};
    for (size_t i = 0; i < sizeof(bad_names) / sizeof(bad_names[0]); i++) {
        n = packet(bytes, bad_names[i], "Limit", TYPED_FILTER_RAW, "");
        assert_false(typed_filter_parse(bytes, n, &record, &body));
    }
    const char *bad_labels[] =
        {"", "_Limit", "Limit ", "Limit\nSign with", "abcdefghijklmnopqrstuvwxy", "1label"};
    for (size_t i = 0; i < sizeof(bad_labels) / sizeof(bad_labels[0]); i++) {
        n = packet(bytes, "limit", bad_labels[i], TYPED_FILTER_RAW, "");
        assert_false(typed_filter_parse(bytes, n, &record, &body));
    }
    n = packet(bytes,
               "abcdefghijklmnopqrstuvwx",
               "ABCDEFGHIJKLMNOPQRSTUVWX",
               TYPED_FILTER_AMOUNT,
               "abcdefghijklmnopqrstuvwx");
    assert_true(typed_filter_parse(bytes, n, &record, &body));
    assert_int_equal(body, TYPED_FILTER_MAX_BODY);
    bytes[body] = 0x31;
    assert_false(typed_filter_parse(bytes, n, &record, &body));
    n = packet(bytes, "limit", "Limit", 4, "");
    assert_false(typed_filter_parse(bytes, n, &record, &body));
    n = packet(bytes, "limit", "Limit", 0, "");
    assert_false(typed_filter_parse(bytes, n, &record, &body));
    n = packet(bytes, "limit", "Limit", TYPED_FILTER_AMOUNT, "");
    assert_true(typed_filter_parse(bytes, n, &record, &body));
    memset(&formats, 0, sizeof(formats));
    assert_true(typed_filter_add(&formats, &record));
    assert_false(typed_filter_add(&formats, &record));
    record.field.field[0] = 'a';
    record.schema_hash[0] = 1;
    assert_false(typed_filter_add(&formats, &record));
    record.schema_hash[0] = 0;
    record.domain_hash[0] = 1;
    assert_false(typed_filter_add(&formats, &record));
    record.domain_hash[0] = 0;
    for (unsigned i = 1; i < TYPED_FILTER_MAX_COUNT; i++) {
        record.field.field[0] = 'a' + i;
        assert_true(typed_filter_add(&formats, &record));
    }
    record.field.field[0] = 'z';
    assert_false(typed_filter_add(&formats, &record));
}

static void test_datetime_shared(void **unused) {
    (void) unused;
    uint8_t word[ABI_WORD_LEN] = {0};
    char date[UTC_DATETIME_TEXT_SIZE];
    assert_true(format_utc_datetime(word, date, sizeof(date)));
    assert_string_equal(date, "1970-01-01 00:00:00 UTC");
    assert_false(format_utc_datetime(word, date, sizeof(date) - 1));
    const uint8_t timestamp[] = {0x6b, 0x49, 0xd2, 0x00};  // 1800000000
    memcpy(word + sizeof(word) - sizeof(timestamp), timestamp, sizeof(timestamp));
    assert_true(format_utc_datetime(word, date, sizeof(date)));
    assert_string_equal(date, "2027-01-15 08:00:00 UTC");
    const unsigned high_bits[] = {40, 200};
    for (size_t i = 0; i < sizeof(high_bits) / sizeof(high_bits[0]); i++) {
        const size_t pos = sizeof(word) - 1 - high_bits[i] / 8;
        word[pos] = 1;
        assert_false(format_utc_datetime(word, date, sizeof(date)));
        word[pos] = 0;
    }
    const uint8_t last[] = {0x3a, 0xff, 0xf4, 0x41, 0x7f};
    memcpy(word + sizeof(word) - sizeof(last), last, sizeof(last));
    assert_true(format_utc_datetime(word, date, sizeof(date)));
    assert_string_equal(date, "9999-12-31 23:59:59 UTC");
    assert_true(format_review_datetime(word, 256, date, sizeof(date)));
    assert_string_equal(date, "9999-12-31\n23:59:59 UTC");
    word[sizeof(word) - 1]++;
    assert_false(format_review_datetime(word, 256, date, sizeof(date)));
    assert_false(format_utc_datetime(word, date, sizeof(date)));
    memset(word + sizeof(word) - 6, 0xff, 6);
    assert_true(format_review_datetime(word, 48, date, sizeof(date)));
    assert_string_equal(date, "Unlimited");
    assert_false(format_review_datetime(word, 256, date, sizeof(date)));
    memset(word + ABI_UINT256_OFFSET, 0xff, MAX_FIELD_SIZE);
    assert_false(format_utc_datetime(word, date, sizeof(date)));
    assert_true(format_review_datetime(word, 256, date, sizeof(date)));
    assert_string_equal(date, "Unlimited");
    assert_false(format_review_datetime(word, 48, date, sizeof(date)));
    word[0] = 1;
    assert_false(format_review_datetime(word, 256, date, sizeof(date)));
}

int main(void) {
    const struct CMUnitTest tests[] = {cmocka_unit_test(test_review_and_hash),
                                       cmocka_unit_test(test_bindings),
                                       cmocka_unit_test(test_numeric_targets),
                                       cmocka_unit_test(test_token_reference_type),
                                       cmocka_unit_test(test_raw_target_and_domain),
                                       cmocka_unit_test(test_amount_sources_and_unfiltered_values),
                                       cmocka_unit_test(test_record_limits),
                                       cmocka_unit_test(test_datetime_shared)};
    return cmocka_run_group_tests(tests, NULL, NULL);
}

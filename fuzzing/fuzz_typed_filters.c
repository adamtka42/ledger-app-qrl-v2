#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "typed_data_filters.h"

static typed_data_t parsed;
static const uint8_t *domain_value(const char *name) {
    const typed_type_t *root = &parsed.types[parsed.domain_type];
    for (size_t i = 0; i < root->field_count; i++) {
        size_t j = root->first_field + i;
        typed_span_t span = parsed.fields[j].name;
        if (span.length == strlen(name) &&
            memcmp(parsed.payload + span.offset, name, span.length) == 0)
            return parsed.payload + parsed.value_offset[j];
    }
    return NULL;
}
int LLVMFuzzerTestOneInput(const uint8_t *input, size_t size) {
    if (size == 0) return 0;
    typed_filter_set_t set = {0};
    uint8_t count = *input++;
    size--;
    if (count == 0 || count > TYPED_FILTER_MAX_COUNT) return 0;
    for (size_t i = 0; i < count; i++) {
        if (size == 0) return 0;
        size_t length = *input++;
        size--;
        if (length > size) return 0;
        typed_filter_record_t record;
        size_t body;
        if (!typed_filter_parse(input, length, &record, &body) || !typed_filter_add(&set, &record))
            return 0;
        assert(body <= TYPED_FILTER_MAX_BODY && body < length);
        assert(memchr(record.field.field, 0, sizeof(record.field.field)) != NULL);
        assert(memchr(record.field.label, 0, sizeof(record.field.label)) != NULL);
        assert(memchr(record.field.token_field, 0, sizeof(record.field.token_field)) != NULL);
        input += length;
        size -= length;
    }
    if (!typed_data_init(&parsed, size) || !typed_data_feed(&parsed, input, size) ||
        !typed_data_finish(&parsed, NULL))
        return 0;
    uint8_t expected[32];
    memcpy(expected, parsed.digest, 32);
    uint8_t fields = parsed.value_count, pairs = parsed.pair_count;
    token_metadata_t metadata = {0};
    metadata.decimals = count % (TOKEN_DECIMALS_MAX + 1);
    strcpy(metadata.symbol, "TKN");
    const uint8_t *chain = domain_value("chainId"), *token = domain_value("verifyingContract");
    if (chain != NULL) memcpy(metadata.chain_id, chain + ABI_UINT256_OFFSET, MAX_FIELD_SIZE);
    for (size_t i = 0; i < set.count; i++) {
        if (set.fields[i].kind != TYPED_FILTER_AMOUNT) continue;
        metadata.verified = true;
        if (set.fields[i].token_field[0]) {
            const typed_type_t *root = &parsed.types[parsed.primary_type];
            for (size_t j = 0; j < root->field_count; j++) {
                size_t index = root->first_field + j;
                typed_span_t span = parsed.fields[index].name;
                if (span.length == strlen(set.fields[i].token_field) &&
                    memcmp(parsed.payload + span.offset, set.fields[i].token_field, span.length) ==
                        0 &&
                    parsed.fields[index].kind == TYPED_ADDRESS && !parsed.fields[index].array)
                    token = parsed.payload + parsed.value_offset[index];
            }
        }
        break;
    }
    if (token != NULL) memcpy(metadata.contract, token, ADDRESS_LENGTH);
    if (!typed_data_init(&parsed, size) || !typed_data_feed(&parsed, input, size)) return 0;
    // Record trust is simulated; actual P-256 authentication is tested through APDU.
    if (typed_data_finish_filtered(&parsed, NULL, &set, &metadata)) {
        assert(memcmp(expected, parsed.digest, 32) == 0);
        assert(parsed.value_count == fields && parsed.pair_count == pairs);
        assert(parsed.filters == NULL && parsed.finished);
        assert(parsed.review_used <= TYPED_DATA_REVIEW_BYTES);
    } else {
        assert(!parsed.finished && parsed.filters == NULL);
    }
    return 0;
}

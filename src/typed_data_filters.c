#include "typed_data_filters.h"

#include <stdio.h>
#include <string.h>

#include "call_checks.h"
#include "datetime_format.h"
#include "tx_format.h"

_Static_assert(TYPED_FILTER_MAX_BODY + DER_ECDSA_SIG_MAX_LEN <= TYPED_FILTER_MAX_PACKET,
               "a signed filter must fit one short APDU");
_Static_assert(TYPED_FILTER_LABEL_MAX >= TYPED_DATA_MAX_NAME,
               "filter labels must hold the longest accepted name");

typedef enum { FILTER_FIELD_NAME, FILTER_LABEL, FILTER_OPTIONAL_TOKEN } filter_text_kind_t;

static bool letter(uint8_t c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static bool text(const uint8_t *bytes,
                 size_t length,
                 size_t *cursor,
                 char *out,
                 filter_text_kind_t kind) {
    const bool label = kind == FILTER_LABEL;
    if (*cursor >= length) return false;
    size_t n = bytes[(*cursor)++];
    if (n > TYPED_DATA_MAX_NAME || n > length - *cursor ||
        (n == 0 && kind != FILTER_OPTIONAL_TOKEN))
        return false;
    if (n != 0 && !(letter(bytes[*cursor]) || (!label && bytes[*cursor] == '_'))) return false;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = bytes[*cursor + i];
        if (!(letter(c) || (c >= '0' && c <= '9') || c == '_' || (label && (c == ' ' || c == '-'))))
            return false;
    }
    if (label && n != 0 && bytes[*cursor + n - 1] == ' ') return false;
    memcpy(out, bytes + *cursor, n);
    *cursor += n;
    return true;
}

bool typed_filter_parse(const uint8_t *bytes,
                        size_t length,
                        typed_filter_record_t *record,
                        size_t *body_len) {
    if (record == NULL || body_len == NULL) return false;
    memset(record, 0, sizeof(*record));
    *body_len = 0;
    if (bytes == NULL || length < TYPED_FILTER_MIN_BODY + DER_ECDSA_SIG_MIN_LEN ||
        length > TYPED_FILTER_MAX_PACKET || bytes[0] != TYPED_FILTER_VERSION)
        return false;
    memcpy(record->schema_hash, bytes + 1, TYPED_FILTER_HASH_LEN);
    memcpy(record->domain_hash, bytes + 1 + TYPED_FILTER_HASH_LEN, TYPED_FILTER_HASH_LEN);
    size_t cursor = TYPED_FILTER_PREFIX_LEN;
    if (!text(bytes, length, &cursor, record->field.field, FILTER_FIELD_NAME) || cursor >= length)
        return false;
    record->field.kind = bytes[cursor++];
    if (record->field.kind < TYPED_FILTER_RAW || record->field.kind > TYPED_FILTER_DATETIME ||
        !text(bytes, length, &cursor, record->field.label, FILTER_LABEL))
        return false;
    if (record->field.kind == TYPED_FILTER_AMOUNT &&
        !text(bytes, length, &cursor, record->field.token_field, FILTER_OPTIONAL_TOKEN))
        return false;
    if (cursor > TYPED_FILTER_MAX_BODY ||
        !der_signature_is_well_formed(bytes + cursor, length - cursor))
        return false;
    *body_len = cursor;
    return true;
}

bool typed_filter_add(typed_filter_set_t *set, const typed_filter_record_t *record) {
    if (set == NULL || record == NULL || set->count >= TYPED_FILTER_MAX_COUNT) return false;
    if (set->count && (memcmp(set->schema_hash, record->schema_hash, TYPED_FILTER_HASH_LEN) != 0 ||
                       memcmp(set->domain_hash, record->domain_hash, TYPED_FILTER_HASH_LEN) != 0))
        return false;
    for (size_t i = 0; i < set->count; i++)
        if (strcmp(set->fields[i].field, record->field.field) == 0) return false;
    memcpy(set->schema_hash, record->schema_hash, TYPED_FILTER_HASH_LEN);
    memcpy(set->domain_hash, record->domain_hash, TYPED_FILTER_HASH_LEN);
    set->fields[set->count++] = record->field;
    return true;
}

static int field_index(const typed_data_t *data, uint8_t type, const char *name) {
    const typed_type_t *root = &data->types[type];
    for (size_t i = 0; i < root->field_count; i++) {
        const size_t j = root->first_field + i;
        if (data->fields[j].name.length == strlen(name) &&
            memcmp(data->payload + data->fields[j].name.offset, name, strlen(name)) == 0)
            return (int) j;
    }
    return -1;
}

static const uint8_t *value(const typed_data_t *data, int index) {
    if (index < 0 || index >= data->field_count || data->value_offset[index] > data->received_len ||
        ABI_WORD_LEN > data->received_len - data->value_offset[index])
        return NULL;
    return data->payload + data->value_offset[index];
}

bool typed_filter_bind(const typed_data_t *data,
                       const typed_filter_set_t *set,
                       const token_metadata_t *metadata,
                       typed_filter_context_t *context) {
    if (data == NULL || set == NULL || metadata == NULL || context == NULL || !data->finished ||
        set->count == 0 || set->count > TYPED_FILTER_MAX_COUNT || !data->has_chain_id ||
        !data->has_verifying_contract ||
        memcmp(data->schema_hash, set->schema_hash, TYPED_FILTER_HASH_LEN) != 0 ||
        memcmp(data->domain_hash, set->domain_hash, TYPED_FILTER_HASH_LEN) != 0)
        return false;
    memset(context, 0, sizeof(*context));
    context->set = set;
    context->metadata = metadata;
    const uint8_t *chain = value(data, field_index(data, data->domain_type, "chainId"));
    const uint8_t *contract =
        value(data, field_index(data, data->domain_type, "verifyingContract"));
    if (chain == NULL || contract == NULL || all_zero(chain, ABI_WORD_LEN) ||
        all_zero(contract, ABI_WORD_LEN))
        return false;
    bool amounts = false;
    for (size_t i = 0; i < set->count; i++) {
        const typed_filter_t *filter = &set->fields[i];
        int index = field_index(data, data->primary_type, filter->field);
        if (index < 0) return false;
        context->indexes[i] = (uint8_t) index;
        const typed_field_t *field = &data->fields[index];
        if (field->array || field->kind == TYPED_STRUCT) return false;
        if (filter->kind == TYPED_FILTER_RAW) continue;
        if (field->kind != TYPED_UINT || field->width > 256 || value(data, index) == NULL)
            return false;
        if (filter->kind == TYPED_FILTER_DATETIME) {
            char date[UTC_DATETIME_TEXT_SIZE];
            if (!format_review_datetime(value(data, index), field->width, date, sizeof(date)))
                return false;
        } else if (filter->kind == TYPED_FILTER_AMOUNT) {
            const uint8_t *token = contract;
            if (filter->token_field[0]) {
                int token_index = field_index(data, data->primary_type, filter->token_field);
                if (token_index < 0 || data->fields[token_index].array ||
                    data->fields[token_index].kind != TYPED_ADDRESS)
                    return false;
                token = value(data, token_index);
            }
            if (token == NULL || !metadata->verified || !all_zero(chain, ABI_UINT256_OFFSET) ||
                memcmp(chain + ABI_UINT256_OFFSET, metadata->chain_id, MAX_FIELD_SIZE) != 0 ||
                memcmp(token, metadata->contract, ADDRESS_LENGTH) != 0)
                return false;
            amounts = true;
        } else
            return false;
    }
    return amounts || !metadata->verified;
}

const typed_filter_t *typed_filter_for_field(const typed_data_t *data, const typed_field_t *field) {
    if (data->filters == NULL) return NULL;
    for (size_t i = 0; i < data->filters->set->count; i++)
        if (field == &data->fields[data->filters->indexes[i]])
            return &data->filters->set->fields[i];
    return NULL;
}

bool typed_filter_format(const typed_data_t *data,
                         const typed_filter_t *filter,
                         uint16_t width,
                         const uint8_t word[ABI_WORD_LEN],
                         char *out,
                         size_t size) {
    if (data == NULL || data->filters == NULL || filter == NULL || out == NULL) return false;
    if (filter->kind == TYPED_FILTER_RAW) return true;
    if (filter->kind == TYPED_FILTER_DATETIME)
        return format_review_datetime(word, width, out, size);
    const token_metadata_t *metadata = data->filters->metadata;
    if (filter->kind != TYPED_FILTER_AMOUNT || !all_zero(word, ABI_UINT256_OFFSET) ||
        metadata->decimals > TOKEN_DECIMALS_MAX ||
        strnlen(metadata->symbol, sizeof(metadata->symbol)) == 0 ||
        strnlen(metadata->symbol, sizeof(metadata->symbol)) > TOKEN_SYMBOL_MAX)
        return false;
    char integer[TX_FORMAT_MAX_DECIMAL_DIGITS + 1], scaled[TX_FORMAT_MAX_AMOUNT_LEN];
    if (!uint8_array_to_decimal(word + ABI_UINT256_OFFSET,
                                MAX_FIELD_SIZE,
                                integer,
                                sizeof(integer)) ||
        !format_with_decimals(integer, metadata->decimals, scaled, sizeof(scaled)))
        return false;
    int n = snprintf(out, size, "%s %s", scaled, metadata->symbol);
    return n >= 0 && (size_t) n < size;
}

bool typed_data_finish_filtered(typed_data_t *data,
                                typed_data_page_length_t page_length,
                                const typed_filter_set_t *set,
                                const token_metadata_t *metadata) {
    if (data == NULL || data->finished) return false;
    data->hash_only = true;
    if (!typed_data_finish(data, NULL)) {
        data->hash_only = false;
        return false;
    }
    typed_filter_context_t context;
    bool bound = typed_filter_bind(data, set, metadata, &context);
    data->finished = false;
    data->hash_only = false;
    if (!bound) return false;
    uint8_t expected[sizeof(data->digest)];
    memcpy(expected, data->digest, sizeof(expected));
    typed_data_review_reset(data);
    data->value_count = 0;
    data->field_count = 0;
    data->has_chain_id = false;
    data->has_verifying_contract = false;
    memset(data->types, 0, sizeof(data->types));
    memset(data->fields, 0, sizeof(data->fields));
    memset(data->value_offset, 0, sizeof(data->value_offset));
    data->filters = &context;
    bool ok = typed_data_finish(data, page_length) &&
              memcmp(expected, data->digest, sizeof(expected)) == 0;
    data->filters = NULL;
    if (!ok) data->finished = false;
    return ok;
}

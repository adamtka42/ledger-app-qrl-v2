#include "contract_call.h"

#include <string.h>
#include <limits.h>

#include "call_checks.h"
#include "ui/datetime_format.h"
#include "signed_payload.h"

_Static_assert(ABI_CALLDATA_LEN(CONTRACT_CALL_MAX_FIELDS) <= TX_CALLDATA_MAX_LEN,
               "complete contract calldata must fit in retained prefix");
_Static_assert(CONTRACT_DESCRIPTOR_BODY_MAX + DER_ECDSA_SIG_MAX_LEN <= CONTRACT_DESCRIPTOR_MAX_LEN,
               "signed descriptor must fit in one short APDU");

static bool letter(uint8_t c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static bool read_text(const uint8_t *data, size_t len, size_t *pos, char *out, size_t maximum) {
    if (*pos >= len) return false;
    const size_t n = data[(*pos)++];
    if (n == 0 || n > maximum || n > len - *pos || !letter(data[*pos]) || data[*pos + n - 1] == ' ')
        return false;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = data[*pos + i];
        if (!(letter(c) || (c >= '0' && c <= '9') || c == ' ' || c == '-' || c == '_'))
            return false;
    }
    memcpy(out, data + *pos, n);
    *pos += n;
    return true;
}

static bool read_enum(const uint8_t *data,
                      size_t len,
                      size_t *pos,
                      contract_descriptor_t *out,
                      contract_field_t *field) {
    if (*pos >= len) return false;
    const size_t count = data[(*pos)++];
    if (count == 0 || count > CONTRACT_ENUM_MAX_CHOICES - out->choice_count) return false;
    field->format.enumeration.start = out->choice_count;
    field->format.enumeration.count = count;
    for (size_t j = 0; j < count; j++) {
        if (*pos >= len) return false;
        contract_enum_choice_t *choice = &out->choices[out->choice_count];
        choice->value = data[(*pos)++];
        if ((j && choice->value <= out->choices[out->choice_count - 1].value) ||
            !read_text(data, len, pos, choice->label, CONTRACT_CALL_LABEL_MAX))
            return false;
        for (size_t k = field->format.enumeration.start; k < out->choice_count; k++)
            if (strcmp(choice->label, out->choices[k].label) == 0) return false;
        out->choice_count++;
    }
    return true;
}

static bool token_references_valid(const contract_descriptor_t *d) {
    for (size_t i = 0; i < d->field_count; i++) {
        const contract_field_t *field = &d->fields[i];
        if (field->kind == CONTRACT_FIELD_TOKEN_AMOUNT &&
            field->format.token_index != CONTRACT_TOKEN_SELF &&
            (field->format.token_index >= d->field_count ||
             d->fields[field->format.token_index].kind != CONTRACT_FIELD_ADDRESS))
            return false;
    }
    return true;
}

bool contract_descriptor_parse(const uint8_t *data,
                               size_t len,
                               contract_descriptor_t *out,
                               size_t *body_len) {
    if (out == NULL || body_len == NULL) return false;
    memset(out, 0, sizeof(*out));
    *body_len = 0;
    if (data == NULL || len < CONTRACT_DESCRIPTOR_MIN_BODY_LEN + DER_ECDSA_SIG_MIN_LEN ||
        len > CONTRACT_DESCRIPTOR_MAX_LEN ||
        (data[0] != CONTRACT_DESCRIPTOR_VERSION_V1 && data[0] != CONTRACT_DESCRIPTOR_VERSION_V2))
        return false;
    out->version = data[0];
    memcpy(out->chain_id, data + CONTRACT_DESCRIPTOR_CHAIN_ID_OFFSET, MAX_FIELD_SIZE);
    memcpy(out->contract, data + CONTRACT_DESCRIPTOR_CONTRACT_OFFSET, ADDRESS_LENGTH);
    memcpy(out->selector, data + CONTRACT_DESCRIPTOR_SELECTOR_OFFSET, ABI_SELECTOR_LEN);
    if (all_zero(out->chain_id, MAX_FIELD_SIZE) || all_zero(out->contract, ADDRESS_LENGTH))
        return false;
    size_t pos = CONTRACT_DESCRIPTOR_FIXED_LEN;
    if (!read_text(data, len, &pos, out->operation, CONTRACT_CALL_TITLE_MAX) || pos >= len)
        return false;
    out->field_count = data[pos++];
    if (out->field_count == 0 || out->field_count > CONTRACT_CALL_MAX_FIELDS) return false;
    for (size_t i = 0; i < out->field_count; i++) {
        if (pos >= len) return false;
        contract_field_t *field = &out->fields[i];
        field->kind = data[pos++];
        const uint8_t maximum_kind = out->version == CONTRACT_DESCRIPTOR_VERSION_V1
                                         ? CONTRACT_FIELD_BOOL
                                         : CONTRACT_FIELD_ENUM;
        if (field->kind < CONTRACT_FIELD_ADDRESS || field->kind > maximum_kind ||
            !read_text(data, len, &pos, field->label, CONTRACT_CALL_LABEL_MAX))
            return false;
        if (field->kind == CONTRACT_FIELD_TOKEN_AMOUNT) {
            if (pos >= len) return false;
            field->format.token_index = data[pos++];
        } else if (field->kind == CONTRACT_FIELD_ENUM && !read_enum(data, len, &pos, out, field)) {
            return false;
        }
    }
    if (!token_references_valid(out)) return false;
    const size_t maximum_body = out->version == CONTRACT_DESCRIPTOR_VERSION_V1
                                    ? CONTRACT_DESCRIPTOR_V1_BODY_MAX
                                    : CONTRACT_DESCRIPTOR_BODY_MAX;
    if (pos > maximum_body || !der_signature_is_well_formed(data + pos, len - pos)) return false;
    *body_len = pos;
    return true;
}

bool contract_call_matches(const zond_tx_t *tx, const contract_descriptor_t *d) {
    if (tx == NULL || d == NULL || !d->verified) return false;
    if (d->field_count == 0 || d->field_count > CONTRACT_CALL_MAX_FIELDS) return false;
    if (!tx_is_plain_call(tx) || !tx->has_data ||
        tx->data_len != ABI_CALLDATA_LEN((uint32_t) d->field_count))
        return false;
    if (!chain_id_matches(tx, d->chain_id) || memcmp(tx->to, d->contract, ADDRESS_LENGTH) != 0)
        return false;
    if (memcmp(tx->data, d->selector, ABI_SELECTOR_LEN) != 0) return false;
    for (size_t i = 0; i < d->field_count; i++) {
        const uint8_t *word = abi_arg(tx->data, i);
        switch (d->fields[i].kind) {
            case CONTRACT_FIELD_ADDRESS:
                break;
            case CONTRACT_FIELD_UINT256:
            case CONTRACT_FIELD_TOKEN_AMOUNT:
                if (!all_zero(word, ABI_UINT256_OFFSET)) return false;
                break;
            case CONTRACT_FIELD_BOOL:
                if (!all_zero(word, ABI_WORD_LEN - 1) || word[ABI_WORD_LEN - 1] > 1) return false;
                break;
            case CONTRACT_FIELD_DATETIME: {
                uint64_t seconds;
                if (!datetime_is_unlimited(word, 256) && !contract_datetime_seconds(word, &seconds))
                    return false;
                break;
            }
            case CONTRACT_FIELD_ENUM:
                if (!all_zero(word, ABI_WORD_LEN - 1) ||
                    contract_enum_label(d, i, word[ABI_WORD_LEN - 1]) == NULL)
                    return false;
                break;
            default:
                return false;
        }
    }
    return true;
}

const char *contract_enum_label(const contract_descriptor_t *d, size_t index, uint8_t code) {
    if (d == NULL || d->field_count > CONTRACT_CALL_MAX_FIELDS || index >= d->field_count ||
        d->fields[index].kind != CONTRACT_FIELD_ENUM || d->choice_count > CONTRACT_ENUM_MAX_CHOICES)
        return NULL;
    const contract_field_t *field = &d->fields[index];
    const size_t start = field->format.enumeration.start;
    const size_t count = field->format.enumeration.count;
    if (count == 0 || start + count > d->choice_count) return NULL;
    for (size_t j = start; j < start + count; j++)
        if (d->choices[j].value == code) return d->choices[j].label;
    return NULL;
}

bool contract_datetime_seconds(const uint8_t word[ABI_WORD_LEN], uint64_t *seconds) {
    if (word == NULL || seconds == NULL || !all_zero(word, ABI_WORD_LEN - sizeof(uint64_t)))
        return false;
    uint64_t value = 0;
    for (size_t i = ABI_WORD_LEN - sizeof(uint64_t); i < ABI_WORD_LEN; i++)
        value = (value << CHAR_BIT) | word[i];
    if (value > CONTRACT_DATETIME_MAX) return false;
    *seconds = value;
    return true;
}

bool contract_descriptor_uses_token(const contract_descriptor_t *d) {
    if (d == NULL || d->field_count == 0 || d->field_count > CONTRACT_CALL_MAX_FIELDS) return false;
    for (size_t i = 0; i < d->field_count; i++)
        if (d->fields[i].kind == CONTRACT_FIELD_TOKEN_AMOUNT) return true;
    return false;
}

bool contract_call_metadata_matches(const zond_tx_t *tx,
                                    const contract_descriptor_t *d,
                                    const token_metadata_t *metadata) {
    if (tx == NULL || d == NULL || metadata == NULL) return false;
    if (!contract_descriptor_uses_token(d)) return !metadata->verified;
    if (!metadata->verified || !chain_id_matches(tx, metadata->chain_id)) return false;
    for (size_t i = 0; i < d->field_count; i++) {
        const contract_field_t *field = &d->fields[i];
        if (field->kind != CONTRACT_FIELD_TOKEN_AMOUNT) continue;
        const uint8_t *token;
        if (field->format.token_index == CONTRACT_TOKEN_SELF) {
            if (tx->to_len != ADDRESS_LENGTH) return false;
            token = tx->to;
        } else {
            if (field->format.token_index >= d->field_count ||
                d->fields[field->format.token_index].kind != CONTRACT_FIELD_ADDRESS ||
                tx->data_len != ABI_CALLDATA_LEN((uint32_t) d->field_count))
                return false;
            token = abi_arg(tx->data, field->format.token_index);
        }
        if (memcmp(token, metadata->contract, ADDRESS_LENGTH) != 0) return false;
    }
    return true;
}

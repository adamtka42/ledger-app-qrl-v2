#include "trusted_contact.h"
#include <string.h>
#include "call_checks.h"

static bool alphanumeric(uint8_t c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

bool trusted_contact_parse(const uint8_t *data, size_t len, trusted_contact_t *out) {
    if (out == NULL) return false;
    memset(out, 0, sizeof(*out));
    if (data == NULL || len < CONTACT_BODY_FIXED_LEN + 1 || len > CONTACT_BODY_MAX ||
        data[0] != CONTACT_VERSION || all_zero(data + 1, MAX_FIELD_SIZE))
        return false;
    const size_t n = data[CONTACT_BODY_FIXED_LEN - 1];
    if (n == 0 || n > CONTACT_NAME_MAX || len != CONTACT_BODY_FIXED_LEN + n) return false;
    const uint8_t *name = data + CONTACT_BODY_FIXED_LEN;
    if (!alphanumeric(name[0]) || !alphanumeric(name[n - 1])) return false;
    for (size_t i = 0; i < n; i++) {
        const uint8_t c = name[i];
        if (!alphanumeric(c) && c != ' ' && c != '.' && c != '-' && c != '_') return false;
    }
    memcpy(out->chain_id, data + 1, MAX_FIELD_SIZE);
    memcpy(out->address, data + 1 + MAX_FIELD_SIZE, ADDRESS_LENGTH);
    memcpy(out->name, name, n);
    return true;
}

size_t trusted_contact_encode(const trusted_contact_t *contact, uint8_t out[CONTACT_BODY_MAX]) {
    if (contact == NULL || out == NULL) return 0;
    size_t n = 0;
    while (n < sizeof(contact->name) && contact->name[n] != '\0') n++;
    if (n == 0 || n > CONTACT_NAME_MAX) return 0;
    out[0] = CONTACT_VERSION;
    memcpy(out + 1, contact->chain_id, MAX_FIELD_SIZE);
    memcpy(out + 1 + MAX_FIELD_SIZE, contact->address, ADDRESS_LENGTH);
    out[CONTACT_BODY_FIXED_LEN - 1] = n;
    memcpy(out + CONTACT_BODY_FIXED_LEN, contact->name, n);
    return CONTACT_BODY_FIXED_LEN + n;
}

bool trusted_contact_matches(const trusted_contact_t *contact,
                             const zond_tx_t *tx,
                             const uint8_t target[ADDRESS_LENGTH]) {
    return contact != NULL && tx != NULL && target != NULL && contact->verified &&
           tx->to_len == ADDRESS_LENGTH && chain_id_matches(tx, contact->chain_id) &&
           memcmp(contact->address, target, ADDRESS_LENGTH) == 0;
}

#include "trusted_name.h"
#include <string.h>
#include "signed_payload.h"

static bool qns_name_valid(const char *name, size_t n) {
    if (n < 5 || memcmp(name + n - 4, ".qrl", 4) != 0) return false;
    bool label_start = true;
    for (size_t i = 0; i < n; i++) {
        const char c = name[i];
        const bool alnum = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        if (c == '.') {
            if (label_start || name[i - 1] == '-') return false;
            label_start = true;
        } else {
            if (!alnum && (c != '-' || label_start)) return false;
            label_start = false;
        }
    }
    return !label_start && name[n - 1] != '-';
}

bool trusted_name_parse(const uint8_t *data, size_t len, trusted_contact_t *out, size_t *body_len) {
    if (out == NULL) return false;
    memset(out, 0, sizeof(*out));
    if (body_len == NULL) return false;
    *body_len = 0;
    if (data == NULL ||
        len < CONTACT_BODY_FIXED_LEN + 5 + NAME_CHALLENGE_LEN + DER_ECDSA_SIG_MIN_LEN)
        return false;
    const size_t n = data[CONTACT_BODY_FIXED_LEN - 1];
    const size_t contact_len = CONTACT_BODY_FIXED_LEN + n;
    const size_t signed_len = contact_len + NAME_CHALLENGE_LEN;
    if (n < 5 || n > CONTACT_NAME_MAX || signed_len > len ||
        !der_signature_is_well_formed(data + signed_len, len - signed_len))
        return false;
    trusted_contact_t parsed;
    if (!trusted_contact_parse(data, contact_len, &parsed) || !qns_name_valid(parsed.name, n))
        return false;
    *out = parsed;
    *body_len = signed_len;
    return true;
}

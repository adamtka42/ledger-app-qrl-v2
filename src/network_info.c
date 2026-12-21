#include "network_info.h"

#include <string.h>
#include "signed_metadata.h"
#include "sw.h"

#define NETWORK_DOMAIN     "QRL-NETWORK-INFO-V1"
#define NETWORK_HEADER_LEN (1u + NETWORK_CHAIN_ID_LEN)
#define NETWORK_MAX_BODY   (NETWORK_HEADER_LEN + 2u + NETWORK_NAME_MAX_LEN + NETWORK_SYMBOL_MAX_LEN)

_Static_assert(NETWORK_MAX_BODY <= SIGNED_METADATA_MAX_BODY_LEN, "network body too large");
_Static_assert(sizeof(NETWORK_DOMAIN) - 1 <= SIGNED_METADATA_MAX_DOMAIN_LEN, "domain too long");

#ifdef NETWORK_INFO_TEST_KEY
#define NETWORK_INFO_PUBLIC_KEY_BYTES SIGNED_METADATA_TEST_PUBLIC_KEY_BYTES
#endif

// Empty name marks an unused slot. A successful upload replaces the entire record.
static network_info_t cached;

void network_info_clear(void) {
    memset(&cached, 0, sizeof(cached));
}

static bool all_zero(const uint8_t *bytes, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (bytes[i] != 0) return false;
    }
    return true;
}

const network_info_t *network_info_lookup(const uint8_t *chain_id, size_t len) {
    if (!cached.name[0] || !chain_id || !len || len > NETWORK_CHAIN_ID_LEN) return NULL;
    const size_t padding = NETWORK_CHAIN_ID_LEN - len;
    if (!all_zero(cached.chain_id, padding) || memcmp(cached.chain_id + padding, chain_id, len))
        return NULL;
    return &cached;
}

static bool valid_text(const uint8_t *s, size_t len, bool symbol) {
    for (size_t i = 0; i < len; i++) {
        const uint8_t c = s[i];
        if ((c >= 'A' && c <= 'Z') || (i && c >= '0' && c <= '9')) continue;
        if (symbol) return false;
        if (c >= 'a' && c <= 'z') continue;
        if (c == ' ' && i && i + 1 < len && s[i - 1] != ' ') continue;
        return false;
    }
    return true;
}

uint16_t network_info_install(const uint8_t *data, size_t len) {
    // Version + ID + two length-prefixed nonempty strings + signature.
    if (!data || len < NETWORK_HEADER_LEN + 4 + DER_ECDSA_SIG_MIN_LEN ||
        len > NETWORK_MAX_BODY + DER_ECDSA_SIG_MAX_LEN || data[0] != SIGNED_PAYLOAD_VERSION)
        return SW_NETWORK_INFO_INVALID;

    network_info_t next = {0};
    memcpy(next.chain_id, data + 1, NETWORK_CHAIN_ID_LEN);
    if (all_zero(next.chain_id, NETWORK_CHAIN_ID_LEN) ||
        network_name(next.chain_id, NETWORK_CHAIN_ID_LEN))
        return SW_NETWORK_INFO_INVALID;

    size_t pos = NETWORK_HEADER_LEN;
    const size_t name_len = data[pos++];
    if (!name_len || name_len > NETWORK_NAME_MAX_LEN || name_len >= len - pos ||
        !valid_text(data + pos, name_len, false))
        return SW_NETWORK_INFO_INVALID;
    memcpy(next.name, data + pos, name_len);
    if (network_name_reserved(next.name)) return SW_NETWORK_INFO_INVALID;
    pos += name_len;

    const size_t symbol_len = data[pos++];
    if (!symbol_len || symbol_len > NETWORK_SYMBOL_MAX_LEN || symbol_len > len - pos ||
        !valid_text(data + pos, symbol_len, true))
        return SW_NETWORK_INFO_INVALID;
    memcpy(next.symbol, data + pos, symbol_len);
    pos += symbol_len;
    if (!der_signature_is_well_formed(data + pos, len - pos)) return SW_NETWORK_INFO_INVALID;

#ifdef NETWORK_INFO_PUBLIC_KEY_BYTES
    static const uint8_t issuer[] = {NETWORK_INFO_PUBLIC_KEY_BYTES};
    _Static_assert(sizeof(issuer) == SIGNED_METADATA_PUBLIC_KEY_LEN, "wrong issuer key length");
    if (!signed_metadata_verify(issuer,
                                sizeof(issuer),
                                NETWORK_DOMAIN,
                                sizeof(NETWORK_DOMAIN) - 1,
                                data,
                                len,
                                pos))
        return SW_NETWORK_INFO_UNTRUSTED;
    cached = next;
    return SW_OK;
#else
    return SW_NETWORK_INFO_NO_ISSUER;
#endif
}

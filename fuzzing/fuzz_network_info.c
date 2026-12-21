#include <assert.h>
#include <string.h>

#include "network_info.h"
#include "signed_metadata.h"
#include "sw.h"

// Isolate the parser from the SDK. Only the fuzz target links this verifier.
bool signed_metadata_verify(const uint8_t *key,
                            size_t key_len,
                            const char *domain,
                            size_t domain_len,
                            const uint8_t *data,
                            size_t len,
                            size_t body_len) {
    assert(key && key_len == 65);
    assert(domain_len == strlen("QRL-NETWORK-INFO-V1"));
    assert(memcmp(domain, "QRL-NETWORK-INFO-V1", domain_len) == 0);
    assert(body_len >= 37 && body_len <= 59 && body_len <= len);
    assert(der_signature_is_well_formed(data + body_len, len - body_len));
    return true;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    network_info_clear();
    if (network_info_install(data, size) != SW_OK) return 0;
    assert(size >= 45 && size <= 131 && data[0] == 1);
    const network_info_t *record = network_info_lookup(data + 1, 32);
    assert(record && !network_name(data + 1, 32));
    assert(memcmp(record->chain_id, data + 1, 32) == 0);
    assert(!network_name_reserved(record->name));
    const size_t name_len = data[33];
    assert(name_len >= 1 && name_len <= 16);
    assert(strlen(record->name) == name_len && !memcmp(record->name, data + 34, name_len));
    assert(34 + name_len < size);
    const size_t symbol_len = data[34 + name_len];
    assert(symbol_len >= 1 && symbol_len <= 8 && 35 + name_len + symbol_len <= size);
    assert(strlen(record->symbol) == symbol_len);
    assert(!memcmp(record->symbol, data + 35 + name_len, symbol_len));
    assert(der_signature_is_well_formed(data + 35 + name_len + symbol_len,
                                        size - (35 + name_len + symbol_len)));
    return 0;
}

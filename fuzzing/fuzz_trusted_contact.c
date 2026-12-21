#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "trusted_contact.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    trusted_contact_t contact;
    if (!trusted_contact_parse(data, size, &contact)) return 0;
    assert(!contact.verified);
    assert(strlen(contact.name) >= 1 && strlen(contact.name) <= CONTACT_NAME_MAX);
    uint8_t encoded[CONTACT_BODY_MAX];
    size_t len = trusted_contact_encode(&contact, encoded);
    assert(len == size && memcmp(encoded, data, size) == 0);
    zond_tx_t tx = {0};
    tx.to_len = ADDRESS_LENGTH;
    memcpy(tx.to, contact.address, ADDRESS_LENGTH);
    size_t start = 0;
    while (start < MAX_FIELD_SIZE - 1 && contact.chain_id[start] == 0) start++;
    tx.chain_id_len = MAX_FIELD_SIZE - start;
    memcpy(tx.chain_id, contact.chain_id + start, tx.chain_id_len);
    assert(!trusted_contact_matches(&contact, &tx, tx.to));
    contact.verified = true;  // Simulate authentication; parsing never grants it.
    assert(trusted_contact_matches(&contact, &tx, tx.to));
    tx.to[size % ADDRESS_LENGTH] ^= 1;
    assert(!trusted_contact_matches(&contact, &tx, tx.to));
    tx.to[size % ADDRESS_LENGTH] ^= 1;
    tx.chain_id[tx.chain_id_len - 1] ^= 1;
    assert(!trusted_contact_matches(&contact, &tx, tx.to));
    return 0;
}

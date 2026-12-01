#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "tx_types.h"

#define CONTACT_NAME_MAX       24u
#define CONTACT_PROOF_LEN      32u
#define CONTACT_VERSION        1u
#define CONTACT_BODY_FIXED_LEN (1u + MAX_FIELD_SIZE + ADDRESS_LENGTH + 1u)
#define CONTACT_BODY_MAX       (CONTACT_BODY_FIXED_LEN + CONTACT_NAME_MAX)
#define CONTACT_PROOF_DOMAIN   "QRL-CONTACT-PROOF-V1"

typedef struct {
    uint8_t chain_id[MAX_FIELD_SIZE];
    uint8_t address[ADDRESS_LENGTH];
    char name[CONTACT_NAME_MAX + 1];
    bool verified;
    bool qns;  // Issuer-authenticated .qrl name, never set by personal contact parsing.
} trusted_contact_t;

_Static_assert(sizeof(trusted_contact_t) <= 128, "Contact cache must remain bounded");

/* Parse exactly one canonical body, without a proof; parsing never grants trust. */
bool trusted_contact_parse(const uint8_t *data, size_t len, trusted_contact_t *out);
/* Serialize an already parsed contact using the unique V1 wire encoding. */
size_t trusted_contact_encode(const trusted_contact_t *contact, uint8_t out[CONTACT_BODY_MAX]);
/* Match a verified receipt to the full network and the address actually shown as To/Spender. */
bool trusted_contact_matches(const trusted_contact_t *contact,
                             const zond_tx_t *tx,
                             const uint8_t target[ADDRESS_LENGTH]);

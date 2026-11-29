#pragma once
#include "trusted_contact.h"

/* Device-seed-bound HMAC. Call for registration only after explicit user approval.
 * Output is erased on failure; derivation material is erased on every path. */
bool contact_make_proof(const trusted_contact_t *contact, uint8_t proof[CONTACT_PROOF_LEN]);
/* Fixed-length comparison without early exits or a host-visible expected tag. */
bool contact_proof_equal(const uint8_t a[CONTACT_PROOF_LEN], const uint8_t b[CONTACT_PROOF_LEN]);

#include "contact_auth.h"
#include <string.h>
#include "cx.h"
#include "os.h"

bool contact_make_proof(const trusted_contact_t *contact, uint8_t proof[CONTACT_PROOF_LEN]) {
    if (proof == NULL) return false;
    memset(proof, 0, CONTACT_PROOF_LEN);
    static const char domain[] = CONTACT_PROOF_DOMAIN;
    /* All children hardened. This path is inside the app's allowed QRL prefix,
     * but cannot be requested through its public address/signing path validator. */
    static const uint32_t path[] = {0x8000002c, 0x800000ee, 0x80000000, 0x80000000, 0x80000000};
    uint8_t seed[64] = {0};
    uint8_t message[sizeof(domain) - 1 + CONTACT_BODY_MAX] = {0};
    const size_t len = trusted_contact_encode(contact, message + sizeof(domain) - 1);
    bool ok = false;
    if (len == 0) goto cleanup;
    memcpy(message, domain, sizeof(domain) - 1);
    if (os_derive_bip32_no_throw(CX_CURVE_SECP256K1,
                                 path,
                                 sizeof(path) / sizeof(path[0]),
                                 seed,
                                 NULL) != CX_OK)
        goto cleanup;
    ok = cx_hmac_sha256(seed, 32, message, sizeof(domain) - 1 + len, proof, CONTACT_PROOF_LEN) ==
         CONTACT_PROOF_LEN;
cleanup:
    explicit_bzero(seed, sizeof(seed));
    explicit_bzero(message, sizeof(message));
    if (!ok) explicit_bzero(proof, CONTACT_PROOF_LEN);
    return ok;
}

bool contact_proof_equal(const uint8_t a[CONTACT_PROOF_LEN], const uint8_t b[CONTACT_PROOF_LEN]) {
    if (a == NULL || b == NULL) return false;
    volatile uint8_t difference = 0;
    for (size_t i = 0; i < CONTACT_PROOF_LEN; i++) difference |= a[i] ^ b[i];
    return difference == 0;
}

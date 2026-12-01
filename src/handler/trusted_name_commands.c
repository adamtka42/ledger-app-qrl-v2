#include "trusted_name_commands.h"
#include <string.h>
#include "cx.h"
#include "globals.h"
#include "io.h"
#include "request_context.h"
#include "signed_metadata.h"
#include "trusted_name.h"
#include "sw.h"

#if defined(QNS_NAME_TEST_KEY) && defined(QNS_NAME_PUBLIC_KEY_BYTES)
#error "Select either QNS_NAME_PUBLIC_KEY or QNS_NAME_TEST_KEY"
#endif
#ifdef QNS_NAME_TEST_KEY
static const uint8_t ISSUER_KEY[] = {SIGNED_METADATA_TEST_PUBLIC_KEY_BYTES};
#define QNS_HAVE_ISSUER
#elif defined(QNS_NAME_PUBLIC_KEY_BYTES)
static const uint8_t ISSUER_KEY[] = {QNS_NAME_PUBLIC_KEY_BYTES};
#define QNS_HAVE_ISSUER
#endif

_Static_assert(TRUSTED_NAME_BODY_MAX <= SIGNED_METADATA_MAX_BODY_LEN,
               "QNS body exceeds signed metadata workspace");
_Static_assert(sizeof(TRUSTED_NAME_DOMAIN) - 1 <= SIGNED_METADATA_MAX_DOMAIN_LEN,
               "QNS domain exceeds signed metadata workspace");
_Static_assert(TRUSTED_NAME_BODY_MAX + 72 <= 255, "QNS attestation must fit a short APDU");
#ifdef QNS_HAVE_ISSUER
_Static_assert(sizeof(ISSUER_KEY) == SIGNED_METADATA_PUBLIC_KEY_LEN, "Invalid QNS issuer key");
#endif

static int abort_name(uint16_t sw) {
    reset_request_context();
    return io_send_sw(sw);
}

static bool can_provide_name(void) {
    return G_context.req_type == CONFIRM_TRANSACTION && G_context.state == STATE_RECEIVING &&
           G_context.tx_info.stream.total_len == 0 && !G_context.tx_info.contact.verified;
}

int handler_get_name_challenge(const uint8_t *data, size_t len, uint8_t p1, uint8_t p2) {
    (void) data;
    if (p1 != 0 || p2 != 0) return abort_name(SW_WRONG_P1P2);
    if (len != 0) return abort_name(SW_WRONG_DATA_LENGTH);
    if (!can_provide_name() || G_context.tx_info.name_challenge_pending)
        return abort_name(SW_BAD_STATE);
#ifndef QNS_HAVE_ISSUER
    return abort_name(SW_TRUSTED_NAME_NO_ISSUER);
#else
    if (cx_get_random_bytes(G_context.tx_info.name_challenge, NAME_CHALLENGE_LEN) != CX_OK)
        return abort_name(SW_NAME_CHALLENGE_FAIL);
    G_context.tx_info.name_challenge_pending = true;
    return io_send_response_pointer(G_context.tx_info.name_challenge, NAME_CHALLENGE_LEN, SW_OK);
#endif
}

int handler_provide_trusted_name(const uint8_t *data, size_t len, uint8_t p1, uint8_t p2) {
    if (p1 != 0 || p2 != 0) return abort_name(SW_WRONG_P1P2);
    if (!can_provide_name() || !G_context.tx_info.name_challenge_pending)
        return abort_name(SW_BAD_STATE);
    size_t body_len = 0;
    trusted_contact_t *name = &G_context.tx_info.contact;
    if (!trusted_name_parse(data, len, name, &body_len)) return abort_name(SW_TRUSTED_NAME_INVALID);
#ifndef QNS_HAVE_ISSUER
    return abort_name(SW_TRUSTED_NAME_NO_ISSUER);
#else
    // Challenge is public; this comparison establishes session binding, not secrecy.
    if (memcmp(data + body_len - NAME_CHALLENGE_LEN,
               G_context.tx_info.name_challenge,
               NAME_CHALLENGE_LEN) != 0)
        return abort_name(SW_TRUSTED_NAME_UNTRUSTED);
    if (!signed_metadata_verify(ISSUER_KEY,
                                sizeof(ISSUER_KEY),
                                TRUSTED_NAME_DOMAIN,
                                sizeof(TRUSTED_NAME_DOMAIN) - 1,
                                data,
                                len,
                                body_len))
        return abort_name(SW_TRUSTED_NAME_UNTRUSTED);
    explicit_bzero(G_context.tx_info.name_challenge, NAME_CHALLENGE_LEN);
    G_context.tx_info.name_challenge_pending = false;
    name->qns = true;
    name->verified = true;
    return io_send_sw(SW_OK);
#endif
}

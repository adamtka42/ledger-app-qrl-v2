#include "contact_commands.h"
#include <string.h>
#include "globals.h"
#include "request_context.h"
#include "contact_auth.h"
#include "display.h"
#include "io.h"
#include "sw.h"

static int abort_contact(uint16_t status) {
    reset_request_context();
    return io_send_sw(status);
}

/* Personal labels cannot impersonate the namespace used by issuer names.
 * Call only after the common body parser has validated and terminated the name;
 * that parser also serves QNS attestations and must keep accepting .qrl. */
static bool has_reserved_qns_suffix(const trusted_contact_t *contact) {
    const size_t n = strlen(contact->name);
    if (n < 4) return false;
    const char *suffix = contact->name + n - 4;
    return suffix[0] == '.' && (suffix[1] == 'q' || suffix[1] == 'Q') &&
           (suffix[2] == 'r' || suffix[2] == 'R') && (suffix[3] == 'l' || suffix[3] == 'L');
}

int handler_register_contact(const uint8_t *data, size_t len, uint8_t p1, uint8_t p2) {
    /* Register is a new request, never an amendment to an active signing session. */
    reset_request_context();
    if (p1 != 0 || p2 != 0) return abort_contact(SW_WRONG_P1P2);
    if (!trusted_contact_parse(data, len, &G_context.contact_info.contact) ||
        has_reserved_qns_suffix(&G_context.contact_info.contact))
        return abort_contact(SW_CONTACT_INVALID);
    G_context.req_type = CONFIRM_CONTACT;
    G_context.state = STATE_PARSED;
    return ui_display_contact();
}

bool validate_contact(bool confirm) {
    if (G_context.req_type != CONFIRM_CONTACT || G_context.state != STATE_PARSED) {
        abort_contact(SW_BAD_STATE);
        return false;
    }
    if (!confirm) {
        abort_contact(SW_DENY);
        return false;
    }
    uint8_t proof[CONTACT_PROOF_LEN] = {0};
    if (!contact_make_proof(&G_context.contact_info.contact, proof)) {
        explicit_bzero(proof, sizeof(proof));
        abort_contact(SW_CONTACT_AUTH_FAIL);
        return false;
    }
    reset_request_context();
    io_send_response_pointer(proof, sizeof(proof), SW_OK);
    explicit_bzero(proof, sizeof(proof));
    return true;
}

int handler_provide_contact(const uint8_t *data, size_t len, uint8_t p1, uint8_t p2) {
    if (p1 != 0 || p2 != 0) return abort_contact(SW_WRONG_P1P2);
    if (G_context.req_type != CONFIRM_TRANSACTION || G_context.state != STATE_RECEIVING ||
        G_context.tx_info.stream.total_len != 0 || G_context.tx_info.contact.verified ||
        G_context.tx_info.name_challenge_pending)
        return abort_contact(SW_BAD_STATE);
    trusted_contact_t *contact = &G_context.tx_info.contact;
    if (data == NULL || len <= CONTACT_PROOF_LEN ||
        !trusted_contact_parse(data, len - CONTACT_PROOF_LEN, contact) ||
        has_reserved_qns_suffix(contact))
        return abort_contact(SW_CONTACT_INVALID);
    uint8_t expected[CONTACT_PROOF_LEN] = {0};
    if (!contact_make_proof(contact, expected)) return abort_contact(SW_CONTACT_AUTH_FAIL);
    const bool valid = contact_proof_equal(expected, data + len - CONTACT_PROOF_LEN);
    explicit_bzero(expected, sizeof(expected));
    if (!valid) return abort_contact(SW_CONTACT_UNTRUSTED);
    contact->verified = true;
    return io_send_sw(SW_OK);
}

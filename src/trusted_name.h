#pragma once

#include "trusted_contact.h"

#define TRUSTED_NAME_DOMAIN   "QRL-TRUSTED-NAME-V1"
#define NAME_CHALLENGE_LEN    32u
#define TRUSTED_NAME_BODY_MAX (CONTACT_BODY_MAX + NAME_CHALLENGE_LEN)

/* V1 contact-shaped name/address/network body, followed by a 32-byte challenge
 * and one DER signature. Parsing does not grant trust. Only lowercase ASCII
 * DNS-style labels ending in .qrl, with at most CONTACT_NAME_MAX bytes. */
bool trusted_name_parse(const uint8_t *data, size_t len, trusted_contact_t *out, size_t *body_len);

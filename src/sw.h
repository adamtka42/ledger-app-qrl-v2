#pragma once

/**
 * Status word for success.
 */
#define SW_OK 0x9000
/**
 * Status word for invalid token metadata format or field values.
 */
#define SW_TOKEN_METADATA_INVALID 0x6A80
/**
 * Status word for failed token metadata authentication.
 */
#define SW_TOKEN_METADATA_UNTRUSTED 0x6982
/**
 * Status word for no configured token metadata issuer.
 */
#define SW_TOKEN_METADATA_NO_ISSUER 0x6A88
/**
 * Status word for denied by user.
 */
#define SW_DENY 0x6985
/**
 * Status word for incorrect P1 or P2.
 */
#define SW_WRONG_P1P2 0x6A86
/**
 * Status word for either wrong Lc or length of APDU command less than 5.
 */
#define SW_WRONG_DATA_LENGTH 0x6A87
/**
 * Status word for unknown command with this INS.
 */
#define SW_INS_NOT_SUPPORTED 0x6D00
/**
 * Status word for instruction class is different than CLA.
 */
#define SW_CLA_NOT_SUPPORTED 0x6E00
/**
 * Status word for wrong response length (buffer too small or too big).
 */
#define SW_WRONG_RESPONSE_LENGTH 0xB000
/**
 * Status word for fail to display BIP32 path.
 */
#define SW_DISPLAY_BIP32_PATH_FAIL 0xB001
/**
 * Status word for fail to display address.
 */
#define SW_DISPLAY_ADDRESS_FAIL 0xB002
/**
 * Status word for fail to display amount.
 */
#define SW_DISPLAY_AMOUNT_FAIL 0xB003
/**
 * Status word for fail of transaction parsing.
 */
#define SW_TX_PARSING_FAIL 0xB005
/**
 * Status word for fail of transaction hash.
 */
#define SW_TX_HASH_FAIL 0xB006
/**
 * Status word for bad state.
 */
#define SW_BAD_STATE 0xB007
/**
 * Status word for signature fail.
 */
#define SW_SIGNATURE_FAIL 0xB008

/**
 * Status word for malformed contact body or unsupported name characters.
 */
#define SW_CONTACT_INVALID 0x6A90
/**
 * Status word for a contact proof that does not authenticate on this seed.
 */
#define SW_CONTACT_UNTRUSTED 0x6A91
/**
 * Status word for a contact bound to a different transaction target or network.
 */
#define SW_CONTACT_MISMATCH 0x6A92
/**
 * Status word for a failure to derive or compute contact authentication material.
 */
#define SW_CONTACT_AUTH_FAIL 0xB009

/**
 * Malformed issuer-signed QNS name, challenge or signature encoding.
 */
#define SW_TRUSTED_NAME_INVALID 0x6A93
/**
 * QNS issuer signature or transaction-session challenge does not match.
 */
#define SW_TRUSTED_NAME_UNTRUSTED 0x6A94
/**
 * No trusted QNS name issuer configured in this build.
 */
#define SW_TRUSTED_NAME_NO_ISSUER 0x6A95
/**
 * Failed to generate the QNS session challenge.
 */
#define SW_NAME_CHALLENGE_FAIL 0xB00A

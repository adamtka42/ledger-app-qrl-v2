#pragma once

/**
 * Status word for success.
 */
#define SW_OK 0x9000
/**
 * Status word for message bytes that cannot be safely reviewed as supported text.
 */
#define SW_MESSAGE_INVALID 0x6A80
/**
 * Status word for malformed or unsupported QRL typed-data schemas or values.
 */
#define SW_TYPED_DATA_INVALID SW_MESSAGE_INVALID /* the same status on purpose */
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
 * Status word for malformed, duplicate or excessive typed-data format records.
 */
#define SW_TYPED_FILTER_INVALID 0x6A96
/**
 * Status word for a failed typed-data format record signature.
 */
#define SW_TYPED_FILTER_UNTRUSTED 0x6A97
/**
 * Status word for no configured typed-data format authority.
 */
#define SW_TYPED_FILTER_NO_ISSUER 0x6A98
/**
 * Status word for formats that do not match the typed message or token metadata.
 */
#define SW_TYPED_FILTER_MISMATCH 0x6A99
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

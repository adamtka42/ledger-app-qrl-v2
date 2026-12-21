#pragma once

#include <stddef.h>  // size_t
#include <stdint.h>  // uint*_t

#include "bip32.h"

#include "constants.h"
#include "constant.h"
#include "tx_types.h"
#include "token_call.h"
#include "trusted_contact.h"
#include "keccak256.h"  // keccak256_ctx

/**
 * Enumeration with expected INS of APDU commands.
 */
typedef enum {
    GET_VERSION = 0x03,     /// version of the application
    GET_APP_NAME = 0x04,    /// name of the application
    GET_PUBLIC_KEY = 0x05,  /// public key of corresponding BIP32 path
    SIGN_TX = 0x06,         /// sign transaction with BIP32 path
    VERIFY_MSG = 0x07,      /// verify message with BIP32 path
    PROVIDE_TOKEN_METADATA = 0x0A,
    REGISTER_CONTACT = 0x0F,     /// approve a local contact and return a device-bound proof
    PROVIDE_CONTACT = 0x10,      /// authenticate one contact for the current transaction
    GET_NAME_CHALLENGE = 0x11,   /// issue a challenge for one signed QNS name
    PROVIDE_TRUSTED_NAME = 0x12  /// authenticate an issuer-signed QNS name
} command_e;
/**
 * Enumeration with parsing state.
 */
typedef enum {
    STATE_NONE,       /// No state
    STATE_RECEIVING,  /// Validated signing path, receiving transaction data
    STATE_PARSED,     /// Request data parsed and ready for review
    STATE_APPROVED    /// Transaction data approved
} state_e;

/**
 * Enumeration with user request type.
 */
typedef enum {
    CONFIRM_ADDRESS,      /// confirm address derived from public key
    CONFIRM_TRANSACTION,  /// confirm transaction information
    CONFIRM_CONTACT       /// approve a reusable name/address/network binding
} request_type_e;

/**
 * Structure for public key context information.
 */
typedef struct {
    uint8_t raw_public_key[65];  /// format (1), x-coordinate (32), y-coodinate (32)
    uint8_t chain_code[32];      /// for public key derivation
    uint8_t address[24];
} pubkey_ctx_t;

/**
 * Structure for transaction information context.
 */
typedef struct {
    tx_stream_t stream;               /// streaming RLP parser position, kept between APDUs
    keccak256_ctx hash_ctx;           /// Keccak-256 of the raw bytes, fed chunk by chunk
    uint8_t m_hash[32];               /// message hash digest
    zond_tx_t tx_data;                /// decoded fields for display
    token_metadata_t token_metadata;  /// authenticated for this signing session only
    token_call_t token_call;
    trusted_contact_t contact;   /// one authenticated target name, never signing authorization
    uint8_t name_challenge[32];  /// random nonce for this transaction session only
    bool name_challenge_pending;
} transaction_ctx_t;

/* Registration review buffers share the global request union with transactions. */
typedef struct {
    trusted_contact_t contact;
    char address[1 + ADDRESS_LENGTH * 2 + 1];
    char chain[79];  // uint256 decimal and NUL
} contact_registration_t;

/**
 * Structure for global context.
 */
typedef struct {
    state_e state;  /// state of the context
    union {
        contact_registration_t contact_info;
        pubkey_ctx_t pk_info;       /// public key context
        transaction_ctx_t tx_info;  /// transaction context
    };
    request_type_e req_type;              /// user request
    uint32_t bip32_path[MAX_BIP32_PATH];  /// BIP32 path
    uint8_t bip32_path_len;               /// length of BIP32 path
    uint8_t address[ADDRESS_SIZE];
} global_ctx_t;

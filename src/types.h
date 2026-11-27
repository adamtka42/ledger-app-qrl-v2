#pragma once

#include <stddef.h>  // size_t
#include <stdint.h>  // uint*_t

#include "bip32.h"

#include "constants.h"
#include "constant.h"
#include "tx_types.h"
#include "token_call.h"
#include "contract_call.h"
#include "nft_call.h"
#ifdef HAVE_STAKING_DEPOSIT
#include "staking_deposit.h"
#endif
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
    PROVIDE_CONTRACT_DESCRIPTOR = 0x0B,  /// authenticated static contract call description
    PROVIDE_NFT_METADATA = 0x0D          /// authenticated NFT collection name
} command_e;
/**
 * Enumeration with parsing state.
 */
typedef enum {
    STATE_NONE,       /// No state
    STATE_RECEIVING,  /// Validated signing path, receiving transaction data
    STATE_PARSED,     /// Transaction data parsed
    STATE_APPROVED    /// Transaction data approved
} state_e;

/**
 * Enumeration with user request type.
 */
typedef enum {
    CONFIRM_ADDRESS,     /// confirm address derived from public key
    CONFIRM_TRANSACTION  /// confirm transaction information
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
    contract_descriptor_t contract_descriptor;  /// verified and consumed within this session
    bool contract_call;                         /// complete transaction matched descriptor
    nft_metadata_t nft_metadata;                /// authenticated for this signing session only
    nft_call_t nft_call;
#ifdef HAVE_STAKING_DEPOSIT
    staking_deposit_t staking;
    bool staking_call;
#endif
} transaction_ctx_t;

/**
 * Structure for global context.
 */
typedef struct {
    state_e state;  /// state of the context
    union {
        pubkey_ctx_t pk_info;       /// public key context
        transaction_ctx_t tx_info;  /// transaction context
    };
    request_type_e req_type;              /// user request
    uint32_t bip32_path[MAX_BIP32_PATH];  /// BIP32 path
    uint8_t bip32_path_len;               /// length of BIP32 path
    uint8_t address[ADDRESS_SIZE];
} global_ctx_t;

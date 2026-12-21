#pragma once

#include "qrvm_abi.h"
#include "tx_types.h"

/* Collection names are attested by the metadata issuer, never read from the
 * contract or supplied unsigned by the host. */
#define NFT_NAME_MAX           32
#define NFT_METADATA_DOMAIN    "QRL-NFT-METADATA-V1"
#define NFT_METADATA_FIXED_LEN (1 + MAX_FIELD_SIZE + ADDRESS_LENGTH + 1)
#define NFT_METADATA_BODY_MAX  (NFT_METADATA_FIXED_LEN + NFT_NAME_MAX)

/* Five head words, two arrays with length words and a length-prefixed
 * receiver payload. The review shows every item and every attached byte. */
#define NFT_BATCH_MAX         4
#define NFT_RECEIVER_DATA_MAX ABI_WORD_LEN
#define NFT_CALL_CALLDATA_MAX ABI_CALLDATA_LEN(5 + 2 * (1 + NFT_BATCH_MAX) + 2)

typedef struct {
    uint8_t chain_id[MAX_FIELD_SIZE];
    uint8_t contract[ADDRESS_LENGTH];
    char name[NFT_NAME_MAX + 1];
    bool verified;
} nft_metadata_t;

typedef enum {
    NFT_CALL_NONE = 0,
    NFT_CALL_TRANSFER,     // single or batch transfer
    NFT_CALL_APPROVE,      // one token ID; a zero spender clears the approval
    NFT_CALL_APPROVE_ALL,  // operator for the whole collection, granted or revoked
} nft_call_kind_e;

/* Borrow validated slices of the transaction's retained calldata. The caller
 * keeps it immutable until all review strings have been formatted. For batches, IDs and quantities
 * start at the low half of their first word and advance by ABI_WORD_LEN. */
typedef struct {
    const uint8_t *owner;
    const uint8_t *target;
    const uint8_t *token_id;
    const uint8_t *quantity;  // NULL for transfers without quantities and approvals
    const uint8_t *receiver_data;
    nft_call_kind_e kind;
    uint8_t batch_count;  // zero for non-batch operations
    uint8_t receiver_data_len;
    bool approved;
} nft_call_t;

/* Parse the versioned payload, returning the signed body length. The remaining
 * bytes are a DER ECDSA signature. Parsing alone never authenticates metadata. */
bool nft_metadata_parse(const uint8_t *data, size_t len, nft_metadata_t *out, size_t *body_len);

/* Match the complete transaction against verified, session-local metadata.
 * Unsupported calls remain eligible only for the ordinary blind-signing flow. */
bool nft_call_prepare(const zond_tx_t *tx, const nft_metadata_t *metadata, nft_call_t *out);

/* Return true only for a single-token approval of the zero address. */
bool nft_call_is_approval_revocation(const nft_call_t *call);

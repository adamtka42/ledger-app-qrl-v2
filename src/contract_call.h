#pragma once

#include "qrvm_abi.h"
#include "tx_types.h"
#include "token_call.h"
#include "signed_payload.h"

/* V1 describes every argument, in order, as a static 64-byte QRVM ABI word.
 * No offsets, omitted words, dynamic values, native value or access lists. */
#define CONTRACT_CALL_MAX_FIELDS       3
#define CONTRACT_CALL_TITLE_MAX        24
#define CONTRACT_CALL_LABEL_MAX        12
#define CONTRACT_DESCRIPTOR_DOMAIN     "QRL-CONTRACT-DESCRIPTOR-V1"
#define CONTRACT_DESCRIPTOR_V2_DOMAIN  "QRL-CONTRACT-DESCRIPTOR-V2"
#define CONTRACT_ENUM_MAX_CHOICES      4u
#define CONTRACT_TOKEN_SELF            255u
#define CONTRACT_DATETIME_MAX          UINT64_C(253402300799)
#define CONTRACT_DESCRIPTOR_VERSION_V1 1u
#define CONTRACT_DESCRIPTOR_VERSION_V2 2u
/* Signed descriptor: version, chain ID, contract, selector, then the title, the
 * field count and each field's kind and label. */
#define CONTRACT_DESCRIPTOR_CHAIN_ID_OFFSET 1
#define CONTRACT_DESCRIPTOR_CONTRACT_OFFSET (CONTRACT_DESCRIPTOR_CHAIN_ID_OFFSET + MAX_FIELD_SIZE)
#define CONTRACT_DESCRIPTOR_SELECTOR_OFFSET (CONTRACT_DESCRIPTOR_CONTRACT_OFFSET + ADDRESS_LENGTH)
#define CONTRACT_DESCRIPTOR_FIXED_LEN       (CONTRACT_DESCRIPTOR_SELECTOR_OFFSET + ABI_SELECTOR_LEN)
/* Shortest body: a one-letter title, the field count and one field with a one-letter label. */
#define CONTRACT_DESCRIPTOR_MIN_BODY_LEN (CONTRACT_DESCRIPTOR_FIXED_LEN + 2 + 1 + 3)
#define CONTRACT_DESCRIPTOR_MAX_LEN      255 /* one short APDU */
/* V2 has a bounded variable-size body; reserve room for any DER signature. */
#define CONTRACT_DESCRIPTOR_BODY_MAX (CONTRACT_DESCRIPTOR_MAX_LEN - DER_ECDSA_SIG_MAX_LEN)
/* Fixed prefix, operation length/text, field count and each kind/length/label. */
#define CONTRACT_DESCRIPTOR_V1_BODY_MAX                                \
    (CONTRACT_DESCRIPTOR_FIXED_LEN + 1 + CONTRACT_CALL_TITLE_MAX + 1 + \
     CONTRACT_CALL_MAX_FIELDS * (2 + CONTRACT_CALL_LABEL_MAX))

typedef enum {
    CONTRACT_FIELD_ADDRESS = 1,
    CONTRACT_FIELD_UINT256 = 2,
    CONTRACT_FIELD_BOOL = 3,
    CONTRACT_FIELD_TOKEN_AMOUNT = 4,
    CONTRACT_FIELD_DATETIME = 5,
    CONTRACT_FIELD_ENUM = 6,
} contract_field_kind_e;

typedef struct {
    uint8_t kind;
    char label[CONTRACT_CALL_LABEL_MAX + 1];
    union {
        uint8_t token_index;
        struct {
            uint8_t start, count;
        } enumeration;
    } format;
} contract_field_t;

typedef struct {
    uint8_t value;
    char label[CONTRACT_CALL_LABEL_MAX + 1];
} contract_enum_choice_t;

typedef struct {
    uint8_t chain_id[MAX_FIELD_SIZE];
    uint8_t contract[ADDRESS_LENGTH];
    uint8_t selector[ABI_SELECTOR_LEN];
    char operation[CONTRACT_CALL_TITLE_MAX + 1];
    contract_field_t fields[CONTRACT_CALL_MAX_FIELDS];
    uint8_t field_count;
    uint8_t version;
    uint8_t choice_count;
    contract_enum_choice_t choices[CONTRACT_ENUM_MAX_CHOICES];
    bool verified;
} contract_descriptor_t;

/* Decode an untrusted descriptor plus DER signature. Never sets verified. */
bool contract_descriptor_parse(const uint8_t *data,
                               size_t len,
                               contract_descriptor_t *out,
                               size_t *body_len);

/* Require an authenticated descriptor and a complete, canonical supported call. */
bool contract_call_matches(const zond_tx_t *tx, const contract_descriptor_t *descriptor);

/* Every amount uses one authenticated token metadata record. Its token address
 * is either the call target (255) or an explicitly described address argument. */
bool contract_descriptor_uses_token(const contract_descriptor_t *descriptor);
/* Additional asset binding check; call after contract_call_matches succeeds. */
bool contract_call_metadata_matches(const zond_tx_t *tx,
                                    const contract_descriptor_t *descriptor,
                                    const token_metadata_t *metadata);
/* Look up only this enum field's choices; NULL for an unknown code or invalid range. */
const char *contract_enum_label(const contract_descriptor_t *descriptor,
                                size_t index,
                                uint8_t code);
bool contract_datetime_seconds(const uint8_t word[ABI_WORD_LEN], uint64_t *seconds);

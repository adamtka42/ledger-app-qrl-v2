#include "nft_call.h"

#include <string.h>

#include "call_checks.h"
#include "signed_payload.h"

_Static_assert(NFT_CALL_CALLDATA_MAX <= TX_CALLDATA_MAX_LEN,
               "NFT calldata must fit in the retained transaction prefix");

typedef enum {
    ARG_OWNER,
    ARG_TARGET,
    ARG_ID,
    ARG_QUANTITY,
    ARG_BOOL,
    ARG_IDS,
    ARG_QUANTITIES,
    ARG_BYTES,
} arg_e;

#define MAX_ARGS 5

typedef struct {
    uint8_t selector[ABI_SELECTOR_LEN];
    uint8_t kind;  // nft_call_kind_e
    uint8_t arg_count;
    uint8_t args[MAX_ARGS];  // arg_e
} profile_t;

/* Same signatures as the ERC-721 and ERC-1155 calls they correspond to. */
static const profile_t PROFILES[] = {
    // transferFrom(address,address,uint256)
    {{0x23, 0xb8, 0x72, 0xdd}, NFT_CALL_TRANSFER, 3, {ARG_OWNER, ARG_TARGET, ARG_ID}},
    // safeTransferFrom(address,address,uint256)
    {{0x42, 0x84, 0x2e, 0x0e}, NFT_CALL_TRANSFER, 3, {ARG_OWNER, ARG_TARGET, ARG_ID}},
    // safeTransferFrom(address,address,uint256,bytes)
    {{0xb8, 0x8d, 0x4f, 0xde}, NFT_CALL_TRANSFER, 4, {ARG_OWNER, ARG_TARGET, ARG_ID, ARG_BYTES}},
    // safeTransferFrom(address,address,uint256,uint256,bytes)
    {{0xf2, 0x42, 0x43, 0x2a},
     NFT_CALL_TRANSFER,
     5,
     {ARG_OWNER, ARG_TARGET, ARG_ID, ARG_QUANTITY, ARG_BYTES}},
    // safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)
    {{0x2e, 0xb2, 0xc2, 0xd6},
     NFT_CALL_TRANSFER,
     5,
     {ARG_OWNER, ARG_TARGET, ARG_IDS, ARG_QUANTITIES, ARG_BYTES}},
    // approve(address,uint256)
    {{0x09, 0x5e, 0xa7, 0xb3}, NFT_CALL_APPROVE, 2, {ARG_TARGET, ARG_ID}},
    // setApprovalForAll(address,bool)
    {{0xa2, 0x2c, 0xb4, 0x65}, NFT_CALL_APPROVE_ALL, 2, {ARG_TARGET, ARG_BOOL}},
};

static bool name_char(uint8_t c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

bool nft_metadata_parse(const uint8_t *data, size_t len, nft_metadata_t *out, size_t *body_len) {
    if (out == NULL || body_len == NULL) return false;
    memset(out, 0, sizeof(*out));
    *body_len = 0;
    if (data == NULL || len < NFT_METADATA_FIXED_LEN + 1 + DER_ECDSA_SIG_MIN_LEN ||
        data[0] != SIGNED_PAYLOAD_VERSION)
        return false;

    const size_t name_len = data[NFT_METADATA_FIXED_LEN - 1];
    const size_t signed_len = NFT_METADATA_FIXED_LEN + name_len;
    if (name_len == 0 || name_len > NFT_NAME_MAX || len < signed_len + DER_ECDSA_SIG_MIN_LEN)
        return false;

    memcpy(out->chain_id, data + 1, MAX_FIELD_SIZE);
    memcpy(out->contract, data + 1 + MAX_FIELD_SIZE, ADDRESS_LENGTH);
    if (all_zero(out->chain_id, sizeof(out->chain_id)) ||
        all_zero(out->contract, sizeof(out->contract)))
        return false;

    /* Printable and unambiguous on every screen: no leading, trailing or
     * repeated separators, so a name cannot be padded to look like another. */
    const uint8_t *name = data + NFT_METADATA_FIXED_LEN;
    if (!name_char(name[0]) || !name_char(name[name_len - 1])) return false;
    for (size_t i = 0; i < name_len; i++) {
        const uint8_t c = name[i];
        const bool separator = (c == ' ' || c == '.' || c == '-' || c == '_');
        if (!name_char(c) && !(separator && name_char(name[i - 1]))) return false;
        out->name[i] = (char) c;
    }

    if (!der_signature_is_well_formed(data + signed_len, len - signed_len)) return false;
    *body_len = signed_len;
    return true;
}

static bool decode_array(const uint8_t *data,
                         size_t words,
                         size_t *next,
                         size_t index,
                         bool quantities,
                         nft_call_t *call) {
    const size_t first = *next + 1;
    size_t length;
    if (!abi_take_tail(data, words, next, index, true, &length) || length == 0 ||
        length > NFT_BATCH_MAX || (quantities && length != call->batch_count))
        return false;
    for (size_t j = first; j < *next; j++) {
        const uint8_t *item = abi_arg(data, j);
        if (!all_zero(item, ABI_UINT256_OFFSET) ||
            (quantities && all_zero(item + ABI_UINT256_OFFSET, MAX_FIELD_SIZE)))
            return false;
    }
    const uint8_t *values = abi_arg(data, first) + ABI_UINT256_OFFSET;
    if (quantities) {
        call->quantity = values;
    } else {
        call->token_id = values;
        call->batch_count = (uint8_t) length;
    }
    return true;
}

static bool decode_receiver_data(const uint8_t *data,
                                 size_t words,
                                 size_t *next,
                                 size_t index,
                                 nft_call_t *call) {
    const size_t first = *next + 1;
    size_t length;
    if (!abi_take_tail(data, words, next, index, false, &length) || length > NFT_RECEIVER_DATA_MAX)
        return false;
    if (length == 0) return true;
    const uint8_t *bytes = abi_arg(data, first);
    if (!all_zero(bytes + length, ABI_WORD_LEN - length)) return false;
    call->receiver_data = bytes;
    call->receiver_data_len = (uint8_t) length;
    return true;
}

static bool decode_args(const zond_tx_t *tx, const profile_t *p, nft_call_t *call) {
    const uint8_t *data = tx->data;
    const size_t size = tx->data_len - ABI_SELECTOR_LEN;
    const size_t words = size / ABI_WORD_LEN;
    size_t next = p->arg_count;
    if (size % ABI_WORD_LEN != 0 || words < next) return false;
    for (size_t i = 0; i < p->arg_count; i++) {
        const uint8_t *word = abi_arg(data, i);
        const uint8_t *low = word + ABI_UINT256_OFFSET;
        switch (p->args[i]) {
            case ARG_OWNER:
                call->owner = word;
                break;
            case ARG_TARGET:
                call->target = word;
                break;
            case ARG_ID:
                if (!all_zero(word, ABI_UINT256_OFFSET)) return false;
                call->token_id = low;
                break;
            case ARG_QUANTITY:
                if (!all_zero(word, ABI_UINT256_OFFSET) || all_zero(low, MAX_FIELD_SIZE))
                    return false;
                call->quantity = low;
                break;
            case ARG_BOOL:
                if (!all_zero(word, ABI_WORD_LEN - 1) || word[ABI_WORD_LEN - 1] > 1) return false;
                call->approved = word[ABI_WORD_LEN - 1] == 1;
                break;
            case ARG_IDS:
            case ARG_QUANTITIES:
                if (!decode_array(data, words, &next, i, p->args[i] == ARG_QUANTITIES, call))
                    return false;
                break;
            case ARG_BYTES:
                if (!decode_receiver_data(data, words, &next, i, call)) return false;
                break;
            default:
                return false;
        }
    }
    return next == words && call->target != NULL &&
           (p->kind != NFT_CALL_APPROVE_ALL || !all_zero(call->target, ADDRESS_LENGTH));
}

/* A call that only carries calldata: it moves no native coins and has no
 * access list, so everything it does is described by the decoded arguments. */
static bool tx_has_nft_call_shape(const zond_tx_t *tx) {
    if (!tx_is_plain_call(tx)) return false;
    return tx->has_data && tx->data_len >= ABI_SELECTOR_LEN &&
           tx->data_len <= NFT_CALL_CALLDATA_MAX;
}

bool nft_call_prepare(const zond_tx_t *tx, const nft_metadata_t *metadata, nft_call_t *out) {
    if (out == NULL) return false;
    memset(out, 0, sizeof(*out));
    if (tx == NULL || metadata == NULL || !metadata->verified) return false;
    if (!tx_has_nft_call_shape(tx) || !chain_id_matches(tx, metadata->chain_id)) return false;
    if (memcmp(tx->to, metadata->contract, ADDRESS_LENGTH) != 0) return false;

    const profile_t *profile = NULL;
    for (size_t i = 0; i < sizeof(PROFILES) / sizeof(PROFILES[0]); i++) {
        if (memcmp(tx->data, PROFILES[i].selector, ABI_SELECTOR_LEN) == 0) {
            profile = &PROFILES[i];
            break;
        }
    }
    if (profile == NULL) return false;
    nft_call_t parsed = {.kind = (nft_call_kind_e) profile->kind};
    if (!decode_args(tx, profile, &parsed)) return false;
    *out = parsed;
    return true;
}

bool nft_call_is_approval_revocation(const nft_call_t *call) {
    return call != NULL && call->kind == NFT_CALL_APPROVE && call->target != NULL &&
           all_zero(call->target, ADDRESS_LENGTH);
}

#undef NDEBUG
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "nft_call.h"

static bool zero_bytes(const uint8_t *data, size_t size) {
    for (size_t i = 0; i < size; i++)
        if (data[i] != 0) return false;
    return true;
}

static void check_transfer(const zond_tx_t *tx, const nft_call_t *call) {
    const uint8_t *end = tx->data + tx->data_len;
    assert(call->owner == abi_arg(tx->data, 0));
    assert(call->target == abi_arg(tx->data, 1));
    assert(call->batch_count <= NFT_BATCH_MAX);
    const size_t count = call->batch_count ? call->batch_count : 1;
    const size_t ids = call->batch_count ? 6 : 2;
    const size_t quantities = call->batch_count ? 7 + count : 3;
    assert(call->token_id == abi_arg(tx->data, ids) + ABI_UINT256_OFFSET);
    if (call->batch_count) {
        assert(call->quantity != NULL);
        assert(tx->data_len == ABI_CALLDATA_LEN(8 + 2 * count + (call->receiver_data_len != 0)));
    }
    if (call->quantity)
        assert(call->quantity == abi_arg(tx->data, quantities) + ABI_UINT256_OFFSET);
    for (size_t i = 0; i < count; ++i) {
        const uint8_t *id = abi_arg(tx->data, ids + i);
        assert(id + ABI_WORD_LEN <= end && zero_bytes(id, ABI_UINT256_OFFSET));
        if (call->quantity) {
            const uint8_t *qty = abi_arg(tx->data, quantities + i);
            assert(qty + ABI_WORD_LEN <= end && zero_bytes(qty, ABI_UINT256_OFFSET));
            assert(!zero_bytes(qty + ABI_UINT256_OFFSET, MAX_FIELD_SIZE));
        }
    }
    assert(call->receiver_data_len <= NFT_RECEIVER_DATA_MAX);
    if (call->receiver_data_len) {
        assert(call->receiver_data == end - ABI_WORD_LEN);
        assert(zero_bytes(call->receiver_data + call->receiver_data_len,
                          ABI_WORD_LEN - call->receiver_data_len));
    } else {
        assert(call->receiver_data == NULL);
    }
}

/* Input: one length byte, that many bytes of untrusted metadata payload, and
 * the remainder as calldata sent to the described collection. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    nft_metadata_t metadata;
    size_t body;
    if (size == 0 || data[0] > size - 1) return 0;
    const size_t payload = data[0];
    data++;
    size--;
    if (!nft_metadata_parse(data, payload, &metadata, &body)) {
        assert(body == 0);
        return 0;
    }
    assert(!metadata.verified && body <= NFT_METADATA_BODY_MAX && body < payload);
    const char *end = memchr(metadata.name, '\0', sizeof(metadata.name));
    assert(end != NULL && end != metadata.name);
    for (const char *c = metadata.name; c < end; c++) assert(*c >= ' ' && *c <= '~');
    assert(metadata.name[0] != ' ' && end[-1] != ' ');

    zond_tx_t tx = {0};
    tx.chain_id_len = MAX_FIELD_SIZE;
    memcpy(tx.chain_id, metadata.chain_id, MAX_FIELD_SIZE);
    tx.to_len = ADDRESS_LENGTH;
    memcpy(tx.to, metadata.contract, ADDRESS_LENGTH);
    const size_t calldata = size - payload;
    tx.has_data = calldata != 0;
    tx.data_len = (uint32_t) calldata;
    memcpy(tx.data, data + payload, calldata < sizeof(tx.data) ? calldata : sizeof(tx.data));

    nft_call_t call;
    const uint8_t none[sizeof(call)] = {0};
    assert(!nft_call_prepare(&tx, &metadata, &call));  // parsed is not authenticated
    assert(memcmp(&call, none, sizeof(call)) == 0);
    metadata.verified = true;  // Matcher-only trust; never represents an authenticated issuer.
    if (!nft_call_prepare(&tx, &metadata, &call)) {
        assert(memcmp(&call, none, sizeof(call)) == 0);
        return 0;
    }
    assert(call.kind != NFT_CALL_NONE && tx.data_len <= NFT_CALL_CALLDATA_MAX);
    if (call.kind == NFT_CALL_TRANSFER) {
        check_transfer(&tx, &call);
    } else {
        assert(!call.quantity && !call.batch_count && !call.receiver_data_len);
    }
    assert(!call.approved || call.kind == NFT_CALL_APPROVE_ALL);
    tx.data_len++;
    assert(!nft_call_prepare(&tx, &metadata, &call));
    return 0;
}

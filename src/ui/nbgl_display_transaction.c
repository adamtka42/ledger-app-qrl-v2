/*****************************************************************************
 *   Ledger App Boilerplate.
 *   (c) 2020 Ledger SAS.
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *****************************************************************************/

#include <stdbool.h>  // bool
#include <stdio.h>    // snprintf
#include <string.h>   // memset

#include "os.h"
#include "os_pic.h"
#include "glyphs.h"
#include "os_io_seproxyhal.h"
#include "nbgl_use_case.h"
#include "io.h"
#include "bip32.h"
#include "format.h"

#include "display.h"
#include "constants.h"
#include "globals.h"
#include "request_context.h"
#include "sw.h"
#include "tx_format.h"
#include "validate.h"
#include "menu.h"
#include "address.h"

static char g_max_fees[TX_FORMAT_MAX_AMOUNT_LEN + 5];
static char g_chain_id[TX_FORMAT_MAX_DECIMAL_DIGITS + 1];
static char g_nonce[21];
static char g_gas_limit[21];
static char g_gas_tip_cap[TX_FORMAT_MAX_AMOUNT_LEN + 5];
static char g_tx_hash[65];
// From, optional NFT owner, To, Collection, NFT contract, two rows per item,
// receiver data and six common rows including the optional nonce and hash.
enum {
    NFT_REVIEW_PAIRS = 5 + 2 * NFT_BATCH_MAX + 1 + 6,
    CONTRACT_REVIEW_PAIRS = 10 + CONTRACT_CALL_MAX_FIELDS,
    MAX_REVIEW_PAIRS =
        NFT_REVIEW_PAIRS > CONTRACT_REVIEW_PAIRS ? NFT_REVIEW_PAIRS : CONTRACT_REVIEW_PAIRS
};
_Static_assert(NFT_BATCH_MAX == 4, "Update the numbered NFT review labels");
static const char *const ID_LABELS[] = {"Token ID 1", "Token ID 2", "Token ID 3", "Token ID 4"};
static const char *const QUANTITY_LABELS[] = {"Quantity 1",
                                              "Quantity 2",
                                              "Quantity 3",
                                              "Quantity 4"};
_Static_assert(ADDRESS_SIZE == ADDRESS_LENGTH, "calldata addresses are full account addresses");
static nbgl_contentTagValue_t pairs[MAX_REVIEW_PAIRS];
static nbgl_contentTagValueList_t pairList;

static int abort_display(uint16_t status) {
    reset_request_context();
    ui_menu_main();
    return io_send_sw(status);
}

enum { APPROVAL_LIMITED, APPROVAL_REVOKE, APPROVAL_UNLIMITED };
typedef struct {
    const char *review;
    const char *confirmation;
} approval_titles_t;

static const approval_titles_t APPROVAL_TITLES[] = {
#ifdef TOKEN_METADATA_TEST_KEY
    [APPROVAL_LIMITED] = {"TEST token approval", "Approve token\nspending"},
    [APPROVAL_REVOKE] = {"TEST revoke approval", "Revoke token\napproval"},
    [APPROVAL_UNLIMITED] = {"TEST unlimited approval", "Approve unlimited\nspending"},
#else
    [APPROVAL_LIMITED] = {"Approve token spending", "Approve token\nspending"},
    [APPROVAL_REVOKE] = {"Revoke token approval", "Revoke token\napproval"},
    [APPROVAL_UNLIMITED] = {"Approve unlimited spending", "Approve unlimited\nspending"},
#endif
};

static size_t approval_mode(const token_call_t *token) {
    if (token_call_is_unlimited_approval(token)) return APPROVAL_UNLIMITED;
    if (token_call_is_approval_revocation(token)) return APPROVAL_REVOKE;
    return APPROVAL_LIMITED;
}

enum { NFT_SEND, NFT_BATCH, NFT_APPROVE, NFT_REVOKE, NFT_APPROVE_ALL, NFT_REVOKE_ALL };
static const approval_titles_t NFT_TITLES[] = {
#ifdef TOKEN_METADATA_TEST_KEY
    [NFT_SEND] = {"TEST NFT transfer", "Send NFT"},
    [NFT_BATCH] = {"TEST NFT batch", "Send NFT batch"},
    [NFT_APPROVE] = {"TEST NFT approval", "Approve NFT"},
    [NFT_REVOKE] = {"TEST revoke NFT approval", "Revoke NFT\napproval"},
    [NFT_APPROVE_ALL] = {"TEST approve NFT collection", "Approve entire\nNFT collection"},
    [NFT_REVOKE_ALL] = {"TEST revoke NFT collection", "Revoke NFT\ncollection approval"},
#else
    [NFT_SEND] = {"Send NFT", "Send NFT"},
    [NFT_BATCH] = {"Send NFT batch", "Send NFT batch"},
    [NFT_APPROVE] = {"Approve NFT", "Approve NFT"},
    [NFT_REVOKE] = {"Revoke NFT approval", "Revoke NFT\napproval"},
    [NFT_APPROVE_ALL] = {"Approve entire NFT collection", "Approve entire\nNFT collection"},
    [NFT_REVOKE_ALL] = {"Revoke NFT collection approval", "Revoke NFT\ncollection approval"},
#endif
};

static size_t nft_title_mode(const nft_call_t *nft) {
    if (nft->kind == NFT_CALL_APPROVE)
        return nft_call_is_approval_revocation(nft) ? NFT_REVOKE : NFT_APPROVE;
    if (nft->kind == NFT_CALL_APPROVE_ALL) return nft->approved ? NFT_APPROVE_ALL : NFT_REVOKE_ALL;
    return nft->batch_count ? NFT_BATCH : NFT_SEND;
}

static void bytes_to_lower_hex(const uint8_t *bytes, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = hex[bytes[i] >> 4];
        out[2 * i + 1] = hex[bytes[i] & 0x0f];
    }
    out[2 * len] = '\0';
}

static uint16_t format_nft_values(const nft_call_t *nft, bool show_owner, tx_review_values_t *out) {
    if (show_owner &&
        !format_checksummed_address(nft->owner, out->nft.owner, sizeof(out->nft.owner)))
        return SW_DISPLAY_ADDRESS_FAIL;
    if (nft->kind == NFT_CALL_APPROVE_ALL) return SW_OK;
    const size_t count = nft->batch_count ? nft->batch_count : 1;
    if (count > NFT_BATCH_MAX || nft->token_id == NULL ||
        (nft->batch_count && nft->quantity == NULL))
        return SW_BAD_STATE;
    for (size_t i = 0; i < count; i++) {
        if (!uint8_array_to_decimal(nft->token_id + i * ABI_WORD_LEN,
                                    MAX_FIELD_SIZE,
                                    out->nft.ids[i],
                                    UINT256_TEXT_SIZE) ||
            (nft->quantity != NULL && !uint8_array_to_decimal(nft->quantity + i * ABI_WORD_LEN,
                                                              MAX_FIELD_SIZE,
                                                              out->nft.quantities[i],
                                                              UINT256_TEXT_SIZE)))
            return SW_DISPLAY_AMOUNT_FAIL;
    }
    if (nft->receiver_data_len) {
        if (nft->receiver_data == NULL || nft->receiver_data_len > NFT_RECEIVER_DATA_MAX)
            return SW_BAD_STATE;
        char *hex_data = out->nft.receiver_data;
        hex_data[0] = '0';
        hex_data[1] = 'x';
        bytes_to_lower_hex(nft->receiver_data, nft->receiver_data_len, hex_data + 2);
    }
    return SW_OK;
}

// The token amount, scaled by the decimals of its signed metadata. An unlimited
// approval has no amount worth scaling.
static bool format_token_amount(const token_call_t *token,
                                const token_metadata_t *metadata,
                                char *out,
                                size_t size) {
    if (token_call_is_unlimited_approval(token)) {
        static const char unlimited[] = "Unlimited";
        if (size < sizeof(unlimited)) return false;
        memcpy(out, unlimited, sizeof(unlimited));
        return true;
    }
    char integer[TX_FORMAT_MAX_DECIMAL_DIGITS + 1];
    return uint8_array_to_decimal(token->amount, sizeof(token->amount), integer, sizeof(integer)) &&
           format_with_decimals(integer, metadata->decimals, out, size);
}

// Argument i of a described contract call, typed as its descriptor says, with
// its label in out->regular.labels[i] and its value in out->regular.values[i].
static uint16_t format_contract_argument(const zond_tx_t *tx,
                                         const contract_descriptor_t *descriptor,
                                         size_t i,
                                         tx_review_values_t *out) {
    const contract_field_t *field = &descriptor->fields[i];
    const uint8_t *word = abi_arg(tx->data, i);
    char *value = out->regular.values[i];
    const size_t size = sizeof(out->regular.values[i]);
    if (field->kind == CONTRACT_FIELD_ADDRESS) {
        if (!format_checksummed_address(word, value, size)) return SW_DISPLAY_ADDRESS_FAIL;
    } else if (field->kind == CONTRACT_FIELD_UINT256) {
        if (!uint8_array_to_decimal(word + ABI_UINT256_OFFSET, MAX_FIELD_SIZE, value, size))
            return SW_DISPLAY_AMOUNT_FAIL;
    } else {
        snprintf(value, size, "%s", word[ABI_WORD_LEN - 1] ? "true" : "false");
    }
#ifndef SCREEN_SIZE_WALLET
    // Nano truncates long titles, including their pagination suffix.
    // Keep a short device title and show the complete attested label in the value.
    const size_t label_len = strlen(field->label);
    const size_t value_len = strlen(value);
    if (label_len + 1 + value_len >= size) return SW_BAD_STATE;
    memmove(value + label_len + 1, value, value_len + 1);
    memcpy(value, field->label, label_len);
    value[label_len] = '\n';
    snprintf(out->regular.labels[i], sizeof(out->regular.labels[i]), "Arg %u", (unsigned) (i + 1));
#else
    // Numbered labels cannot impersonate device fields such as From or Max fees.
    snprintf(out->regular.labels[i],
             sizeof(out->regular.labels[i]),
             "%u. %s",
             (unsigned) (i + 1),
             field->label);
#endif
    return SW_OK;
}

// called when long press button on 3rd page is long-touched or when reject footer is touched
static void review_choice(bool confirm) {
    // Answer, display a status page and go back to main.
    // The spinner belongs only on the signing path: showing "Signing" after the
    // user pressed Reject is misleading, and the frame is transient on that path
    // (rejection only sends SW_DENY), which made the screen count racy.
    if (confirm) {
        nbgl_useCaseSpinner("Signing");
        if (validate_transaction(true)) {
            nbgl_useCaseReviewStatus(STATUS_TYPE_TRANSACTION_SIGNED, ui_menu_main);
        } else {
            nbgl_useCaseStatus("Transaction signing failed", false, ui_menu_main);
        }
    } else {
        validate_transaction(false);
        nbgl_useCaseReviewStatus(STATUS_TYPE_TRANSACTION_REJECTED, ui_menu_main);
    }
}

void print_tx_utils(zond_tx_t *tx) {
    PRINTF("======== ZOND TX ========\n");
    PRINTF("Chain ID: 0x");
    for (int i = 0; i < tx->chain_id_len; i++) PRINTF("%02x", tx->chain_id[i]);
    PRINTF("\n");

    PRINTF("Nonce: 0x");
    for (int i = 0; i < tx->nonce_len; i++) PRINTF("%02x", tx->nonce[i]);
    PRINTF("\n");

    PRINTF("Gas Tip Cap: 0x");
    for (int i = 0; i < tx->gas_tip_cap_len; i++) PRINTF("%02x", tx->gas_tip_cap[i]);
    PRINTF("\n");

    PRINTF("Gas Fee Cap: 0x");
    for (int i = 0; i < tx->gas_fee_cap_len; i++) PRINTF("%02x", tx->gas_fee_cap[i]);
    PRINTF("\n");

    PRINTF("Gas: 0x");
    for (int i = 0; i < tx->gas_len; i++) PRINTF("%02x", tx->gas[i]);
    PRINTF("\n");

    PRINTF("To: 0x");
    for (int i = 0; i < tx->to_len; i++) PRINTF("%02x", tx->to[i]);
    PRINTF("\n");

    PRINTF("Value: 0x");
    for (int i = 0; i < tx->value_len; i++) PRINTF("%02x", tx->value[i]);
    PRINTF("\n");
    PRINTF("================\n");
}

// Keep the temporary text off the stack during address derivation and signing.
__attribute__((noinline)) static uint16_t prepare_review_values(const zond_tx_t *tx,
                                                                bool show_nft_owner) {
    transaction_ctx_t *info = &G_context.tx_info;
    const token_call_t *token = &info->token_call;
    const token_metadata_t *metadata = &info->token_metadata;
    const nft_call_t *nft = &info->nft_call;
    const bool is_token = token->kind != TOKEN_CALL_NONE;
    const bool is_nft = nft->kind != NFT_CALL_NONE;
    const bool is_contract_creation = tx->to_len == 0;
    tx_review_values_t prepared = {0};
    tx_review_values_t *out = &prepared;

    // Format from address
    if (!format_checksummed_address(G_context.address, out->from, sizeof(out->from))) {
        return SW_DISPLAY_ADDRESS_FAIL;
    }

    // Format amount
    char amount[TX_FORMAT_MAX_AMOUNT_LEN] = {0};
    if (!is_nft) {
        const bool amount_ok =
            is_token ? format_token_amount(token, metadata, amount, sizeof(amount))
                     : format_qrl_amount(tx->value, tx->value_len, amount, sizeof(amount));
        if (!amount_ok) return SW_DISPLAY_AMOUNT_FAIL;
        PRINTF("amount %s\n", amount);
        snprintf(out->regular.amount,
                 sizeof(out->regular.amount),
                 "%s %s",
                 is_token ? metadata->symbol : TOKEN_NATIVE_TICKER,
                 amount);
    }

    // An empty recipient creates a contract; it is not the zero address.
    const uint8_t *to = is_token ? token->target : is_nft ? nft->target : tx->to;
    if (!is_contract_creation && !format_checksummed_address(to, out->to, sizeof(out->to))) {
        return SW_DISPLAY_ADDRESS_FAIL;
    }
    if ((is_token || is_nft) &&
        !format_checksummed_address(tx->to, out->contract, sizeof(out->contract))) {
        return SW_DISPLAY_ADDRESS_FAIL;
    }
    PRINTF("to %s\n", out->to);

    // Format max_fees
    uint8_t fee_product[TX_FORMAT_MAX_INTEGER_BYTES];
    size_t fee_product_len = sizeof(fee_product);
    char max_fees[TX_FORMAT_MAX_AMOUNT_LEN] = {0};
    if (!multiply_uint8_arrays(tx->gas_fee_cap,
                               tx->gas_fee_cap_len,
                               tx->gas,
                               tx->gas_len,
                               fee_product,
                               &fee_product_len) ||
        !format_qrl_amount(fee_product, fee_product_len, max_fees, sizeof(max_fees)))
        return SW_DISPLAY_AMOUNT_FAIL;
    PRINTF("max fees %s\n", max_fees);
    memset(g_max_fees, 0, sizeof(g_max_fees));
    snprintf(g_max_fees, sizeof(g_max_fees), "QRL %s", max_fees);

    // Setup data to display
    if (!uint8_array_to_decimal(tx->chain_id, tx->chain_id_len, g_chain_id, sizeof(g_chain_id)) ||
        !uint8_array_to_decimal(tx->gas, tx->gas_len, g_gas_limit, sizeof(g_gas_limit)) ||
        !format_qrl_amount(tx->gas_tip_cap, tx->gas_tip_cap_len, amount, sizeof(amount)))
        return SW_DISPLAY_AMOUNT_FAIL;
    snprintf(g_gas_tip_cap, sizeof(g_gas_tip_cap), "QRL %s", amount);

    if (is_nft) {
        const uint16_t sw = format_nft_values(nft, show_nft_owner, out);
        if (sw != SW_OK) return sw;
    } else if (info->contract_call) {
        for (size_t i = 0; i < info->contract_descriptor.field_count; i++) {
            const uint16_t sw = format_contract_argument(tx, &info->contract_descriptor, i, out);
            if (sw != SW_OK) return sw;
        }
    }

    if (N_storage.display_nonce &&
        !uint8_array_to_decimal(tx->nonce, tx->nonce_len, g_nonce, sizeof(g_nonce)))
        return SW_DISPLAY_AMOUNT_FAIL;

    // Last use of tx and of every slice borrowed from its calldata. Publish all
    // strings together, keeping the already finalized signing digest separate.
    info->nft_call.owner = NULL;
    info->nft_call.target = NULL;
    info->nft_call.token_id = NULL;
    info->nft_call.quantity = NULL;
    info->nft_call.receiver_data = NULL;
    info->review = prepared;
    return SW_OK;
}

// Public function to start the transaction review
// - Check if the app is in the right state for transaction review
// - Display the first screen of the transaction review
// - Display a warning if the transaction is blind-signed
int ui_display_transaction_bs_choice(bool is_blind_signed, zond_tx_t *tx) {
    if (G_context.req_type != CONFIRM_TRANSACTION || G_context.state != STATE_PARSED) {
        return abort_display(SW_BAD_STATE);
    }
    const bool is_contract_creation = (tx->to_len == 0);
    const bool is_contract = G_context.tx_info.contract_call;
    const contract_descriptor_t *descriptor = &G_context.tx_info.contract_descriptor;
    if (is_contract && (is_blind_signed || !contract_call_matches(tx, descriptor))) {
        return abort_display(SW_BAD_STATE);
    }
    const token_call_t *token = &G_context.tx_info.token_call;
    const bool is_token = token->kind != TOKEN_CALL_NONE;
    const bool is_approval = token->kind == TOKEN_CALL_APPROVE;
    const nft_call_t *nft = &G_context.tx_info.nft_call;
    const nft_metadata_t *collection = &G_context.tx_info.nft_metadata;
    const bool is_nft = nft->kind != NFT_CALL_NONE;
    const bool is_nft_transfer = nft->kind == NFT_CALL_TRANSFER;
    // Clearing a single approval names no spender; revoking an operator still does.
    const bool is_nft_revocation = nft_call_is_approval_revocation(nft);
    if (is_nft && (is_blind_signed || is_token || is_contract || !collection->verified ||
                   nft->target == NULL || (is_nft_transfer && nft->owner == NULL) ||
                   (!is_nft_transfer && (nft->batch_count || nft->receiver_data_len)))) {
        return abort_display(SW_BAD_STATE);
    }
    const char *review_title = "Review transaction\n";
#ifdef SCREEN_SIZE_WALLET
    const char *confirmation_title = "Sign transaction\n";
#else
    const char *confirmation_title = NULL;
#endif
    if (is_approval) {
        const size_t mode = approval_mode(token);
        review_title = PIC(APPROVAL_TITLES[mode].review);
        confirmation_title = PIC(APPROVAL_TITLES[mode].confirmation);
    } else if (is_token) {
#ifdef TOKEN_METADATA_TEST_KEY
        review_title = "TEST token transfer";
#else
        review_title = "Send tokens";
#endif
    }

    if (is_nft) {
        const size_t mode = nft_title_mode(nft);
        review_title = PIC(NFT_TITLES[mode].review);
        confirmation_title = PIC(NFT_TITLES[mode].confirmation);
    }

    if (is_contract) {
#ifdef CONTRACT_DESCRIPTOR_TEST_KEY
        review_title = "TEST contract call";
#else
        review_title = "Review contract call";
#endif
        confirmation_title = "Sign contract call";
    }

    print_tx_utils(tx);

    PRINTF("DERIVE ADDRESS START\n");
    nbgl_useCaseSpinner("Getting address");
    cx_err_t error =
        address_from_bip32_path(G_context.bip32_path, G_context.bip32_path_len, G_context.address);
    if (error != CX_OK) {
        return abort_display(SW_DISPLAY_ADDRESS_FAIL);
    }
    PRINTF("DERIVE ADDRESS END\n");
    PRINTF("from ");
    for (int i = 0; i < ADDRESS_SIZE; i++) {
        PRINTF("%02x", G_context.address[i]);
    }
    PRINTF("\n");

    // An approved operator may move a token it does not hold itself.
    const bool show_nft_owner =
        is_nft_transfer && memcmp(nft->owner, G_context.address, ADDRESS_SIZE) != 0;
    const bool has_quantity = nft->quantity != NULL;
    const uint16_t sw = prepare_review_values(tx, show_nft_owner);
    // Publishing the review reuses the storage that held the decoded transaction.
    tx = NULL;
    if (sw != SW_OK) return abort_display(sw);
    const tx_review_values_t *out = &G_context.tx_info.review;

    size_t count = 0;
#define ADD_PAIR(label, text)                   \
    do {                                        \
        if (count >= MAX_REVIEW_PAIRS) {        \
            return abort_display(SW_BAD_STATE); \
        }                                       \
        pairs[count].item = (label);            \
        pairs[count++].value = (text);          \
    } while (0)
    if (is_nft) {
        // Only an operator grant is always made by the owner: an approved
        // operator may move or approve a token it does not hold itself.
        ADD_PAIR(nft->kind == NFT_CALL_APPROVE_ALL ? "Owner" : "From", out->from);
        if (show_nft_owner) ADD_PAIR("NFT owner", out->nft.owner);
        if (is_nft_transfer) {
            ADD_PAIR("To", out->to);
        } else if (nft->kind == NFT_CALL_APPROVE_ALL) {
            ADD_PAIR("Operator", out->to);
        } else if (!is_nft_revocation) {
            ADD_PAIR("Spender", out->to);
        }
        ADD_PAIR("Collection", collection->name);
        ADD_PAIR("NFT contract", out->contract);
        if (nft->batch_count) {
            for (size_t i = 0; i < nft->batch_count; i++) {
                ADD_PAIR(PIC(ID_LABELS[i]), out->nft.ids[i]);
                ADD_PAIR(PIC(QUANTITY_LABELS[i]), out->nft.quantities[i]);
            }
        } else if (nft->kind != NFT_CALL_APPROVE_ALL) {
            ADD_PAIR("Token ID", out->nft.ids[0]);
            if (has_quantity) ADD_PAIR("Quantity", out->nft.quantities[0]);
        } else if (nft->approved) {
            ADD_PAIR("Access", "All NFTs in collection");
        }
        if (nft->receiver_data_len) ADD_PAIR("Receiver data", out->nft.receiver_data);
    } else {
        ADD_PAIR(is_approval ? "Owner" : "From", out->from);
        ADD_PAIR(is_approval ? "Spending limit" : "Amount", out->regular.amount);
        if (is_contract_creation) {
            ADD_PAIR("Operation", "Create contract");
        } else {
            ADD_PAIR(is_approval ? "Spender" : "To", out->to);
        }
    }
    if (is_token) {
#ifdef SCREEN_SIZE_WALLET
        ADD_PAIR("Token contract", out->contract);
#else
        // Nano cuts the middle out of the longer title once a page counter is added.
        ADD_PAIR("Contract", out->contract);
#endif
    }
    if (is_contract) {
        ADD_PAIR("Operation", descriptor->operation);
        for (size_t i = 0; i < descriptor->field_count; i++) {
            ADD_PAIR(out->regular.labels[i], out->regular.values[i]);
        }
    }
    ADD_PAIR("Chain ID", g_chain_id);
    ADD_PAIR("Gas limit", g_gas_limit);
    ADD_PAIR("Priority fee / gas", g_gas_tip_cap);
    ADD_PAIR("Max fees", g_max_fees);
    if (N_storage.display_nonce) {
        ADD_PAIR("Nonce", g_nonce);
    }
    if (N_storage.display_tx_hash) {
        bytes_to_lower_hex(G_context.tx_info.m_hash, 32, g_tx_hash);
        ADD_PAIR("Transaction hash", g_tx_hash);
    }
#undef ADD_PAIR

    // Setup list
    pairList.nbMaxLinesForValue = 0;
    pairList.nbPairs = count;
    pairList.pairs = pairs;

    if (is_blind_signed) {
        // Start blind-signing review flow
        nbgl_useCaseReviewBlindSigning(TYPE_TRANSACTION,
                                       &pairList,
                                       &ICON_APP_BOILERPLATE,
                                       "Review transaction\n",
                                       NULL,
#ifdef SCREEN_SIZE_WALLET
                                       "Sign transaction\n",
#else
                                       NULL,
#endif
                                       NULL,
                                       review_choice);
    } else {
        // Start review flow
        nbgl_useCaseReview(TYPE_TRANSACTION,
                           &pairList,
                           &ICON_APP_BOILERPLATE,
                           review_title,
                           NULL,
                           confirmation_title,
                           review_choice);
    }
    return 0;
}

// Flow used to display a clear-signed transaction
int ui_display_transaction(zond_tx_t *tx) {
    return ui_display_transaction_bs_choice(false, tx);
}

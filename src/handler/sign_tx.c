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

#include <stdint.h>   // uint*_t
#include <stdbool.h>  // bool
#include <stddef.h>   // size_t
#include <string.h>   // memset, explicit_bzero

#include "os.h"
#include "cx.h"
#include "buffer.h"

#include "sign_tx.h"
#include "address.h"
#include "sw.h"
#include "globals.h"
#include "request_context.h"
#include "display.h"
#include "menu.h"
#include "validate.h"
#include "send_response.h"
#include "keccak256.h"
#include "tx_stream.h"
#include "tx_review_buffers.h"
#include "dispatcher.h"  // DATA_FIRST, DATA_MORE, DATA_LAST

static int abort_sign_tx(uint16_t sw) {
    reset_request_context();
    return io_send_sw(sw);
}

// Open a session: the BIP32 path to sign with, before any transaction byte.
static int start_sign_tx(buffer_t *cdata) {
    reset_request_context();

    if (!buffer_read_u8(cdata, &G_context.bip32_path_len) ||
        !buffer_read_bip32_path(cdata, G_context.bip32_path, (size_t) G_context.bip32_path_len)) {
        return abort_sign_tx(SW_WRONG_DATA_LENGTH);
    }

    if (!is_valid_zond_bip32_path(G_context.bip32_path, (size_t) G_context.bip32_path_len)) {
        return abort_sign_tx(SW_WRONG_DATA_LENGTH);
    }

    tx_stream_init(&G_context.tx_info.stream, &G_context.tx_info.tx_data);
    keccak256_init(&G_context.tx_info.hash_ctx);
    // Latch the option before the first transaction byte arrives.
    G_tx_review.raw.debug.enabled = N_storage.debug_contracts;
    G_context.req_type = CONFIRM_TRANSACTION;
    G_context.state = STATE_RECEIVING;

    return io_send_sw(SW_OK);
}

// Acknowledging raw bytes never authorizes signing. Only the normal review
// can approve a complete transaction after the final APDU.
static int complete_tx_part(void) {
    transaction_ctx_t *info = &G_context.tx_info;
    if (info->stream.field != TX_F_DONE) {
        G_context.state = STATE_RECEIVING;
        return io_send_sw(SW_OK);
    }
    if (G_tx_review.raw.debug.enabled && info->tx_data.to_len &&
        G_tx_review.raw.debug.offset != info->stream.data_len) {
        return abort_sign_tx(SW_BAD_STATE);
    }
    keccak256_finalize(&info->hash_ctx);
    keccak256_squeeze(&info->hash_ctx, info->m_hash);
    keccak256_clear(&info->hash_ctx);
    G_context.state = STATE_PARSED;

    zond_tx_t *tx = &info->tx_data;
    bool blind = tx->has_data || tx->has_access_list;
    if (blind && !N_storage.enable_blind_signing) {
        return abort_sign_tx(SW_DENY);
    }
    return ui_display_transaction_bs_choice(blind, tx);
}

static void contract_data_choice(bool confirm) {
    if (G_context.req_type != CONFIRM_TRANSACTION || G_context.state != STATE_REVIEWING_DATA ||
        !confirm) {
        abort_sign_tx(confirm ? SW_BAD_STATE : SW_DENY);
        if (confirm)
            ui_menu_main();
        else
            ui_contract_data_rejected();
        return;
    }
    contract_debug_advance(&G_tx_review.raw.debug);
    if (G_context.tx_info.stream.field != TX_F_DONE) ui_wait_for_contract_data();
    complete_tx_part();
}

// Hash and parse one more part of the transaction; the last one opens the review.
static int receive_tx_part(buffer_t *cdata, uint8_t p1) {
    if (G_context.req_type != CONFIRM_TRANSACTION || G_context.state != STATE_RECEIVING) {
        return abort_sign_tx(SW_BAD_STATE);
    }
    if (cdata->offset >= cdata->size) {
        return abort_sign_tx(SW_WRONG_DATA_LENGTH);
    }

    const uint8_t *chunk = cdata->ptr + cdata->offset;
    size_t chunk_len = cdata->size - cdata->offset;

    // Every raw byte is part of the sighash preimage: the type byte, the
    // RLP headers and the complete data and access list payloads.
    keccak256_absorb(&G_context.tx_info.hash_ctx, chunk, chunk_len);

    tx_stream_status_e status =
        tx_stream_feed(&G_context.tx_info.stream, &G_context.tx_info.tx_data, chunk, chunk_len);
    if (status == TX_STREAM_ERROR) {
        return abort_sign_tx(SW_TX_PARSING_FAIL);
    }

    // Only the final chunk can close the RLP list, and it must close it.
    if ((p1 == DATA_LAST) != (status == TX_STREAM_FINISHED)) {
        return abort_sign_tx(SW_TX_PARSING_FAIL);
    }

    transaction_ctx_t *info = &G_context.tx_info;
    if (G_tx_review.raw.debug.enabled && info->tx_data.to_len && info->tx_data.has_data) {
        if (!N_storage.enable_blind_signing) return abort_sign_tx(SW_DENY);
        if (!contract_debug_feed(&G_tx_review.raw.debug, &info->stream, chunk, chunk_len))
            return abort_sign_tx(SW_BAD_STATE);
        if (G_tx_review.raw.debug.ready) {
            G_context.state = STATE_REVIEWING_DATA;
            ui_review_contract_data(contract_data_choice);
            return 0;  // the callback resumes this APDU
        }
    }
    return complete_tx_part();
}

// Export needs the session this transaction approved. Any other request is refused
// without ending that session, so a stray APDU cannot cut an export short.
static bool signature_export_authorized(void) {
    return G_context.req_type == CONFIRM_TRANSACTION && G_context.state == STATE_APPROVED &&
           N_storage.is_sending_signature;
}

static int export_signature_chunk(buffer_t *cdata, uint8_t p2) {
    if (!signature_export_authorized()) {
        return io_send_sw(SW_BAD_STATE);
    }
    if (cdata->offset != cdata->size) {
        return abort_sign_tx(SW_WRONG_DATA_LENGTH);
    }
    return helper_send_response_sig(p2);
}

int handler_sign_tx(buffer_t *cdata, uint8_t p1, uint8_t p2) {
    if (!sign_command_p1p2_valid(p1, p2)) return abort_sign_tx(SW_WRONG_P1P2);
    if (p2 != 0) return export_signature_chunk(cdata, p2);
    if (p1 == DATA_FIRST) return start_sign_tx(cdata);
    return receive_tx_part(cdata, p1);
}

#include "provide_typed_filter.h"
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

#include <stdint.h>
#include <stdbool.h>

#include "buffer.h"
#include "io.h"
#include "ledger_assert.h"

#include "dispatcher.h"
#include "constants.h"
#include "globals.h"
#include "types.h"
#include "sw.h"
#include "get_version.h"
#include "get_app_name.h"
#include "get_public_key.h"
#include "sign_tx.h"
#include "sign_personal_message.h"
#include "sign_typed_data.h"
#include "provide_token_metadata.h"

int apdu_dispatcher(const command_t *cmd) {
    LEDGER_ASSERT(cmd != NULL, "NULL cmd");

    if (cmd->cla != CLA) {
        return io_send_sw(SW_CLA_NOT_SUPPORTED);
    }

    buffer_t buf = {0};

    switch (cmd->ins) {
        case GET_VERSION:
            if (cmd->p1 != 0 || cmd->p2 != 0) {
                return io_send_sw(SW_WRONG_P1P2);
            }

            return handler_get_version();
        case GET_APP_NAME:
            if (cmd->p1 != 0 || cmd->p2 != 0) {
                return io_send_sw(SW_WRONG_P1P2);
            }

            return handler_get_app_name();
        case GET_PUBLIC_KEY:
            // P2 = 0: Return address (with derivation path in data)
            // P2 = 1-11: Return public key chunk (P2-1 is chunk index 0-10)
            if (cmd->p1 > 1 || cmd->p2 > 11) {
                return io_send_sw(SW_WRONG_P1P2);
            }

            if (cmd->p2 > 0) {
                // Return public key chunk (must call after P2=0 to derive key first)
                return handler_get_public_key_chunk(cmd->p2 - 1);
            }

            if (!cmd->data) {
                return io_send_sw(SW_WRONG_DATA_LENGTH);
            }

            buf.ptr = cmd->data;
            buf.size = cmd->lc;
            buf.offset = 0;

            return handler_get_public_key(&buf, (bool) cmd->p1);
        case PROVIDE_TYPED_FILTER:
            return handler_provide_typed_filter(cmd->data, cmd->lc, cmd->p1, cmd->p2);
        case SIGN_TYPED_DATA:
            buf.ptr = cmd->data;
            buf.size = cmd->lc;
            buf.offset = 0;
            return handler_sign_typed_data(&buf, cmd->p1, cmd->p2);
        case SIGN_PERSONAL_MESSAGE:
            buf.ptr = cmd->data;
            buf.size = cmd->lc;
            buf.offset = 0;
            return handler_sign_personal_message(&buf, cmd->p1, cmd->p2);
        case PROVIDE_TOKEN_METADATA:
            return handler_provide_token_metadata(cmd->data, cmd->lc, cmd->p1, cmd->p2);
        case SIGN_TX:
            // The handler checks P1, P2 and the data itself and ends the session on errors.
            buf.ptr = cmd->data;
            buf.size = cmd->lc;
            buf.offset = 0;

            return handler_sign_tx(&buf, cmd->p1, cmd->p2);
        default:
            return io_send_sw(SW_INS_NOT_SUPPORTED);
    }
}

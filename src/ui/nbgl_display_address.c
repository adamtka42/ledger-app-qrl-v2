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
#include <string.h>   // memset

#include "os.h"
#include "glyphs.h"
#include "nbgl_use_case.h"
#include "io.h"
#include "bip32.h"
#include "format.h"

#include "display.h"
#include "constants.h"
#include "globals.h"
#include "sw.h"
#include "address.h"
#include "validate.h"
#include "menu.h"

static char g_address[1 + ADDRESS_SIZE * 2 + 1];

static void review_choice(bool confirm) {
    // Answer, display a status page and go back to main
    validate_pubkey(confirm);
    if (confirm) {
        nbgl_useCaseReviewStatus(STATUS_TYPE_ADDRESS_VERIFIED, ui_menu_main);
    } else {
        nbgl_useCaseReviewStatus(STATUS_TYPE_ADDRESS_REJECTED, ui_menu_main);
    }
}

int ui_display_address() {
    if (G_context.req_type != CONFIRM_ADDRESS || G_context.state != STATE_NONE) {
        G_context.state = STATE_NONE;
        return io_send_sw(SW_BAD_STATE);
    }

    memset(g_address, 0, sizeof(g_address));
    if (!format_checksummed_address(G_context.address, g_address, sizeof(g_address))) {
        return io_send_sw(SW_DISPLAY_ADDRESS_FAIL);
    }

    const nbgl_contentTagValueList_t *details = NULL;
#ifdef TARGET_APEX_P
    // Keep the full address and its QR code on the first review page. NBGL
    // puts the derivation path and confirmation on the following page.
    static char path[sizeof("44'/238'/2147483647'/2147483647/2147483647")];
    static nbgl_contentTagValue_t pair;
    static nbgl_contentTagValueList_t list;
    if (!bip32_path_format(G_context.bip32_path, G_context.bip32_path_len, path, sizeof(path)))
        return io_send_sw(SW_DISPLAY_ADDRESS_FAIL);
    pair.item = "Derivation path";
    pair.value = path;
    pair.forcePageStart = true;
    list.nbPairs = 1;
    list.pairs = &pair;
    details = &list;
#endif
    nbgl_useCaseAddressReview(g_address,
                              details,
                              &ICON_APP_BOILERPLATE,
                              "Verify QRL v2.0 address",
                              NULL,
                              review_choice);
    return 0;
}

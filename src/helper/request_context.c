#include "request_context.h"

#include <string.h>

#include "os.h"
#include "os_nvm.h"
#include "globals.h"
#include "tx_review_buffers.h"
#include "menu.h"

tx_review_buffers_t G_tx_review;

void reset_request_context(void) {
    // A replacement request, malformed continuation or local cancellation must
    // also dismiss the waiting page left by an acknowledged data chunk.
    const bool waiting = G_context.req_type == CONFIRM_TRANSACTION &&
                         G_context.state == STATE_RECEIVING && G_tx_review.raw.debug.offset != 0;
    /* Revoke RAM authorization before touching persistent state. */
    explicit_bzero(&G_context, sizeof(G_context));
    explicit_bzero(&G_tx_review, sizeof(G_tx_review));
    if (waiting) ui_menu_main();
    if (N_storage.is_sending_signature != 0) {
        uint8_t inactive = 0;
        nvm_write((void *) &N_storage.is_sending_signature, &inactive, sizeof(inactive));
    }
}

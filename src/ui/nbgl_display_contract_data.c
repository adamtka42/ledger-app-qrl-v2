#include <stdio.h>

#include "os.h"
#include "glyphs.h"
#include "nbgl_use_case.h"
#include "display.h"
#include "menu.h"
#include "request_context.h"
#include "globals.h"
#include "review_hex.h"
#include "tx_review_buffers.h"

// Each row starts a new page. NBGL can request rows again on back navigation.
static nbgl_contentTagValue_t pair;

static nbgl_contentTagValue_t *get_block(uint8_t index) {
    if (G_context.req_type != CONFIRM_TRANSACTION || G_context.state != STATE_REVIEWING_DATA)
        return NULL;
    raw_review_t *raw = &G_tx_review.raw;
    const uint8_t *bytes;
    uint32_t offset;
    size_t length = contract_debug_row(&raw->debug, index, &bytes, &offset);
    if (!length) return NULL;
    if (offset == 0) {
        pair.item = length == DEBUG_SELECTOR_BYTES ? "Selector" : "Raw data";
    } else {
        unsigned word = (offset - DEBUG_SELECTOR_BYTES) / DEBUG_WORD_BYTES + 1;
        snprintf(raw->label,
                 sizeof(raw->label),
                 length == DEBUG_WORD_BYTES ? "Word %u" : "Tail %u",
                 word);
        pair.item = raw->label;
    }
    bytes_to_lower_hex(bytes, length, raw->value);
    pair.value = raw->value;
    pair.forcePageStart = true;
    return &pair;
}

void ui_contract_data_rejected(void) {
    nbgl_useCaseReviewStatus(STATUS_TYPE_TRANSACTION_REJECTED, ui_menu_main);
}

static void cancel_wait(void) {
    // The preceding APDU was already acknowledged. There is no reply to send.
    if (G_context.req_type == CONFIRM_TRANSACTION && G_context.state == STATE_RECEIVING)
        reset_request_context();
}

void ui_wait_for_contract_data(void) {
#ifdef SCREEN_SIZE_WALLET
    nbgl_useCaseAction(&ICON_APP_BOILERPLATE, "Receiving transaction", "Cancel", cancel_wait);
#else
    nbgl_useCaseAction(NULL, "Receiving data\nBoth to cancel", NULL, cancel_wait);
#endif
}

#ifdef SCREEN_SIZE_WALLET
static action_validate_cb raw_choice;

static void reject_raw(void) {
    raw_choice(false);
}

static void continue_raw(int token, uint8_t index, int page) {
    (void) index;
    (void) page;
    if (token == FIRST_USER_TOKEN) raw_choice(true);
}

// NBGL requests each section on demand, including on back navigation.
static void raw_content(uint8_t index, nbgl_content_t *content) {
    switch (index) {
        case 0:
            content->type = EXTENDED_CENTER;
            content->content.extendedCenter.contentCenter.icon = &ICON_APP_BOILERPLATE;
            content->content.extendedCenter.contentCenter.title = "Review raw call data";
            content->content.extendedCenter.contentCenter.subText = "Swipe to review";
            break;
        case 1:
            content->type = TAG_VALUE_LIST;
            content->content.tagValueList.nbPairs = G_tx_review.raw.debug.rows;
            content->content.tagValueList.callback = get_block;
            break;
        case 2:
            content->type = INFO_BUTTON;
            content->content.infoButton.icon = &ICON_APP_BOILERPLATE;
            content->content.infoButton.text = "Raw data reviewed";
            content->content.infoButton.buttonText = "Continue";
            content->content.infoButton.buttonToken = FIRST_USER_TOKEN;
            content->contentActionCallback = continue_raw;
            break;
    }
}
#endif

void ui_review_contract_data(action_validate_cb choice) {
#ifdef SCREEN_SIZE_WALLET
    // GenericReview initializes the operation type, so Skip cannot leak from another review.
    static nbgl_genericContents_t contents;
    contents.callbackCallNeeded = true;
    contents.contentGetterCallback = raw_content;
    contents.nbContents = 3;
    raw_choice = choice;
    nbgl_useCaseGenericReview(&contents, "Reject", reject_raw);
#else
    static nbgl_contentTagValueList_t list;
    list.nbPairs = G_tx_review.raw.debug.rows;
    list.callback = get_block;
    nbgl_useCaseReviewLight(TYPE_OPERATION,
                            &list,
                            &ICON_APP_BOILERPLATE,
                            "Review raw call data",
                            NULL,
                            "Continue review",
                            choice);
#endif
}

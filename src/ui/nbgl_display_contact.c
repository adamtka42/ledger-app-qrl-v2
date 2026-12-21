#include <string.h>
#include "os.h"
#include "glyphs.h"
#include "nbgl_use_case.h"
#include "globals.h"
#include "display.h"
#include "address_format.h"
#include "tx_format.h"
#include "contact_commands.h"
#include "request_context.h"
#include "menu.h"
#include "io.h"
#include "sw.h"

static nbgl_contentTagValue_t contact_pairs[3];
static nbgl_contentTagValueList_t contact_list;

static int abort_display(uint16_t sw) {
    reset_request_context();
    ui_menu_main();
    return io_send_sw(sw);
}

static void contact_choice(bool confirm) {
    const bool ok = validate_contact(confirm);
    nbgl_useCaseStatus(
        confirm ? (ok ? "Contact approved" : "Contact approval failed") : "Contact rejected",
        ok,
        ui_menu_main);
}

int ui_display_contact(void) {
    if (G_context.req_type != CONFIRM_CONTACT || G_context.state != STATE_PARSED)
        return abort_display(SW_BAD_STATE);
    contact_registration_t *review = &G_context.contact_info;
    if (!format_checksummed_address(review->contact.address,
                                    review->address,
                                    sizeof(review->address)))
        return abort_display(SW_DISPLAY_ADDRESS_FAIL);
    if (!uint8_array_to_decimal(review->contact.chain_id,
                                MAX_FIELD_SIZE,
                                review->chain,
                                sizeof(review->chain)))
        return abort_display(SW_DISPLAY_AMOUNT_FAIL);
    contact_pairs[0] = (nbgl_contentTagValue_t) {.item = "Name", .value = review->contact.name};
    contact_pairs[1] = (nbgl_contentTagValue_t) {.item = "Address", .value = review->address};
    contact_pairs[2] = (nbgl_contentTagValue_t) {.item = "Chain ID", .value = review->chain};
    contact_list.nbMaxLinesForValue = 0;
    contact_list.nbPairs = 3;
    contact_list.pairs = contact_pairs;
    nbgl_useCaseReviewLight(TYPE_OPERATION | ADDRESS_BOOK_OPERATION,
                            &contact_list,
                            &ICON_APP_BOILERPLATE,
                            "Approve contact",
                            "Verify the name, address and network",
                            "Trust contact",
                            contact_choice);
    return 0;
}

#include "provide_typed_filter.h"
#include "globals.h"
#include "io.h"
#include "request_context.h"
#include "signed_metadata.h"
#include "sw.h"
#include "typed_data_filters.h"

#if defined(TYPED_FILTER_TEST_KEY) && defined(TYPED_FILTER_PUBLIC_KEY_BYTES)
#error "Select either TYPED_FILTER_PUBLIC_KEY or TYPED_FILTER_TEST_KEY"
#endif
#ifdef TYPED_FILTER_TEST_KEY
/* Public test authority, enabled only by DEBUG=1 TYPED_FILTER_TEST_KEY=1. */
static const uint8_t FILTER_ISSUER_KEY[] = {SIGNED_METADATA_TEST_PUBLIC_KEY_BYTES};
#define TYPED_FILTER_HAVE_ISSUER
#elif defined(TYPED_FILTER_PUBLIC_KEY_BYTES)
/* Production public key validated by the build. There is no default authority. */
static const uint8_t FILTER_ISSUER_KEY[] = {TYPED_FILTER_PUBLIC_KEY_BYTES};
#define TYPED_FILTER_HAVE_ISSUER
#endif

static int abort_filter(uint16_t sw) {
    reset_request_context();
    return io_send_sw(sw);
}

int handler_provide_typed_filter(const uint8_t *data, size_t length, uint8_t p1, uint8_t p2) {
    if (p1 != 0 || p2 != 0) return abort_filter(SW_WRONG_P1P2);
    if (G_context.req_type != CONFIRM_TYPED_DATA || G_context.state != STATE_RECEIVING ||
        G_context.typed_data.received_len != 0)
        return abort_filter(SW_BAD_STATE);
    typed_filter_record_t record;
    size_t body_len;
    if (!typed_filter_parse(data, length, &record, &body_len))
        return abort_filter(SW_TYPED_FILTER_INVALID);
#ifdef TYPED_FILTER_HAVE_ISSUER
    _Static_assert(sizeof(FILTER_ISSUER_KEY) == SIGNED_METADATA_PUBLIC_KEY_LEN,
                   "invalid filter authority size");
    _Static_assert(TYPED_FILTER_MAX_BODY <= SIGNED_METADATA_MAX_BODY_LEN,
                   "filter exceeds verifier workspace");
    _Static_assert(sizeof(TYPED_FILTER_DOMAIN) - 1 <= SIGNED_METADATA_MAX_DOMAIN_LEN,
                   "filter domain too long");
    static const char domain[] = TYPED_FILTER_DOMAIN;
    if (!signed_metadata_verify(FILTER_ISSUER_KEY,
                                sizeof(FILTER_ISSUER_KEY),
                                domain,
                                sizeof(domain) - 1,
                                data,
                                length,
                                body_len))
        return abort_filter(SW_TYPED_FILTER_UNTRUSTED);
#else
    return abort_filter(SW_TYPED_FILTER_NO_ISSUER);
#endif
    if (!typed_data_store_filter(&G_context.typed_data, &record))
        return abort_filter(SW_TYPED_FILTER_INVALID);
    return io_send_sw(SW_OK);
}

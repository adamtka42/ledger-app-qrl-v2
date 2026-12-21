#pragma once

#include "typed_data.h"
#include "token_call.h"
#include "signed_payload.h"

#define TYPED_FILTER_VERSION    1u
#define TYPED_FILTER_DOMAIN     "QRL-TYPED-FILTER-V1"
#define TYPED_FILTER_MAX_COUNT  4u
#define TYPED_FILTER_LABEL_MAX  24u
#define TYPED_FILTER_HASH_LEN   32u
#define TYPED_FILTER_PREFIX_LEN (1u + 2u * TYPED_FILTER_HASH_LEN)
#define TYPED_FILTER_MAX_PACKET 255u
// Two nonempty length-prefixed strings and a format byte.
#define TYPED_FILTER_MIN_BODY (TYPED_FILTER_PREFIX_LEN + 2u * (1u + 1u) + 1u)
#define TYPED_FILTER_MAX_BODY (TYPED_FILTER_PREFIX_LEN + 3u * (1u + TYPED_DATA_MAX_NAME) + 1u)

typedef enum {
    TYPED_FILTER_RAW = 1,
    TYPED_FILTER_AMOUNT = 2,
    TYPED_FILTER_DATETIME = 3
} typed_filter_kind_t;

typedef struct {
    uint8_t kind;
    char field[TYPED_DATA_MAX_NAME + 1];
    char label[TYPED_FILTER_LABEL_MAX + 1];
    /* Empty means domain.verifyingContract, otherwise a top-level address field. */
    char token_field[TYPED_DATA_MAX_NAME + 1];
} typed_filter_t;

typedef struct typed_filter_set_s {
    uint8_t schema_hash[TYPED_FILTER_HASH_LEN];
    uint8_t domain_hash[TYPED_FILTER_HASH_LEN];
    typed_filter_t fields[TYPED_FILTER_MAX_COUNT];
    uint8_t count;
} typed_filter_set_t;

typedef struct {
    uint8_t schema_hash[TYPED_FILTER_HASH_LEN];
    uint8_t domain_hash[TYPED_FILTER_HASH_LEN];
    typed_filter_t field;
} typed_filter_record_t;

typedef struct typed_filter_context_s {
    const typed_filter_set_t *set;
    const token_metadata_t *metadata;
    uint8_t indexes[TYPED_FILTER_MAX_COUNT];
} typed_filter_context_t;

/* Parse one untrusted record plus DER suffix; caller authenticates before adding. */
bool typed_filter_parse(const uint8_t *bytes,
                        size_t length,
                        typed_filter_record_t *record,
                        size_t *body_len);

/* Add only authenticated records; reject duplicates, overflow and mixed bindings. */
bool typed_filter_add(typed_filter_set_t *set, const typed_filter_record_t *record);

/* Bind to a complete, validated message. No arrays/nested targets in this version. */
bool typed_filter_bind(const typed_data_t *data,
                       const typed_filter_set_t *set,
                       const token_metadata_t *metadata,
                       typed_filter_context_t *context);

const typed_filter_t *typed_filter_for_field(const typed_data_t *data, const typed_field_t *field);

bool typed_filter_format(const typed_data_t *data,
                         const typed_filter_t *filter,
                         uint16_t width,
                         const uint8_t word[ABI_WORD_LEN],
                         char *out,
                         size_t size);

/* Hash/validate, bind attested formats, replay all values and preserve the digest. */
bool typed_data_finish_filtered(typed_data_t *data,
                                typed_data_page_length_t page_length,
                                const typed_filter_set_t *set,
                                const token_metadata_t *metadata);

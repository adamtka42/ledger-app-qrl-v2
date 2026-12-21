#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct typed_filter_context_s;
struct typed_filter_set_s;

/* QRL Typed Structured Data v1, using 64-byte VM words and Keccak-256. */
#define TYPED_DATA_MAX_PAYLOAD  4096
#define TYPED_DATA_MAX_TYPES    8
#define TYPED_DATA_MAX_FIELDS   32
#define TYPED_DATA_MAX_DEPTH    4
#define TYPED_DATA_MAX_ARRAY    8
#define TYPED_DATA_MAX_VALUE    256
#define TYPED_DATA_MAX_NAME     24
#define TYPED_DATA_MAX_PATH     128
#define TYPED_DATA_REVIEW_BYTES 4096
#define TYPED_DATA_MAX_PAIRS    64
#define TYPED_DATA_WORD_LEN     64 /* one QRVM word */
#define TYPED_DATA_HEADER_LEN   3  /* version, type count, primary type index */
#define TYPED_DATA_MAX_NEWLINES 16

/* Return a positive prefix length fitting one mandatory review page. A callback
 * may temporarily terminate text for layout measurement, but must restore it. */
typedef size_t (*typed_data_page_length_t)(const char *label, char *text);

typedef struct {
    uint16_t offset;
    uint16_t length;
} typed_span_t;

typedef enum {
    TYPED_ADDRESS,
    TYPED_BOOL,
    TYPED_STRING,
    TYPED_BYTES,
    TYPED_FIXED_BYTES,
    TYPED_UINT,
    TYPED_INT,
    TYPED_STRUCT
} typed_kind_t;

typedef struct {
    typed_span_t name;
    typed_span_t type_name;
    typed_kind_t kind;
    uint16_t width;
    uint8_t reference;
    bool array;
} typed_field_t;

typedef struct {
    typed_span_t name;
    uint8_t first_field;
    uint8_t field_count;
    uint8_t hash[32];
} typed_type_t;

typedef struct {
    uint16_t label;
    uint16_t value;
} typed_review_pair_t;

typedef struct {
    uint8_t payload[TYPED_DATA_MAX_PAYLOAD];
    char review[TYPED_DATA_REVIEW_BYTES];
    typed_type_t types[TYPED_DATA_MAX_TYPES];
    typed_field_t fields[TYPED_DATA_MAX_FIELDS];
    typed_review_pair_t pairs[TYPED_DATA_MAX_PAIRS];
    /* Payload offset of the most recent primitive value read for each field. */
    uint16_t value_offset[TYPED_DATA_MAX_FIELDS];
    uint8_t digest[32];
    uint8_t schema_hash[32];
    uint8_t domain_hash[32];
    const struct typed_filter_context_s *filters;
    bool hash_only;
    bool has_hex_strings;  // A compact permit review would hide these bytes.
    uint32_t expected_len;
    size_t received_len;
    size_t cursor;
    size_t review_used;
    uint8_t type_count;
    uint8_t field_count;
    uint8_t pair_count;
    uint8_t value_count;
    uint8_t primary_type;
    uint8_t domain_type;
    bool has_chain_id;
    bool has_verifying_contract;
    bool finished;
    /* Set by permit_prepare() when the review was replaced by permit rows. */
    uint8_t permit_kind;
    uint8_t permit_owner_pairs;
    uint16_t permit_owner;
    typed_data_page_length_t review_page_length;
} typed_data_t;

/* Only the temporary workspace is bounded here; recursive hash/layout frames
 * need additional stack. Reassess this cap and APP_STACK_MIN_SIZE when raising
 * parser limits, especially TYPED_DATA_MAX_DEPTH. */
#define TYPED_DATA_MAX_WORKSPACE_BYTES (10 * 1024)
_Static_assert(sizeof(typed_data_t) <= TYPED_DATA_MAX_WORKSPACE_BYTES,
               "typed-data parser workspace exceeds stack budget; remeasure before raising limits");

/** Start a bounded, versioned schema-and-values payload; no host digest is accepted. */
bool typed_data_init(typed_data_t *data, uint32_t length);
/** Receive an exact fragment of the declared payload. */
bool typed_data_feed(typed_data_t *data, const uint8_t *bytes, size_t length);
/** Validate/hash and build the review. page_length bounds each device fragment;
 * NULL retains whole values for host-side tools without changing the digest. */
bool typed_data_finish(typed_data_t *data, typed_data_page_length_t page_length);
/** Discard the prepared generic review so a recognised message profile can
 * replace it with its own rows. The digest and parsed schema are unaffected. */
void typed_data_review_reset(typed_data_t *data);
/** Append one labelled value, split into device-sized fragments like any other. */
bool typed_data_review_add(typed_data_t *data, const char *label, char *text);
/** Append raw bytes that are not displayed, returning their review offset. */
bool typed_data_review_blob(typed_data_t *data,
                            const uint8_t *bytes,
                            size_t length,
                            uint16_t *offset);
/** Copy a schema identifier into a NUL-terminated output buffer. */
bool typed_data_name(const typed_data_t *data, typed_span_t name, char *out, size_t size);

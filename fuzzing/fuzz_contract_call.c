#undef NDEBUG
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "contract_call.h"
#include "contract_format.h"

static bool letter(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static void assert_text(const char *text, size_t maximum) {
    const char *end = memchr(text, '\0', maximum + 1);
    assert(end != NULL);
    const size_t len = (size_t) (end - text);
    assert(len > 0 && len <= maximum && letter((unsigned char) text[0]));
    assert(text[len - 1] != ' ');
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char) text[i];
        assert(letter(c) || (c >= '0' && c <= '9') || c == ' ' || c == '-' || c == '_');
    }
}

/* Check both full output and arbitrary shorter buffers, with a byte immediately
 * after the advertised capacity. Authentication is simulated after parsing. */
static void check_formats(const zond_tx_t *tx,
                          const contract_descriptor_t *d,
                          const token_metadata_t *metadata,
                          size_t capacity) {
    const bool matches =
        contract_call_matches(tx, d) && contract_call_metadata_matches(tx, d, metadata);
    for (size_t i = 0; i < d->field_count; i++) {
        char complete[160];
        struct {
            char text[160];
            uint8_t end;
        } bounded;
        memset(&bounded, 0xa5, sizeof(bounded));
        const bool ok = contract_format_value(tx, d, metadata, i, complete, sizeof(complete));
        assert(ok == matches);
        const bool small = contract_format_value(tx, d, metadata, i, bounded.text, capacity);
        assert(((const uint8_t *) &bounded)[capacity] == 0xa5);
        if (ok) {
            assert(memchr(complete, '\0', sizeof(complete)) != NULL);
            assert(small == (capacity > strlen(complete)));
            if (small) assert(strcmp(complete, bounded.text) == 0);
        } else {
            assert(!small);
        }
    }
}

static uint8_t sample(const uint8_t *input, size_t size, size_t index) {
    return size == 0 ? 0 : input[index % size];
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const uint8_t *values = NULL;
    size_t values_size = 0;
    // Existing raw descriptor seeds stay valid. Structured seeds add arbitrary
    // calldata/metadata bytes after a length-prefixed descriptor.
    if (size >= 2 && data[0] == 0xf2) {
        const size_t descriptor_size = data[1];
        if (descriptor_size > size - 2) return 0;
        values = data + 2 + descriptor_size;
        values_size = size - 2 - descriptor_size;
        data += 2;
        size = descriptor_size;
    }
    contract_descriptor_t d;
    size_t body;
    if (!contract_descriptor_parse(data, size, &d, &body)) return 0;
    assert(!d.verified && body <= CONTRACT_DESCRIPTOR_BODY_MAX && body < size);
    assert(d.field_count > 0 && d.field_count <= CONTRACT_CALL_MAX_FIELDS);
    assert_text(d.operation, CONTRACT_CALL_TITLE_MAX);
    for (size_t i = 0; i < d.field_count; i++)
        assert_text(d.fields[i].label, CONTRACT_CALL_LABEL_MAX);
    zond_tx_t tx = {0};
    tx.chain_id_len = MAX_FIELD_SIZE;
    memcpy(tx.chain_id, d.chain_id, MAX_FIELD_SIZE);
    tx.to_len = ADDRESS_LENGTH;
    memcpy(tx.to, d.contract, ADDRESS_LENGTH);
    tx.has_data = true;
    tx.data_len = 4 + ADDRESS_LENGTH * d.field_count;
    memcpy(tx.data, d.selector, 4);
    for (size_t i = 0; i < d.field_count; i++) {
        if (d.fields[i].kind == CONTRACT_FIELD_ENUM) {
            size_t start = d.fields[i].format.enumeration.start;
            assert(start < d.choice_count && d.choice_count <= CONTRACT_ENUM_MAX_CHOICES);
            tx.data[4 + ADDRESS_LENGTH * i + ADDRESS_LENGTH - 1] = d.choices[start].value;
        }
    }
    assert(!contract_call_matches(&tx, &d));
    d.verified = true;  // Matcher-only trust; never represents an authenticated issuer.
    assert(contract_call_matches(&tx, &d));
    token_metadata_t metadata = {0};
    metadata.verified = contract_descriptor_uses_token(&d);
    memcpy(metadata.chain_id, d.chain_id, MAX_FIELD_SIZE);
    memcpy(metadata.contract, d.contract, ADDRESS_LENGTH);
    metadata.decimals = sample(values, values_size, 1) % (TOKEN_DECIMALS_MAX + 1);
    const size_t symbol_len = 1 + sample(values, values_size, 2) % TOKEN_SYMBOL_MAX;
    memset(metadata.symbol, 'W', symbol_len);
    // Initialize every token reference to the same authenticated asset.
    for (size_t i = 0; i < d.field_count; i++)
        if (d.fields[i].kind == CONTRACT_FIELD_TOKEN_AMOUNT &&
            d.fields[i].format.token_index != CONTRACT_TOKEN_SELF)
            memcpy(tx.data + ABI_SELECTOR_LEN + ABI_WORD_LEN * d.fields[i].format.token_index,
                   metadata.contract,
                   ADDRESS_LENGTH);
    assert(contract_call_metadata_matches(&tx, &d, &metadata));
    const size_t capacity = sample(values, values_size, 3) % 161;
    check_formats(&tx, &d, &metadata, capacity);
    // Produce both canonical values (to exercise formatting) and malformed
    // values (to exercise padding, unknown enum codes and out-of-range dates).
    for (size_t i = 0; i < d.field_count; i++) {
        uint8_t *word = tx.data + ABI_SELECTOR_LEN + ABI_WORD_LEN * i;
        const uint8_t mode = sample(values, values_size, 4 + i);
        if ((mode & 1) != 0) {
            for (size_t j = 0; j < ABI_WORD_LEN; j++)
                word[j] = sample(values, values_size, 8 + i * ABI_WORD_LEN + j);
        } else if (d.fields[i].kind == CONTRACT_FIELD_UINT256 ||
                   d.fields[i].kind == CONTRACT_FIELD_TOKEN_AMOUNT) {
            for (size_t j = ABI_UINT256_OFFSET; j < ABI_WORD_LEN; j++)
                word[j] = sample(values, values_size, 8 + i * ABI_WORD_LEN + j);
        } else if (d.fields[i].kind == CONTRACT_FIELD_DATETIME) {
            if (sample(values, values_size, 4 + i) == 0xff) {
                memset(word + ABI_UINT256_OFFSET, 0xff, MAX_FIELD_SIZE);
                continue;
            }
            uint64_t seconds = 0;
            for (size_t j = 0; j < sizeof(seconds); j++)
                seconds = (seconds << 8) | sample(values, values_size, 8 + i * ABI_WORD_LEN + j);
            seconds %= CONTRACT_DATETIME_MAX + 1;
            for (size_t j = 0; j < sizeof(seconds); j++) {
                word[ABI_WORD_LEN - 1 - j] = seconds & 255;
                seconds >>= 8;
            }
        } else if (d.fields[i].kind == CONTRACT_FIELD_ENUM) {
            const size_t start = d.fields[i].format.enumeration.start;
            const size_t count = d.fields[i].format.enumeration.count;
            word[ABI_WORD_LEN - 1] = d.choices[start + (mode >> 1) % count].value;
        } else if (d.fields[i].kind == CONTRACT_FIELD_BOOL) {
            word[ABI_WORD_LEN - 1] = (mode >> 1) & 1;
        }
    }
    const uint8_t mode = sample(values, values_size, 0);
    if ((mode & 1) != 0) metadata.contract[0] ^= 1;
    if ((mode & 2) != 0) metadata.chain_id[0] ^= 1;
    if ((mode & 4) != 0) metadata.verified = !metadata.verified;
    check_formats(&tx, &d, &metadata, capacity);
    // Length and selector mismatches must fail regardless of argument values.
    tx.data_len++;
    assert(!contract_call_matches(&tx, &d));
    tx.data_len--;
    tx.data[0] ^= 1;
    assert(!contract_call_matches(&tx, &d));
    return 0;
}

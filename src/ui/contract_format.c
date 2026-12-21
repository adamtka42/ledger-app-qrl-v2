#include "contract_format.h"
#include <stdio.h>
#include <string.h>
#include "address_format.h"
#include "datetime_format.h"
#include "tx_format.h"

bool contract_format_value(const zond_tx_t *tx,
                           const contract_descriptor_t *d,
                           const token_metadata_t *metadata,
                           size_t index,
                           char *out,
                           size_t size) {
    if (out == NULL || size == 0) return false;
    out[0] = '\0';
    if (d == NULL || index >= d->field_count || !contract_call_matches(tx, d) ||
        !contract_call_metadata_matches(tx, d, metadata))
        return false;
    const contract_field_t *field = &d->fields[index];
    const uint8_t *word = abi_arg(tx->data, index);
    switch (field->kind) {
        case CONTRACT_FIELD_ADDRESS:
            return format_checksummed_address(word, out, size);
        case CONTRACT_FIELD_UINT256:
            return uint8_array_to_decimal(word + ABI_UINT256_OFFSET, MAX_FIELD_SIZE, out, size);
        case CONTRACT_FIELD_BOOL: {
            const int n = snprintf(out, size, "%s", word[ABI_WORD_LEN - 1] ? "true" : "false");
            return n >= 0 && (size_t) n < size;
        }
        case CONTRACT_FIELD_TOKEN_AMOUNT: {
            if (metadata->decimals > TOKEN_DECIMALS_MAX ||
                strnlen(metadata->symbol, sizeof(metadata->symbol)) == 0 ||
                strnlen(metadata->symbol, sizeof(metadata->symbol)) > TOKEN_SYMBOL_MAX)
                return false;
            char integer[TX_FORMAT_MAX_DECIMAL_DIGITS + 1], scaled[TX_FORMAT_MAX_AMOUNT_LEN];
            if (!uint8_array_to_decimal(word + ABI_UINT256_OFFSET,
                                        MAX_FIELD_SIZE,
                                        integer,
                                        sizeof(integer)) ||
                !format_with_decimals(integer, metadata->decimals, scaled, sizeof(scaled)))
                return false;
            const int n = snprintf(out, size, "%s %s", scaled, metadata->symbol);
            return n >= 0 && (size_t) n < size;
        }
        case CONTRACT_FIELD_DATETIME: {
            // Callers may provide a buffer sized for just the rendered value.
            char date[UTC_DATETIME_TEXT_SIZE];
            if (!format_review_datetime(word, 256, date, sizeof(date))) return false;
            const size_t length = strlen(date);
            if (length >= size) return false;
            memcpy(out, date, length + 1);
            return true;
        }
        case CONTRACT_FIELD_ENUM: {
            const uint8_t code = word[ABI_WORD_LEN - 1];
            const char *label = contract_enum_label(d, index, code);
            if (label == NULL) return false;
            const int n = snprintf(out, size, "%s (%u)", label, (unsigned) code);
            return n >= 0 && (size_t) n < size;
        }
        default:
            return false;
    }
}

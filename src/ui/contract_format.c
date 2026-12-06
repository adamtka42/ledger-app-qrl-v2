#include "contract_format.h"
#include <stdio.h>
#include <string.h>
#include "address_format.h"
#include "tx_format.h"

#define SECONDS_PER_MINUTE 60u
#define MINUTES_PER_HOUR   60u
#define HOURS_PER_DAY      24u
#define SECONDS_PER_HOUR   (SECONDS_PER_MINUTE * MINUTES_PER_HOUR)
#define SECONDS_PER_DAY    (SECONDS_PER_HOUR * HOURS_PER_DAY)

static bool leap(unsigned year) {
    return year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
}

static bool format_datetime(const uint8_t *word, char *out, size_t size) {
    uint64_t seconds;
    if (!contract_datetime_seconds(word, &seconds)) return false;
    uint64_t days = seconds / SECONDS_PER_DAY;
    unsigned year = 1970;
    while (days >= (leap(year) ? 366u : 365u)) {
        days -= leap(year) ? 366u : 365u;
        year++;
    }
    static const uint8_t month_days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    unsigned month = 1;
    for (;;) {
        const unsigned n = month_days[month - 1] + (month == 2 && leap(year) ? 1u : 0u);
        if (days < n) break;
        days -= n;
        month++;
    }
    const int n = snprintf(out,
                           size,
                           "%04u-%02u-%02u %02u:%02u:%02u UTC",
                           year,
                           month,
                           (unsigned) days + 1,
                           (unsigned) (seconds / SECONDS_PER_HOUR % HOURS_PER_DAY),
                           (unsigned) (seconds / SECONDS_PER_MINUTE % MINUTES_PER_HOUR),
                           (unsigned) (seconds % SECONDS_PER_MINUTE));
    return n >= 0 && (size_t) n < size;
}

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
        case CONTRACT_FIELD_DATETIME:
            return format_datetime(word, out, size);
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

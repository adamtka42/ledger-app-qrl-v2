#include "datetime_format.h"

#include <string.h>

#define SECONDS_PER_DAY 86400u

static void two_digits(char *out, unsigned value) {
    out[0] = (char) ('0' + value / 10);
    out[1] = (char) ('0' + value % 10);
}

bool format_utc_datetime(const uint8_t word[ABI_WORD_LEN], char *out, size_t size) {
    static const uint8_t last[5] = {0x3a, 0xff, 0xf4, 0x41, 0x7f};
    if (word == NULL || out == NULL || size < UTC_DATETIME_TEXT_SIZE) return false;
    for (size_t i = 0; i < ABI_WORD_LEN - sizeof(last); i++)
        if (word[i] != 0) return false;
    const uint8_t *value = word + ABI_WORD_LEN - sizeof(last);
    if (memcmp(value, last, sizeof(last)) > 0) return false;
    /* Long division by one day keeps every intermediate value within 32 bits. */
    uint32_t days = 0, seconds = 0;
    for (size_t i = 0; i < sizeof(last); i++) {
        const uint32_t part = (seconds << 8) | value[i];
        days = (days << 8) | (part / SECONDS_PER_DAY);
        seconds = part % SECONDS_PER_DAY;
    }
    /* Civil date from days since 1970-01-01 (proleptic Gregorian calendar), after
     * Howard Hinnant's civil_from_days: 719468 days from 0000-03-01 to the epoch,
     * 146097 days in a 400-year era. */
    const uint32_t shifted = days + 719468u;
    const uint32_t era = shifted / 146097u;
    const uint32_t day_of_era = shifted - era * 146097u;
    const uint32_t year_of_era =
        (day_of_era - day_of_era / 1460u + day_of_era / 36524u - day_of_era / 146096u) / 365u;
    const uint32_t day_of_year =
        day_of_era - (365u * year_of_era + year_of_era / 4u - year_of_era / 100u);
    const uint32_t month_index = (5u * day_of_year + 2u) / 153u;
    const uint32_t day = day_of_year - (153u * month_index + 2u) / 5u + 1u;
    const uint32_t month = month_index < 10u ? month_index + 3u : month_index - 9u;
    const uint32_t year = year_of_era + era * 400u + (month <= 2u ? 1u : 0u);

    memcpy(out, "0000-00-00 00:00:00 UTC", UTC_DATETIME_TEXT_SIZE);
    two_digits(out, year / 100u);
    two_digits(out + 2, year % 100u);
    two_digits(out + 5, month);
    two_digits(out + 8, day);
    two_digits(out + 11, seconds / 3600u);
    two_digits(out + 14, seconds / 60u % 60u);
    two_digits(out + 17, seconds % 60u);
    return true;
}

bool format_review_datetime(const uint8_t word[ABI_WORD_LEN],
                            uint16_t bits,
                            char *out,
                            size_t size) {
    static const char unlimited[] = "Unlimited";
    if (word == NULL || !out || size < UTC_DATETIME_TEXT_SIZE || bits == 0 || bits > 256 ||
        bits % 8 != 0)
        return false;
    for (size_t i = 0; i < ABI_WORD_LEN - bits / 8u; i++)
        if (word[i] != 0) return false;
    if (datetime_is_unlimited(word, bits)) {
        memcpy(out, unlimited, sizeof(unlimited));
        return true;
    }
    if (!format_utc_datetime(word, out, size)) return false;
    // Keep UTC whole on all screen sizes.
    out[UTC_DATE_LENGTH] = '\n';
    return true;
}

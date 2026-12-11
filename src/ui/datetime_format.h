#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "qrvm_abi.h"
#define UTC_DATETIME_TEXT_SIZE sizeof("9999-12-31 23:59:59 UTC")
/* Strict calendar rendering, Unix seconds 0..253402300799. No expiry sentinel. */
bool format_utc_datetime(const uint8_t word[ABI_WORD_LEN], char *out, size_t size);

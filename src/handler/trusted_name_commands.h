#pragma once
#include <stddef.h>
#include <stdint.h>

int handler_get_name_challenge(const uint8_t *data, size_t len, uint8_t p1, uint8_t p2);
int handler_provide_trusted_name(const uint8_t *data, size_t len, uint8_t p1, uint8_t p2);

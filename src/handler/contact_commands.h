#pragma once
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

int handler_register_contact(const uint8_t *data, size_t len, uint8_t p1, uint8_t p2);
int handler_provide_contact(const uint8_t *data, size_t len, uint8_t p1, uint8_t p2);
/* Return true only if an approved contact's proof was produced successfully. */
bool validate_contact(bool confirm);

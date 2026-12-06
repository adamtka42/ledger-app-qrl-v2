#pragma once
#include "contract_call.h"

/* Format one fully matched, authenticated argument without changing signed bytes. */
bool contract_format_value(const zond_tx_t *tx,
                           const contract_descriptor_t *descriptor,
                           const token_metadata_t *metadata,
                           size_t index,
                           char *out,
                           size_t size);

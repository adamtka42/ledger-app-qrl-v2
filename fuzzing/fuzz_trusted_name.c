#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "trusted_name.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    trusted_contact_t out;
    size_t signed_len = 0;
    if (!trusted_name_parse(data, size, &out, &signed_len)) return 0;
    const size_t n = strlen(out.name);
    assert(!out.verified && !out.qns);
    assert(n >= 5 && n <= CONTACT_NAME_MAX);
    assert(memcmp(out.name + n - 4, ".qrl", 4) == 0);
    uint8_t body[CONTACT_BODY_MAX];
    size_t body_len = trusted_contact_encode(&out, body);
    assert(signed_len == body_len + NAME_CHALLENGE_LEN);
    assert(body_len == CONTACT_BODY_FIXED_LEN + n);
    assert(memcmp(body, data, body_len) == 0);
    for (size_t i = 0; i < n; i++) {
        char c = out.name[i];
        assert((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-');
        if (c == '.') assert(i > 0 && out.name[i - 1] != '.' && out.name[i - 1] != '-');
        if (c == '-') assert(i > 0 && out.name[i - 1] != '.');
    }
    return 0;
}

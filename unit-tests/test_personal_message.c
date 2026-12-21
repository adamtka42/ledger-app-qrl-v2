#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <string.h>
#include <cmocka.h>

#include "personal_message.h"

static void assert_hash(const uint8_t digest[32], const char *hex) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; i++) {
        unsigned hi = (unsigned) (strchr(digits, hex[2 * i]) - digits);
        unsigned lo = (unsigned) (strchr(digits, hex[2 * i + 1]) - digits);
        assert_int_equal(digest[i], (hi << 4) | lo);
    }
}

static void test_web3_vectors(void **state) {
    (void) state;
    // Independently obtained from local web3-qrl-accounts.hashMessage(hexBytes).
    const char *texts[] = {"", "Hello world", "Login to example.app\nNonce: 123456", "0x1234"};
    const char *hashes[] = {
        "d1e20245c66f2cc8733c0a25cf6136279aab0d4e4d5eb18ede8759cd83b69516",
        "134c45c81b617d89c51b691341f45f5b75ec9fa825f1d44e8f8b354e734e822c",
        "54ae45a4e6b1a189621b3f2639da10d1caaf4cf039636d3e8c87407e9d62cc73",
        "a6f9ebfa74f9ae8d91e40360b934a06522a12cdf011a87918b13cd2c40b221cc",
    };
    for (size_t i = 0; i < sizeof(texts) / sizeof(texts[0]); i++) {
        personal_message_t message;
        assert_true(personal_message_init(&message, strlen(texts[i])));
        assert_true(personal_message_feed(&message, (const uint8_t *) texts[i], strlen(texts[i])));
        assert_true(personal_message_finish(&message));
        assert_hash(message.digest, hashes[i]);
        assert_false(personal_message_finish(&message));
        assert_false(personal_message_feed(&message, NULL, 0));
    }
}

static size_t test_page_length(char *text) {
    size_t length = strlen(text);
    return length > 64 ? 64 : length;
}

static void check_roundtrip(const uint8_t *text, size_t length) {
    personal_message_t message;
    assert_true(personal_message_init(&message, length));
    assert_true(personal_message_feed(&message, text, length));
    assert_true(personal_message_finish(&message));
    uint8_t digest[32];
    memcpy(digest, message.digest, sizeof(digest));
    size_t count;
    assert_true(personal_message_prepare_review(&message, &count, test_page_length));
    assert_true(count >= 1 && count <= PERSONAL_MESSAGE_MAX_PARTS);
    size_t position = 0;
    for (size_t i = 0; i < count; i++) {
        const char *part = personal_message_page(&message, i);
        size_t part_length = strlen(part), newlines = 0;
        assert_true(part_length <= 64);
        for (size_t j = 0; j < part_length; j++)
            if (part[j] == '\n') newlines++;
        assert_true(newlines <= PERSONAL_MESSAGE_MAX_NEWLINES);
        assert_memory_equal(part, text + position, part_length);
        position += part_length;
    }
    assert_int_equal(position, length);
    assert_memory_equal(message.digest, digest, 32);
    assert_false(personal_message_prepare_review(&message, &count, test_page_length));
}

static void test_review_roundtrip(void **state) {
    (void) state;
    uint8_t text[PERSONAL_MESSAGE_MAX_LEN];
    memset(text, 'A', sizeof(text));
    for (size_t length = 0; length <= sizeof(text); length++) check_roundtrip(text, length);
    memset(text, '\n', PERSONAL_MESSAGE_MAX_NEWLINES);
    check_roundtrip(text, sizeof(text));
    check_roundtrip(text, PERSONAL_MESSAGE_MAX_NEWLINES);
}

static void test_stream_boundaries(void **state) {
    (void) state;
    uint8_t text[PERSONAL_MESSAGE_MAX_LEN];
    for (size_t i = 0; i < sizeof(text); i++) text[i] = 'A' + i % 26;
    personal_message_t reference;
    assert_true(personal_message_init(&reference, sizeof(text)));
    assert_true(personal_message_feed(&reference, text, sizeof(text)));
    assert_true(personal_message_finish(&reference));
    for (size_t split = 0; split <= sizeof(text); split++) {
        personal_message_t message;
        assert_true(personal_message_init(&message, sizeof(text)));
        assert_true(personal_message_feed(&message, text, split));
        assert_true(personal_message_feed(&message, text + split, sizeof(text) - split));
        assert_true(personal_message_finish(&message));
        assert_memory_equal(message.digest, reference.digest, 32);
    }
}

static size_t invalid_page_length(char *text) {
    return strlen(text) + 1;
}

static size_t zero_page_length(char *text) {
    (void) text;
    return 0;
}

static size_t one_byte_page(char *text) {
    (void) text;
    return 1;
}

/* One page per leading marker, then one page for the remaining text. */
static size_t marker_page_length(char *text) {
    return text[0] == '#' ? 1 : strlen(text);
}

static void test_exact_page_limit(void **state) {
    (void) state;
    personal_message_t message;
    uint8_t input[PERSONAL_MESSAGE_MAX_LEN];
    size_t count;
    for (size_t pages = 96; pages <= 97; pages++) {
        memset(input, '#', pages - 1);
        for (size_t i = pages - 1; i < sizeof(input); i++) input[i] = 'a' + i % 26;
        assert_true(personal_message_init(&message, sizeof(input)));
        assert_true(personal_message_feed(&message, input, sizeof(input)));
        assert_true(personal_message_finish(&message));
        bool ok = personal_message_prepare_review(&message, &count, marker_page_length);
        if (pages == 97) {
            assert_false(ok);
            assert_int_equal(count, 0);
            assert_null(personal_message_page(&message, 0));
            continue;
        }
        assert_true(ok);
        assert_int_equal(count, pages);
        for (size_t i = 0; i < count; ++i) {
            const char *part = personal_message_page(&message, i);
            size_t length = i + 1 == count ? sizeof(input) - i : 1;
            assert_non_null(part);
            assert_int_equal(strlen(part), length);
            assert_memory_equal(part, input + i, length);
        }
        assert_null(personal_message_page(&message, count));
    }
}

static void test_page_selection(void **state) {
    (void) state;
    char text[PERSONAL_MESSAGE_MAX_LEN];
    memset(text, 'W', sizeof(text));
    personal_message_t message;
    size_t count;
    assert_true(personal_message_init(&message, sizeof(text)));
    assert_true(personal_message_feed(&message, (uint8_t *) text, sizeof(text)));
    assert_true(personal_message_finish(&message));
    uint8_t digest[32];
    memcpy(digest, message.digest, sizeof(digest));
    assert_false(personal_message_prepare_review(&message, &count, zero_page_length));
    assert_false(personal_message_prepare_review(&message, &count, invalid_page_length));
    assert_false(personal_message_prepare_review(&message, &count, one_byte_page));
    assert_false(message.review_parts);
    assert_memory_equal(message.text, text, sizeof(text));
    assert_memory_equal(message.digest, digest, sizeof(digest));
    assert_true(personal_message_prepare_review(&message, &count, NULL));
    assert_int_equal(count, 1);
    assert_int_equal(message.offsets[0], 0);
    assert_int_equal(strlen(message.text), sizeof(text));
    assert_memory_equal(message.text, text, sizeof(text));
    assert_memory_equal(message.digest, digest, sizeof(digest));
}

static void test_review_requires_finished_message(void **state) {
    (void) state;
    const char text[] = "Hello world";
    personal_message_t message;
    assert_true(personal_message_init(&message, sizeof(text) - 1));
    assert_true(personal_message_feed(&message, (const uint8_t *) text, sizeof(text) - 1));
    personal_message_t before;
    memcpy(&before, &message, sizeof(before));
    size_t count = 99;
    /* All declared bytes have arrived, but the digest is not finalized yet. */
    assert_false(personal_message_prepare_review(&message, &count, NULL));
    assert_int_equal(count, 0);
    assert_memory_equal(&message, &before, sizeof(message));

    assert_true(personal_message_finish(&message));
    assert_true(personal_message_prepare_review(&message, &count, NULL));
    assert_int_equal(count, 1);
    assert_string_equal(message.text + message.offsets[0], text);
}

static void test_invalid_input(void **state) {
    (void) state;
    personal_message_t message;
    assert_false(personal_message_init(&message, PERSONAL_MESSAGE_MAX_LEN + 1));
    assert_false(personal_message_init(&message, UINT32_MAX));
    assert_false(personal_message_init(NULL, 1));
    assert_null(personal_message_page(NULL, 0));
    assert_true(personal_message_init(&message, 1));
    assert_false(personal_message_feed(&message, (const uint8_t *) "Hi", 2));
    assert_false(personal_message_feed(&message, NULL, 1));
    assert_int_equal(message.received_len, 0);
    assert_false(personal_message_finish(&message));
    assert_null(personal_message_page(&message, 0));
}

static void test_binary_messages(void **state) {
    (void) state;
    const uint8_t data[] = {0, 0xff, 0x80};
    personal_message_t message;
    size_t count;
    assert_true(personal_message_init(&message, sizeof(data)));
    assert_true(personal_message_feed(&message, data, sizeof(data)));
    assert_true(personal_message_finish(&message));
    assert_hash(message.digest, "d75ac4f33ed392f15aab236dbdea4ff3415412b24e2ff52af128f96fb3cce01e");
    assert_false(personal_message_prepare_review(&message, &count, one_byte_page));
    assert_int_equal(count, 0);
    assert_null(personal_message_page(&message, 0));
    assert_true(personal_message_prepare_review(&message, &count, test_page_length));
    assert_string_equal(personal_message_page(&message, 0), "00ff80");
    assert_null(personal_message_page(&message, 1));
    assert_false(personal_message_prepare_review(&message, &count, NULL));

    // UTF-8 "Żółw", including every split inside a multibyte character.
    const uint8_t utf8[] = {0xc5, 0xbb, 0xc3, 0xb3, 0xc5, 0x82, 0x77};
    for (size_t split = 0; split <= sizeof(utf8); split++) {
        assert_true(personal_message_init(&message, sizeof(utf8)));
        assert_true(personal_message_feed(&message, utf8, split));
        assert_true(personal_message_feed(&message, utf8 + split, sizeof(utf8) - split));
        assert_true(personal_message_finish(&message));
        assert_hash(message.digest,
                    "589a3348c8f8a9f2df52831f2365c5c44ed09bee142ecd82b0c6954bf1611095");
        assert_true(personal_message_prepare_review(&message, &count, test_page_length));
        assert_string_equal(personal_message_page(&message, 0), "c5bbc3b3c58277");
    }
}

static void test_mode_selection(void **state) {
    (void) state;
    personal_message_t message;
    for (unsigned byte = 0; byte <= UINT8_MAX; byte++) {
        uint8_t last = (uint8_t) byte;
        assert_true(personal_message_init(&message, 3));
        assert_true(personal_message_feed(&message, (const uint8_t *) "Hi", 2));
        assert_false(message.show_hex);
        assert_true(personal_message_feed(&message, &last, 1));
        assert_int_equal(message.show_hex, byte != '\n' && (byte < 0x20 || byte > 0x7e));
    }
    uint8_t lines[33];
    memset(lines, '\n', sizeof(lines));
    assert_true(personal_message_init(&message, sizeof(lines)));
    assert_true(personal_message_feed(&message, lines, 32));
    assert_false(message.show_hex);
    assert_true(personal_message_feed(&message, lines + 32, 1));
    assert_true(message.show_hex);
    assert_true(personal_message_finish(&message));
    assert_hash(message.digest, "e8c8f4aeae7d736bfee8316ea45216ee3ebf61671bc62e358485643763c66c1c");
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_web3_vectors),
        cmocka_unit_test(test_review_roundtrip),
        cmocka_unit_test(test_stream_boundaries),
        cmocka_unit_test(test_invalid_input),
        cmocka_unit_test(test_binary_messages),
        cmocka_unit_test(test_mode_selection),
        cmocka_unit_test(test_exact_page_limit),
        cmocka_unit_test(test_page_selection),
        cmocka_unit_test(test_review_requires_finished_message),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

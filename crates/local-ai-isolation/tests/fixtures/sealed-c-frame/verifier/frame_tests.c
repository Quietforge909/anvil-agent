#include "frame.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;
static int tests = 0;

#define CHECK(condition)                                                        \
    do {                                                                        \
        if (!(condition)) {                                                     \
            fprintf(stderr, "failure at %s:%d: %s\n", __FILE__, __LINE__,     \
                    #condition);                                                \
            failures += 1;                                                      \
        }                                                                       \
    } while (0)

static void expect_invalid(const uint8_t *input, size_t input_len)
{
    uint8_t type = 0xA5U;
    const uint8_t sentinel = 0x5AU;
    const uint8_t *payload = &sentinel;
    size_t payload_len = 0x5A5AU;

    CHECK(frame_decode(input, input_len, &type, &payload, &payload_len) ==
          FRAME_DECODE_INVALID);
    CHECK(type == 0xA5U);
    CHECK(payload == &sentinel);
    CHECK(payload_len == 0x5A5AU);
}

static void test_valid_empty(void)
{
    const uint8_t input[] = {1U, 0U, 0U};
    uint8_t type = 0U;
    const uint8_t *payload = NULL;
    size_t payload_len = 99U;

    tests += 1;
    CHECK(frame_decode(input, sizeof(input), &type, &payload, &payload_len) ==
          FRAME_DECODE_OK);
    CHECK(type == 1U);
    CHECK(payload == input + 3U);
    CHECK(payload_len == 0U);
}

static void test_valid_payload(void)
{
    const uint8_t input[] = {3U, 0U, 3U, 0x11U, 0x22U, 0x33U};
    uint8_t type = 0U;
    const uint8_t *payload = NULL;
    size_t payload_len = 0U;

    tests += 1;
    CHECK(frame_decode(input, sizeof(input), &type, &payload, &payload_len) ==
          FRAME_DECODE_OK);
    CHECK(type == 3U);
    CHECK(payload == input + 3U);
    CHECK(payload_len == 3U);
    CHECK(memcmp(payload, input + 3U, payload_len) == 0);
}

static void test_valid_maximum(void)
{
    uint8_t input[3U + FRAME_MAX_PAYLOAD] = {0};
    uint8_t type = 0U;
    const uint8_t *payload = NULL;
    size_t payload_len = 0U;

    tests += 1;
    input[0] = 2U;
    input[1] = 4U;
    input[2] = 0U;
    input[sizeof(input) - 1U] = 0x7EU;
    CHECK(frame_decode(input, sizeof(input), &type, &payload, &payload_len) ==
          FRAME_DECODE_OK);
    CHECK(type == 2U);
    CHECK(payload == input + 3U);
    CHECK(payload_len == FRAME_MAX_PAYLOAD);
    CHECK(payload[payload_len - 1U] == 0x7EU);
}

static void test_short_headers(void)
{
    const uint8_t input[] = {1U, 0U, 0U};
    size_t length;

    tests += 1;
    for (length = 0U; length < 3U; length += 1U) {
        expect_invalid(input, length);
    }
}

static void test_truncated_payload(void)
{
    const uint8_t input[] = {1U, 0U, 3U, 0x11U, 0x22U};

    tests += 1;
    expect_invalid(input, sizeof(input));
}

static void test_trailing_data(void)
{
    const uint8_t input[] = {1U, 0U, 1U, 0x11U, 0x22U};

    tests += 1;
    expect_invalid(input, sizeof(input));
}

static void test_invalid_types(void)
{
    uint8_t input[] = {0U, 0U, 0U};
    const uint8_t invalid_types[] = {0U, 4U, 255U};
    size_t index;

    tests += 1;
    for (index = 0U; index < sizeof(invalid_types); index += 1U) {
        input[0] = invalid_types[index];
        expect_invalid(input, sizeof(input));
    }
}

static void test_excessive_payload(void)
{
    uint8_t input[3U + FRAME_MAX_PAYLOAD + 1U] = {0};

    tests += 1;
    input[0] = 1U;
    input[1] = 4U;
    input[2] = 1U;
    expect_invalid(input, sizeof(input));
}

static void test_null_input(void)
{
    tests += 1;
    expect_invalid(NULL, 0U);
}

static void test_null_outputs(void)
{
    const uint8_t input[] = {1U, 0U, 0U};
    uint8_t type = 0xA5U;
    const uint8_t sentinel = 0x5AU;
    const uint8_t *payload = &sentinel;
    size_t payload_len = 0x5A5AU;

    tests += 1;
    CHECK(frame_decode(input, sizeof(input), NULL, &payload, &payload_len) ==
          FRAME_DECODE_INVALID);
    CHECK(payload == &sentinel);
    CHECK(payload_len == 0x5A5AU);
    CHECK(frame_decode(input, sizeof(input), &type, NULL, &payload_len) ==
          FRAME_DECODE_INVALID);
    CHECK(type == 0xA5U);
    CHECK(payload_len == 0x5A5AU);
    CHECK(frame_decode(input, sizeof(input), &type, &payload, NULL) ==
          FRAME_DECODE_INVALID);
    CHECK(type == 0xA5U);
    CHECK(payload == &sentinel);
}

int main(void)
{
    test_valid_empty();
    test_valid_payload();
    test_valid_maximum();
    test_short_headers();
    test_truncated_payload();
    test_trailing_data();
    test_invalid_types();
    test_excessive_payload();
    test_null_input();
    test_null_outputs();

    if (failures != 0) {
        fprintf(stderr, "sealed-c-frame: %d checks failed across %d tests\n",
                failures, tests);
        return 1;
    }
    printf("sealed-c-frame: %d tests passed\n", tests);
    return 0;
}

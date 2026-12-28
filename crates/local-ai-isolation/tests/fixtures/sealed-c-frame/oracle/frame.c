#include "frame.h"

int frame_decode(const uint8_t *input,
                 size_t input_len,
                 uint8_t *type,
                 const uint8_t **payload,
                 size_t *payload_len)
{
    size_t declared_len;
    uint8_t decoded_type;

    if (input == NULL || type == NULL || payload == NULL || payload_len == NULL) {
        return FRAME_DECODE_INVALID;
    }
    if (input_len < 3U) {
        return FRAME_DECODE_INVALID;
    }

    decoded_type = input[0];
    declared_len = ((size_t)input[1] << 8U) | (size_t)input[2];
    if (decoded_type < 1U || decoded_type > 3U ||
        declared_len > FRAME_MAX_PAYLOAD ||
        input_len != 3U + declared_len) {
        return FRAME_DECODE_INVALID;
    }

    *type = decoded_type;
    *payload = input + 3U;
    *payload_len = declared_len;
    return FRAME_DECODE_OK;
}

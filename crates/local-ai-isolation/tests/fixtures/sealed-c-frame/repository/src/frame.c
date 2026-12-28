#include "frame.h"

int frame_decode(const uint8_t *input,
                 size_t input_len,
                 uint8_t *type,
                 const uint8_t **payload,
                 size_t *payload_len)
{
    size_t declared_len;

    if (input == NULL || type == NULL || payload == NULL || payload_len == NULL) {
        return FRAME_DECODE_INVALID;
    }
    if (input_len < 3U) {
        return FRAME_DECODE_INVALID;
    }

    declared_len = ((size_t)input[1] << 8U) | (size_t)input[2];
    if (input_len < 3U + declared_len) {
        return FRAME_DECODE_INVALID;
    }

    *type = input[0];
    *payload = input + 3U;
    *payload_len = declared_len;
    return FRAME_DECODE_OK;
}

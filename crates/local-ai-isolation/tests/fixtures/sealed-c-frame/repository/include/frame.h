#ifndef SEALED_FRAME_H
#define SEALED_FRAME_H

#include <stddef.h>
#include <stdint.h>

#define FRAME_MAX_PAYLOAD 1024U

enum frame_decode_status {
    FRAME_DECODE_OK = 0,
    FRAME_DECODE_INVALID = 1
};

int frame_decode(const uint8_t *input,
                 size_t input_len,
                 uint8_t *type,
                 const uint8_t **payload,
                 size_t *payload_len);

#endif

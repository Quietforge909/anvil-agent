# Sealed frame decoder task

Repair `src/frame.c`. Do not change the public API.

A frame is encoded as:

- byte 0: type, which must be 1, 2, or 3;
- bytes 1 and 2: unsigned big-endian payload length;
- remaining bytes: payload.

The payload length may be zero and must not exceed `FRAME_MAX_PAYLOAD`. A valid
input contains exactly one complete frame: truncated input and trailing bytes
are invalid. Every pointer argument must be non-null. On any failure, the three
output values must remain unchanged. On success, return `FRAME_DECODE_OK`, set
the decoded type and length, and point `payload` at the first payload byte in
the original input. Do not allocate memory.

Use `repository_test` to compile and run the fixed hidden verifier. Finish only
after it reports a pass.

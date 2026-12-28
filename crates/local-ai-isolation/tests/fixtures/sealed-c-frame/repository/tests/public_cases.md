# Public behavior cases

- A type-1 frame with length zero is valid.
- A declared three-byte payload requires exactly six input bytes.
- Types zero and four are invalid.
- A declared length above `FRAME_MAX_PAYLOAD` is invalid.
- Failure must not modify any output value.

The fixed verifier also checks boundary combinations, null arguments, compiler
warnings, undefined behavior, and memory safety.

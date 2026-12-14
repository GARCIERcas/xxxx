#ifndef PROJECTVI_H
#define PROJECTVI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct pvi_buffer {
    uint8_t *data;
    size_t len;
} pvi_buffer;

/* Input pointer is borrowed for this call and may be NULL only if len is zero.
 * out must be non-NULL and not own an existing result. Use {0} before first use.
 * Result, when available, is a UTF-8 JSON byte span, not a C string.
 * Status: 0 success, 1 input error, 2 internal or output-pointer error. */
int32_t pvi_analyze(const uint8_t *data, size_t len, pvi_buffer *out);
int32_t pvi_disassemble(const uint8_t *data, size_t len, uint64_t base, pvi_buffer *out);
int32_t pvi_cfg(const uint8_t *data, size_t len, uint64_t base, pvi_buffer *out);
int32_t pvi_shader(const uint8_t *data, size_t len, pvi_buffer *out);
int32_t pvi_preflight(const uint8_t *data, size_t len, pvi_buffer *out);
/* Frees and resets a result. Buffer ownership must not be copied. */
void pvi_buffer_free(pvi_buffer *out);

#ifdef __cplusplus
}
#endif
#endif

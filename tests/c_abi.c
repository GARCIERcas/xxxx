#include "projectvi.h"
#include <string.h>

int main(void) {
    const uint8_t bytes[] = {0x90, 0xc3};
    pvi_buffer result = {0};
    int status = pvi_disassemble(bytes, sizeof(bytes), UINT64_C(0x1000), &result);
    const char prefix[] = "{";
    int valid = status == 0 && result.data && result.len > 16 &&
                memcmp(result.data, prefix, sizeof(prefix) - 1) == 0;
    pvi_buffer_free(&result);
    if (!valid || result.data || result.len) return 1;
    status = pvi_analyze(NULL, 0, &result);
    valid = status == 1 && result.data && result.len > 2;
    pvi_buffer_free(&result);
    return valid ? 0 : 1;
}

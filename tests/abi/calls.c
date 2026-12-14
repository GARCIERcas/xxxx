#include "calls.h"

uint64_t PVI_MS_ABI pvi_weighted(uint64_t a, uint64_t b, uint64_t c,
                                  uint64_t d, uint64_t e, uint64_t f) {
    return a + 3 * b + 5 * c + 7 * d + 11 * e + 13 * f;
}

double PVI_MS_ABI pvi_mixed(double a, int b, float c, int d, double e, int f) {
    return a - b + 2.0 * c + 3.0 * d - 4.0 * e + 5.0 * f;
}

__m128 PVI_MS_ABI pvi_lanes(__m128 a, __m128 b) {
    return _mm_add_ps(_mm_mul_ps(a, a), b);
}

uint32_t PVI_MS_ABI pvi_factorial(uint32_t n) {
    if (n > 12) return 0;
    if (n < 2) return 1;
    // Keep the recursive call even under optimizations that fold factorial into a loop.
    uint32_t (PVI_MS_ABI *volatile recurse)(uint32_t) = pvi_factorial;
    return n * recurse(n - 1);
}

int PVI_MS_ABI pvi_sum(const int32_t *values, size_t count, int64_t *result) {
    if (!result || (!values && count) || count > UINT32_MAX) return -1;
    int64_t sum = 0;
    for (size_t i = 0; i < count; ++i) sum += values[i];
    *result = sum;
    return 0;
}

#if defined(_MSC_VER)
static __declspec(thread) uint32_t calls;
#else
static _Thread_local uint32_t calls;
#endif

uint32_t PVI_MS_ABI pvi_next(void) {
    return ++calls;
}

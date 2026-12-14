#ifndef PROJECTVI_FIXTURE_CALLS_H
#define PROJECTVI_FIXTURE_CALLS_H
#include <stddef.h>
#include <stdint.h>
#include <xmmintrin.h>

#if defined(_MSC_VER) && defined(_M_X64)
#define PVI_MS_ABI
#define PVI_NOINLINE __declspec(noinline)
#elif defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define PVI_MS_ABI __attribute__((ms_abi))
#define PVI_NOINLINE __attribute__((noinline))
#else
#error "This fixture requires x86-64 MSVC, Clang or GCC."
#endif

#ifdef __cplusplus
extern "C" {
#endif

PVI_NOINLINE uint64_t PVI_MS_ABI pvi_weighted(uint64_t a, uint64_t b, uint64_t c,
                                              uint64_t d, uint64_t e, uint64_t f);
PVI_NOINLINE double PVI_MS_ABI pvi_mixed(double a, int b, float c, int d, double e, int f);
PVI_NOINLINE __m128 PVI_MS_ABI pvi_lanes(__m128 a, __m128 b);
PVI_NOINLINE uint32_t PVI_MS_ABI pvi_factorial(uint32_t n);
PVI_NOINLINE int PVI_MS_ABI pvi_sum(const int32_t *values, size_t count, int64_t *result);
PVI_NOINLINE uint32_t PVI_MS_ABI pvi_next(void);

#ifdef __cplusplus
}
#endif
#endif

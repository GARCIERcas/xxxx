#include "calls.h"

#include <array>
#include <cstdint>
#include <exception>
#include <iostream>
#include <thread>

namespace {
int fail(const char* test) {
    std::cout << R"({"status":"FAIL","test":")" << test << "\"}\n";
    return 1;
}

int check() {
    // Each function is defined in a different translation unit from this caller.
    const std::uint64_t sum = pvi_weighted(0x100000000ULL, 2, 3, 5, 7, 11);
    if (sum != 0x100000000ULL + 276) return fail("integer");
    const double mixed = pvi_mixed(1.25, -2, 0.5f, 4, -0.75, 5);
    if (mixed != 44.25) return fail("mixed");

    alignas(16) std::array<float, 4> lanes{};
    _mm_store_ps(lanes.data(), pvi_lanes(_mm_setr_ps(1, -2, 3, -4), _mm_setr_ps(4, 3, 2, 1)));
    if (lanes != std::array<float, 4>{5, 7, 11, 17}) return fail("simd");

    const auto factorial = pvi_factorial(9);
    if (factorial != 362880 || pvi_factorial(0) != 1 || pvi_factorial(13) != 0)
        return fail("recursion");

    const std::array<std::int32_t, 4> values{INT32_MAX, INT32_MAX, -5, 10};
    std::int64_t memory = -1;
    if (pvi_sum(values.data(), values.size(), &memory) != 0 || memory != 4294967299LL)
        return fail("memory");
    std::int64_t sentinel = -1;
    if (pvi_sum(nullptr, 1, &sentinel) != -1 || sentinel != -1 ||
        pvi_sum(values.data(), values.size(), nullptr) != -1 ||
        pvi_sum(nullptr, 0, &sentinel) != 0 || sentinel != 0)
        return fail("errors");

    if (pvi_next() != 1) return fail("initial_tls");
    std::array<std::uint32_t, 2> events{};
    {
        const auto worker = [&](std::size_t i) {
            const auto first = pvi_next();
            const auto second = pvi_next();
            events[i] = 10 * first + second;
        };
        std::jthread a(worker, 0);
        std::jthread b(worker, 1);
    }
    const auto parent_count = pvi_next();
    if (events != std::array<std::uint32_t, 2>{12, 12} || parent_count != 2)
        return fail("thread_local");

#ifdef _WIN32
    constexpr const char* platform = "windows-x64";
#else
    constexpr const char* platform = "linux-x64-ms_abi";
#endif
    std::cout << R"({"status":"PASS","abi":")" << platform
              << R"(","integer":)" << sum << R"(,"mixed":)" << mixed
              << R"(,"simd":[)" << lanes[0] << ',' << lanes[1] << ',' << lanes[2] << ',' << lanes[3]
              << R"(],"factorial":)" << factorial << R"(,"memory":)" << memory
              << R"(,"tls":[)" << events[0] << ',' << events[1] << ',' << parent_count << "]}\n";
    return 0;
}
} // namespace

int main() {
    try {
        return check();
    } catch (const std::exception&) {
        return fail("exception");
    }
}

#include "pvi_runtime.hpp"

#include <atomic>
#include <cstdint>
#include <iostream>
#include <limits>
#include <stdexcept>

using namespace pvi::runtime;
using namespace std::chrono_literals;

namespace {
void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

template<class Error, class Fn>
void throws(Fn check) {
    try { check(); } catch (const Error&) { return; }
    throw std::runtime_error("expected exception not raised");
}

void events() {
    std::stop_source cancellation;
    cancellation.request_stop();
    Event automatic(Reset::automatic);
    automatic.set();
    automatic.set();
    require(automatic.wait_until(Clock::now(), cancellation.get_token()) == Wait::stopped,
            "cancellation must not consume event");
    require(automatic.wait_until(Clock::now()) == Wait::ready, "missing automatic signal");
    const auto deadline = Clock::now() + 5ms;
    require(automatic.wait_until(deadline) == Wait::timed_out, "duplicate automatic signal");
    require(Clock::now() >= deadline, "premature monotonic timeout");

    Event gate(Reset::manual);
    int counter = 0;
    std::mutex mutex;
    Workers group;
    for (int i = 0; i < 4; ++i) {
        group.start([&](std::stop_token token) {
            require(gate.wait_until(Clock::now() + 5s, token) == Wait::ready, "manual signal missed");
            for (int j = 0; j < 1000; ++j) {
                std::lock_guard lock(mutex);
                ++counter;
            }
        });
    }
    gate.set();
    group.join();
    require(counter == 4000, "mutex-protected count wrong");
    require(gate.wait_until(Clock::now()) == Wait::ready, "manual signal consumed");
    gate.reset();
    require(gate.wait_until(Clock::now()) == Wait::timed_out, "manual reset failed");
}

void permits() {
    throws<std::invalid_argument>([] { Semaphore s(0); });
    throws<std::invalid_argument>([] { Semaphore s(1, 2); });
    Semaphore s(2, 1);
    require(!s.release(0) && !s.release(2) && !s.release(std::numeric_limits<std::size_t>::max()),
            "invalid release");
    require(s.release() && !s.release(), "wrong capacity");
    std::stop_source stop;
    stop.request_stop();
    require(s.acquire_until(Clock::now(), stop.get_token()) == Wait::stopped, "pre-cancelled permit");
    for (int i = 0; i < 2; ++i) require(s.acquire_until(Clock::now()) == Wait::ready, "lost permit");
    require(s.acquire_until(Clock::now()) == Wait::timed_out, "permit overflow");
    Workers workers;
    for (int i = 0; i < 2; ++i) workers.start([&](std::stop_token token) {
        require(s.acquire_until(Clock::now() + 5s, token) == Wait::ready, "missed release");
    });
    require(s.release(2), "bulk release failed");
    workers.join();
    require(s.acquire_until(Clock::now()) == Wait::timed_out, "extra permit");
}

void lifecycle() {
    Event gate(Reset::manual);
    std::atomic<bool> stopped{false};
    {
        Workers workers;
        throws<std::invalid_argument>([&] { workers.start({}); });
        workers.start([&](std::stop_token token) {
            stopped = gate.wait_until(Clock::now() + 5s, token) == Wait::stopped;
        });
    }
    require(stopped, "destructor did not cancel and join");
    stopped = false;
    Workers workers;
    workers.start([&](std::stop_token token) {
        stopped = gate.wait_until(Clock::now() + 5s, token) == Wait::stopped;
    });
    workers.start([](std::stop_token) { throw std::domain_error("test failure"); });
    throws<std::domain_error>([&] { workers.join(); });
    require(stopped && !workers.request_stop(), "failure did not cancel siblings");
    workers.join();
    throws<std::logic_error>([&] { workers.start([](std::stop_token) {}); });
}

void pages() {
    throws<std::invalid_argument>([] { DataPages bad(0); });
    throws<std::invalid_argument>([] { DataPages bad(DataPages::limit + 1); });
    const auto page = DataPages::page_size();
    require(page != 0, "zero page size");
    DataPages allocation(page + 1);
    auto data = allocation.bytes();
    require(data.size() == page + 1, "wrong exposed memory length");
    require(reinterpret_cast<std::uintptr_t>(data.data()) % page == 0, "misaligned allocation");
    require(data.front() == std::byte{} && data.back() == std::byte{}, "pages not zeroed");
    data.front() = std::byte{1};
    data.back() = std::byte{2};
    require(data.front() != data.back(), "page write failed");
}
} // namespace

int main() {
    try {
        events();
        permits();
        lifecycle();
        pages();
        std::cout << R"({"suite":"runtime","status":"PASS","groups":4})" << '\n';
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "runtime FAIL: " << e.what() << '\n';
        return 1;
    }
}

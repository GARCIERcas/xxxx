#include "pvi_runtime.hpp"

#include <cerrno>
#include <stdexcept>
#include <system_error>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace pvi::runtime {

void Event::set() {
    {
        std::lock_guard lock(mutex_);
        signaled_ = true;
    }
    // A stopped waiter must not steal an automatic signal from a live one.
    changed_.notify_all();
}

void Event::reset() {
    std::lock_guard lock(mutex_);
    signaled_ = false;
}

Wait Event::wait_until(Deadline end, std::stop_token stop) {
    std::unique_lock lock(mutex_);
    const bool ready = changed_.wait_until(lock, stop, end, [this] { return signaled_; });
    if (stop.stop_requested()) return Wait::stopped;
    if (!ready) return Wait::timed_out;
    if (mode_ == Reset::automatic) signaled_ = false;
    return Wait::ready;
}

Semaphore::Semaphore(std::size_t capacity, std::size_t initial)
    : capacity_(capacity), permits_(initial) {
    if (capacity == 0 || initial > capacity) throw std::invalid_argument("invalid semaphore bounds");
}

bool Semaphore::release(std::size_t count) {
    {
        std::lock_guard lock(mutex_);
        if (!count || count > capacity_ - permits_) return false;
        permits_ += count;
    }
    changed_.notify_all();
    return true;
}

Wait Semaphore::acquire_until(Deadline end, std::stop_token stop) {
    std::unique_lock lock(mutex_);
    const bool ready = changed_.wait_until(lock, stop, end, [this] { return permits_ != 0; });
    if (stop.stop_requested()) return Wait::stopped;
    if (!ready) return Wait::timed_out;
    --permits_;
    return Wait::ready;
}

Workers::~Workers() {
    request_stop();
    threads_.clear();
}

void Workers::start(Task task) {
    if (closed_ || stop_.stop_requested()) throw std::logic_error("worker group closed");
    if (!task) throw std::invalid_argument("empty worker");
    threads_.emplace_back([this, task = std::move(task)] {
        try {
            task(stop_.get_token());
        } catch (...) {
            {
                std::lock_guard lock(error_mutex_);
                if (!failure_) failure_ = std::current_exception();
            }
            request_stop();
        }
    });
}

bool Workers::request_stop() noexcept {
    return stop_.request_stop();
}

void Workers::join() {
    closed_ = true;
    for (auto& worker : threads_) worker.join();
    threads_.clear();
    if (auto failure = std::exchange(failure_, {})) std::rethrow_exception(failure);
}

std::size_t DataPages::page_size() {
#ifdef _WIN32
    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    return info.dwPageSize;
#else
    const auto size = sysconf(_SC_PAGESIZE);
    if (size <= 0) throw std::runtime_error("page size unavailable");
    return static_cast<std::size_t>(size);
#endif
}

DataPages::DataPages(std::size_t bytes) : size_(bytes) {
    if (bytes == 0 || bytes > limit) throw std::invalid_argument("invalid data page size");
#ifdef _WIN32
    auto* p = VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) throw std::system_error(static_cast<int>(GetLastError()), std::system_category(), "VirtualAlloc");
#else
    auto* p = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) throw std::system_error(errno, std::generic_category(), "mmap");
#endif
    data_ = static_cast<std::byte*>(p);
}

DataPages::~DataPages() {
#ifdef _WIN32
    VirtualFree(data_, 0, MEM_RELEASE);
#else
    munmap(data_, size_);
#endif
}

} // namespace pvi::runtime

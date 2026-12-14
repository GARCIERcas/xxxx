#ifndef PVI_RUNTIME_HPP
#define PVI_RUNTIME_HPP

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <exception>
#include <functional>
#include <mutex>
#include <span>
#include <stop_token>
#include <thread>
#include <vector>

namespace pvi::runtime {

using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;
enum class Wait { ready, timed_out, stopped };
enum class Reset { automatic, manual };

// Signals coalesce. A manual-reset event remains set until reset(); one
// successful wait consumes an automatic signal. Stop wins over consumption.
class Event final {
public:
    explicit Event(Reset mode, bool initial = false)
        : mode_(mode), signaled_(initial) {}
    void set();
    void reset();
    [[nodiscard]] Wait wait_until(Deadline end, std::stop_token stop = {});

private:
    const Reset mode_;
    bool signaled_;
    std::mutex mutex_;
    std::condition_variable_any changed_;
};

// release() never blocks on capacity: zero and over-capacity releases fail
// without changing the permit count.
class Semaphore final {
public:
    explicit Semaphore(std::size_t capacity, std::size_t initial = 0);
    [[nodiscard]] bool release(std::size_t count = 1);
    [[nodiscard]] Wait acquire_until(Deadline end, std::stop_token stop = {});

private:
    const std::size_t capacity_;
    std::size_t permits_;
    std::mutex mutex_;
    std::condition_variable_any changed_;
};

// The owning thread starts and joins tasks. request_stop() is thread-safe.
// Tasks must observe their stop token; joining is not forced termination.
// An exception cancels siblings. join() rethrows the first exception once.
class Workers final {
public:
    using Task = std::function<void(std::stop_token)>;
    Workers() = default;
    Workers(const Workers&) = delete;
    Workers& operator=(const Workers&) = delete;
    ~Workers();
    void start(Task task);
    bool request_stop() noexcept;
    void join();

private:
    std::stop_source stop_;
    std::mutex error_mutex_;
    std::exception_ptr failure_;
    bool closed_ = false;
    std::vector<std::jthread> threads_;
};

// Anonymous, private read/write data storage. No executable mapping or
// permission transitions are exposed. Only the requested span is accessible
// through the API, even when the OS rounds its allocation to whole pages.
class DataPages final {
public:
    static constexpr std::size_t limit = 64u * 1024u * 1024u;
    explicit DataPages(std::size_t bytes);
    DataPages(const DataPages&) = delete;
    DataPages& operator=(const DataPages&) = delete;
    ~DataPages();
    [[nodiscard]] std::span<std::byte> bytes() noexcept { return {data_, size_}; }
    [[nodiscard]] static std::size_t page_size();

private:
    std::byte* data_ = nullptr;
    std::size_t size_;
};

} // namespace pvi::runtime
#endif

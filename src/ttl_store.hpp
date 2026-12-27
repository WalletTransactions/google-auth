// Одноразовые записи незавершённых входов в памяти процесса: PKCE-state,
// заявки на регистрацию, nonce. Их создают запросы без аутентификации, поэтому
// у каждой есть срок, а у хранилища — потолок (google-auth#38). При
// переполнении вытесняется самая старая.
#pragma once

#include <chrono>
#include <cstddef>
#include <deque>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>

template <typename Value>
class TtlStore {
public:
    using Clock = std::chrono::steady_clock;

    explicit TtlStore(std::chrono::seconds ttl = std::chrono::minutes(15), std::size_t capacity = 10000)
        : ttl_(ttl), capacity_(capacity) {}

    // Ключ — свежая случайная строка, повторов не бывает.
    void put(const std::string& key, Value value, Clock::time_point now = Clock::now()) {
        std::lock_guard<std::mutex> lock(mutex_);
        drop_expired(now);
        // Потолок — по очереди, а не по карте: в ней ещё лежат ключи уже
        // забранных записей.
        while (!order_.empty() && order_.size() >= capacity_) drop_oldest();
        items_.insert_or_assign(key, std::move(value));
        order_.emplace_back(now + ttl_, key);
    }

    // Забирает запись: второй раз по тому же ключу — nullopt.
    std::optional<Value> take(const std::string& key, Clock::time_point now = Clock::now()) {
        std::lock_guard<std::mutex> lock(mutex_);
        drop_expired(now);
        auto it = items_.find(key);
        if (it == items_.end()) return std::nullopt;
        std::optional<Value> value(std::move(it->second));
        items_.erase(it);
        return value;
    }

    std::size_t size() {
        std::lock_guard<std::mutex> lock(mutex_);
        return items_.size();
    }

private:
    void drop_oldest() {
        items_.erase(order_.front().second);
        order_.pop_front();
    }
    // Срок у всех один, поэтому первыми истекают первые в очереди.
    void drop_expired(Clock::time_point now) {
        while (!order_.empty() && order_.front().first <= now) drop_oldest();
    }

    std::chrono::seconds ttl_;
    std::size_t capacity_;
    std::mutex mutex_;
    std::unordered_map<std::string, Value> items_;
    std::deque<std::pair<Clock::time_point, std::string>> order_;
};

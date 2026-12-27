// Хранилище незавершённых входов (ttl_store.hpp, google-auth#38).
#include "ttl_store.hpp"

#include "test_framework.hpp"

using std::chrono::seconds;

TEST(ttl_store_gives_value_once) {
    TtlStore<int> store;
    store.put("a", 7);
    auto first = store.take("a");
    REQUIRE(first.has_value());
    CHECK_EQ(*first, 7);
    CHECK(!store.take("a").has_value());
    CHECK(!store.take("unknown").has_value());
}

TEST(ttl_store_expires) {
    TtlStore<int> store(seconds(60), 10);
    auto t = TtlStore<int>::Clock::now();
    store.put("a", 1, t);
    store.put("b", 2, t + seconds(30));
    CHECK(!store.take("a", t + seconds(60)).has_value());
    CHECK_EQ(store.size(), std::size_t{1}); // просроченная выметена, а не ждёт своего take
    CHECK(store.take("b", t + seconds(89)).has_value());
}

TEST(ttl_store_capacity_evicts_oldest) {
    TtlStore<int> store(seconds(60), 3);
    auto t = TtlStore<int>::Clock::now();
    for (int i = 0; i < 100; ++i) store.put(std::to_string(i), i, t);
    CHECK_EQ(store.size(), std::size_t{3});
    CHECK(!store.take("96", t).has_value());
    CHECK(store.take("97", t).has_value());
    CHECK(store.take("99", t).has_value());
}

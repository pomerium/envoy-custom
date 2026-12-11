#pragma once

#include "envoy/thread_local/thread_local_object.h"
#include "gtest/gtest-assertion-result.h"
#include "absl/synchronization/notification.h"
#include "source/extensions/filters/network/ssh/wire/messages.h"
#include "test/conformance/channel_filter_conformance_test_config.h"
#include <memory>
#include <vector>
#include <unordered_map>

namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec {
namespace test {

enum class MessageDirection {
  DownstreamToUpstream = 0,
  UpstreamToDownstream = 1,
};

using MessageWithDirection = std::pair<wire::Message, MessageDirection>;

enum class Reply : bool {};

struct ChannelTranscript {
  std::vector<MessageWithDirection> messages;

  struct facts {
    size_t messages_downstream_to_upstream{};
    size_t messages_upstream_to_downstream{};
    bytes all_data_upstream_to_downstream;
    bytes all_data_downstream_to_upstream;
    std::vector<std::pair<wire::ChannelRequestMsg&, std::optional<Reply>>> all_downstream_requests;
    std::vector<std::pair<wire::ChannelRequestMsg&, std::optional<Reply>>> all_upstream_requests;

    std::tuple<wire::ChannelRequestMsg*, std::optional<Reply>> findDownstreamRequest(std::string_view id) {
      for (auto& [req, reply] : all_downstream_requests) {
        if (req.request_type() == id) {
          return {&req, reply};
        }
      }
      return {nullptr, std::nullopt};
    }

    std::tuple<wire::ChannelRequestMsg*, std::optional<Reply>> findUpstreamRequest(std::string_view id) {
      for (auto& [req, reply] : all_upstream_requests) {
        if (req.request_type() == id) {
          return {&req, reply};
        }
      }
      return {nullptr, std::nullopt};
    }
  };

  absl::StatusOr<facts&> getFacts() {
    if (!facts_.has_value()) {
      auto f = computeFacts();
      if (!f.ok()) {
        return f.status();
      }
      facts_.emplace(std::move(f).value());
    }
    return *facts_;
  }

private:
  absl::StatusOr<facts> computeFacts() {
    facts out;
    Envoy::Buffer::OwnedImpl downstream_to_upstream_buf;
    Envoy::Buffer::OwnedImpl upstream_to_downstream_buf;
    std::deque<wire::ChannelRequestMsg*> pending_downstream_requests;
    std::deque<wire::ChannelRequestMsg*> pending_upstream_requests;

    for (auto& [msg, direction] : messages) {
      auto stat = msg.visit(
        [&](wire::ChannelRequestMsg& req) {
          if (req.want_reply) {
            if (direction == MessageDirection::DownstreamToUpstream) {
              pending_downstream_requests.push_back(&req);
            } else {
              pending_upstream_requests.push_back(&req);
            }
          } else {
            if (direction == MessageDirection::DownstreamToUpstream) {
              out.all_downstream_requests.emplace_back(req, std::nullopt);
            } else {
              out.all_upstream_requests.emplace_back(req, std::nullopt);
            }
          }
          return absl::OkStatus();
        },
        [&](wire::ChannelSuccessMsg&) {
          if (direction == MessageDirection::DownstreamToUpstream) {
            if (pending_upstream_requests.empty()) {
              return absl::InvalidArgumentError("protocol error: unexpected ChannelSuccessMsg from downstream");
            }
            out.all_upstream_requests.emplace_back(*pending_upstream_requests.front(), Reply(true));
            pending_upstream_requests.pop_front();
          } else {
            if (pending_downstream_requests.empty()) {
              return absl::InvalidArgumentError("protocol error: unexpected ChannelSuccessMsg from upstream");
            }
            out.all_downstream_requests.emplace_back(*pending_downstream_requests.front(), Reply(true));
            pending_downstream_requests.pop_front();
          }
          return absl::OkStatus();
        },
        [&](wire::ChannelFailureMsg&) {
          if (direction == MessageDirection::DownstreamToUpstream) {
            if (pending_upstream_requests.empty()) {
              return absl::InvalidArgumentError("protocol error: unexpected ChannelFailureMsg from downstream");
            }
            out.all_upstream_requests.emplace_back(*pending_upstream_requests.front(), Reply(false));
            pending_upstream_requests.pop_front();
          } else {
            if (pending_downstream_requests.empty()) {
              return absl::InvalidArgumentError("protocol error: unexpected ChannelFailureMsg from upstream");
            }
            out.all_downstream_requests.emplace_back(*pending_downstream_requests.front(), Reply(false));
            pending_downstream_requests.pop_front();
          }
          return absl::OkStatus();
        },
        [&](wire::ChannelDataMsg& data) {
          if (direction == MessageDirection::DownstreamToUpstream) {
            downstream_to_upstream_buf.add(data.data->data(), data.data->size());
          } else {
            upstream_to_downstream_buf.add(data.data->data(), data.data->size());
          }
          return absl::OkStatus();
        },
        [&](auto&) {
          return absl::OkStatus();
        });
      if (!stat.ok()) {
        return stat;
      }
    }

    out.all_data_downstream_to_upstream = wire::flushTo<bytes>(downstream_to_upstream_buf);
    out.all_data_upstream_to_downstream = wire::flushTo<bytes>(upstream_to_downstream_buf);
    for (auto* req : pending_upstream_requests) {
      out.all_upstream_requests.emplace_back(*req, std::nullopt);
    }
    for (auto* req : pending_downstream_requests) {
      out.all_downstream_requests.emplace_back(*req, std::nullopt);
    }
    return std::move(out);
  }

  std::optional<facts> facts_;
};

namespace detail {

struct RecorderThreadLocalData : public Envoy::ThreadLocal::ThreadLocalObject {
  struct ChannelData {
    ChannelData(uint32_t id) : channel_id(id) {}

    uint32_t channel_id;
    std::unordered_set<ChannelFilterType> active_filter_types;
    ChannelTranscript transcript;
  };

  struct StreamData {
    std::unordered_map<uint32_t, ChannelData> active;
    std::unordered_map<uint32_t, ChannelData> completed;
  };

  std::shared_ptr<absl::Notification> shutdownThreadLocal() {
    ASSERT_IS_NOT_MAIN_OR_TEST_THREAD();
    ASSERT(!shutdown);
    shutdown = true;

    bool hasActiveChannels{};
    for (auto&& [k, v] : streams) {
      if (!v.active.empty()) {
        hasActiveChannels = true;
        break;
      }
    }
    if (hasActiveChannels) {
      on_shutdown_complete = std::make_shared<absl::Notification>();
    } else {
      on_shutdown_complete = std::make_shared<absl::Notification>(true);
    }
    return on_shutdown_complete;
  }

  bool shutdown{};
  std::shared_ptr<absl::Notification> on_shutdown_complete;
  std::unordered_map<stream_id_t, StreamData> streams;
};
} // namespace detail

class TestChannelMessageRecorder : public ChannelFilterConformanceTestEventCallbacks,
                                   public Envoy::Logger::Loggable<Envoy::Logger::Id::testing> {
public:
  TestChannelMessageRecorder(Envoy::ThreadLocal::Instance& allocator) {
    tls_ = Envoy::ThreadLocal::TypedSlot<detail::RecorderThreadLocalData>::makeUnique(allocator);
    tls_->set([](Envoy::Event::Dispatcher&) -> std::shared_ptr<detail::RecorderThreadLocalData> {
      if (Thread::MainThread::isMainThread() || Thread::TestThread::isTestThread()) {
        return nullptr;
      }
      return std::make_shared<detail::RecorderThreadLocalData>();
    });
  }

  testing::AssertionResult onChannelFilterCreated(ChannelFilterCallbacks& filter_callbacks, ChannelFilterType filter_type) override {
    auto& data = (*tls_.get());
    if (data->shutdown) {
      return testing::AssertionResult(false) << "test bug: channel filter was created after recorder shutdown";
    }
    auto streamId = filter_callbacks.streamId();
    auto channelId = filter_callbacks.channelId();
    auto& channels = data->streams.try_emplace(streamId).first->second;
    auto [it, _] = channels.active.try_emplace(channelId, channelId);
    it->second.active_filter_types.insert(filter_type);
    return testing::AssertionResult(true);
  }

  testing::AssertionResult onChannelFilterDestroyed(ChannelFilterCallbacks& filter_callbacks, TestChannelFilter& test_filter) override {
    auto streamId = filter_callbacks.streamId();
    auto channelId = filter_callbacks.channelId();
    auto& data = (*tls_.get());
    auto& streams = data->streams.at(streamId);
    auto& channelData = streams.active.at(channelId);
    channelData.active_filter_types.erase(test_filter.filterType());
    if (channelData.active_filter_types.empty()) {
      streams.completed.insert(streams.active.extract(channelId));
      if (data->shutdown) {
        if (streams.active.empty()) { // last filter was destroyed
          data->on_shutdown_complete->Notify();
        }
      }
    }
    return testing::AssertionResult(true);
  }

  void onMessageForwarded(ChannelFilterCallbacks& filter_callbacks, TestChannelFilter& test_filter, const wire::Message& message) override {
    auto streamId = filter_callbacks.streamId();
    auto channelId = filter_callbacks.channelId();
    auto& data = (*tls_.get());
    auto direction = test_filter.filterType() == ChannelFilterType::ReadFilter
                       ? MessageDirection::DownstreamToUpstream
                       : MessageDirection::UpstreamToDownstream;
    data->streams.at(streamId).active.at(channelId).transcript.messages.push_back({message, direction});
  }

  using ResultData = std::unordered_map<stream_id_t, detail::RecorderThreadLocalData::StreamData>;

  absl::StatusOr<ResultData> shutdownRecorderAndWait(absl::Duration timeout) {
    ASSERT_IS_MAIN_OR_TEST_THREAD();
    // shared_ptrs here in case allThreadsShutdown times out
    auto allThreadsShutdown = std::make_shared<absl::Notification>();
    auto notificationsMu = std::make_shared<absl::Mutex>();
    auto notifications = std::make_shared<std::unordered_map<std::thread::id, std::shared_ptr<absl::Notification>>>();
    tls_->runOnAllThreads(
      [allThreadsShutdown, notificationsMu, notifications](Envoy::OptRef<detail::RecorderThreadLocalData> data) {
        if (!data.has_value()) {
          return;
        }
        notificationsMu->lock();
        (*notifications)[std::this_thread::get_id()] = data->shutdownThreadLocal();
        notificationsMu->unlock();
      },
      [allThreadsShutdown] {
        allThreadsShutdown->Notify();
      });
    auto deadline = absl::Now() + timeout;
    if (!allThreadsShutdown->WaitForNotificationWithDeadline(deadline)) {
      return absl::DeadlineExceededError("test bug: timed out waiting for recorders to start shutdown");
    }
    ENVOY_LOG(debug, "waiting for recorders on {} threads to shut down", notifications->size());
    for (auto& [threadId, notification] : *notifications) {
      auto start = absl::Now();
      if (!notification->WaitForNotificationWithDeadline(deadline)) {
        return absl::DeadlineExceededError(fmt::format("timed out waiting for thread {} to shut down", threadId));
      }
      ENVOY_LOG(debug, "recorder for thread {} shut down successfully after {}", threadId, absl::FormatDuration(absl::Now() - start));
    }

    auto resultsDone = std::make_shared<absl::Notification>();
    auto resultsMu = std::make_shared<absl::Mutex>();
    auto results = std::make_shared<ResultData>();
    tls_->runOnAllThreads(
      [resultsDone, resultsMu, results](Envoy::OptRef<detail::RecorderThreadLocalData> data) {
        if (!data.has_value()) {
          return;
        }
        resultsMu->lock();
        for (auto& [k, v] : data->streams) {
          (*results)[k] = std::move(v);
        }
        resultsMu->unlock();
      },
      [resultsDone] {
        resultsDone->Notify();
      });

    resultsDone->WaitForNotification();

    return {std::move(*results)};
  }

  Envoy::ThreadLocal::TypedSlotPtr<detail::RecorderThreadLocalData> tls_;
};

template <typename K, typename V>
class ThreadSafeResultRecorder : public std::enable_shared_from_this<ThreadSafeResultRecorder<K, V>> {
public:
  class InflightTaskHandle : public Envoy::NonCopyable {
    friend class ThreadSafeResultRecorder;

  public:
    ~InflightTaskHandle() {
      if (!recorded_) {
        auto ps = parent_.lock();
        if (ps == nullptr) {
          return;
        }
        absl::MutexLock lock(ps->mu_);
        ASSERT(ps->num_pending_ > 0);
        ps->num_pending_--;
      }
    }
    void recordResults(V&& v) {
      RELEASE_ASSERT(recorded_ == false, "recordResults called twice");
      recorded_ = true;
      auto ps = parent_.lock();
      if (ps == nullptr) {
        return;
      }
      absl::MutexLock lock(ps->mu_);
      ps->results_[key_] = std::move(v);
      ASSERT(ps->num_pending_ > 0);
      ps->num_pending_--;
    }

  private:
    InflightTaskHandle(K key, std::weak_ptr<ThreadSafeResultRecorder> parent)
        : key_(key),
          parent_(parent) {}
    const K key_;
    bool recorded_{};
    std::weak_ptr<ThreadSafeResultRecorder> parent_;
  };

  InflightTaskHandle start(K key) {
    ASSERT_IS_NOT_MAIN_OR_TEST_THREAD();
    absl::MutexLock lock(mu_);
    num_pending_++;
    results_[key] = std::nullopt;
    return InflightTaskHandle(key, this->weak_from_this());
  }

  bool wait(absl::Duration timeout, std::map<K, std::optional<V>>& out) {
    ASSERT_IS_MAIN_OR_TEST_THREAD();
    absl::Condition cond(+[](size_t* in) { return *in == 0; }, &num_pending_);
    auto ok = mu_.LockWhenWithTimeout(cond, timeout);
    if (ok) {
      out.clear();
      std::swap(out, results_);
    }
    mu_.unlock();
    return ok;
  }

private:
  absl::Mutex mu_;
  size_t num_pending_ ABSL_GUARDED_BY(mu_){0};
  std::map<K, std::optional<V>> results_ ABSL_GUARDED_BY(mu_);
};

template <typename K, typename V>
using ThreadSafeResultRecorderSharedPtr = std::shared_ptr<ThreadSafeResultRecorder<K, V>>;

} // namespace test
} // namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec
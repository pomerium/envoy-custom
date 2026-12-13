#pragma once

#include "source/extensions/filters/network/ssh/channel.h"
#include "source/extensions/filters/network/ssh/channel_filter.h"
#include "source/extensions/filters/network/ssh/id_manager.h"
#include "source/extensions/filters/network/ssh/stream_tracker.h"
#include "source/extensions/filters/network/ssh/wire/common.h"
#include "source/extensions/filters/network/ssh/wire/messages.h"
#include "source/extensions/filters/network/ssh/service.h"
#include "source/extensions/filters/network/ssh/transport.h"
#include "source/common/common/linked_object.h"

namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec {

using Envoy::Event::Dispatcher;
using pomerium::extensions::ssh::ConnectionServiceOptions;

class ConnectionService : public virtual Service,
                          public virtual StreamCallbacks,
                          public Logger::Loggable<Logger::Id::filter> {
public:
  std::string name() override { return "ssh-connection"; };
  ConnectionService(const ConnectionServiceOptions& options, TransportCallbacks& callbacks, Peer direction);

  // Channel Lifetime:
  // Creating channels and sending/receiving channel messages must only happen via ConnectionService
  // so that channel lifetimes can be managed properly. A Channel object is fully owned by the
  // ConnectionService and should not be stored or referenced elsewhere after it is passed to
  // startChannel().
  //
  // Handling ChannelOpen and ChannelClose messages:
  // How/when the ChannelOpen is sent is left as an implementation detail specific to each Channel
  // type. ChannelOpen messages are not sent automatically by the ConnectionService (but may be
  // sent automatically as part of the implementation of a specific Channel).
  // Likewise, sending a ChannelClose message is the responsibility of each Channel implementation,
  // and is not handled automatically. However, *receiving* a ChannelClose message will trigger
  // the channel to be destroyed immediately after the call to Channel::readMessage() returns.
  // Therefore, it is crucial that all Channel implementations properly handle receiving a
  // ChannelClose message by replying with their own ChannelClose message on the channel if they
  // have not done so already (i.e. if the ChannelClose was received as an expected response to
  // one sent previously).
  absl::Status startChannel(std::unique_ptr<Channel> channel, StartChannelOpts opts = {}) final;
  absl::Status handleMessage(wire::Message&& ssh_msg) override;
  absl::Status maybeStartNonOwningPassthroughChannel(uint32_t internal_id);
  void registerMessageHandlers(SshMessageDispatcher& dispatcher) override;

  void shutdown(absl::Status err);

  class ChannelCallbacksImpl;

  class ChannelFilterCallbacksImpl final : public ChannelFilterCallbacks,
                                           public LinkedObject<ChannelFilterCallbacksImpl> {
  public:
    ChannelFilterCallbacksImpl(ChannelFilter& filter, const std::string& filter_type, ChannelCallbacksImpl& parent)
        : filter_(&filter),
          filter_type_(filter_type),
          parent_(&parent) {}

    uint32_t channelId() const override { return parent_->channelId(); }
    std::optional<std::string_view> channelType() const override { return parent_->channelType(); }
    Stats::Scope& scope() const override { return parent_->scope(); }

    bool interruptChannel(absl::Status err) override {
      ASSERT(connectionDispatcher().isThreadSafe());
      ENVOY_LOG(debug, "ssh: stream {}: interrupt requested for channel {} by channel filter '{}'",
                streamId(), channelId(), filter_type_);
      if (!parent_->channel_id_mgr_.isPreemptable(channelId(), parent_->local_peer_)) {
        ENVOY_LOG(debug, "not interrupting channel: the channel is not eligible for preemption");
        return false;
      }
      parent_->preempt(err);
      return true;
    }
    stream_id_t streamId() const override { return parent_->streamId(); }
    const AuthInfo& authInfo() const override { return parent_->authInfo(); }
    Envoy::Event::Dispatcher& connectionDispatcher() const override { return parent_->connectionDispatcher(); }
    ReadDisableHandlePtr connectionReadDisable() override { return parent_->connectionReadDisable(filter_); }
    void disableFilter() override {
      parent_->disableChannelFilter(*filter_);
      parent_ = nullptr;
    }

    std::string_view filterType() const { return filter_type_; }

  private:
    ChannelFilter* filter_;
    const std::string filter_type_;
    ChannelCallbacksImpl* parent_;
  };

  class ChannelCallbacksImpl final : public ChannelCallbacks,
                                     public LinkedObject<ChannelCallbacksImpl> {
  public:
    ChannelCallbacksImpl(ConnectionService& parent, uint32_t channel_id, Peer local_peer);
    void sendMessageLocal(wire::Message&& msg) override;
    absl::Status sendMessageRemote(wire::Message&& msg) override;
    uint32_t channelId() const override { return channel_id_; }
    std::optional<std::string_view> channelType() const override { return channel_type_; }
    Stats::Scope& scope() const override { return *scope_; }
    void setStatsProvider(ChannelStatsProvider& stats_provider) override { stats_provider_ = stats_provider; }
    Envoy::OptRef<ChannelStatsProvider> statsProvider() const { return stats_provider_; }
    void terminate(absl::Status err) override {
      parent_.transport_.terminate(err);
    }
    void appendChannelFilter(ChannelFilterPtr filter) {
      Envoy::LinkedList::moveIntoListBack(std::move(filter), filters_);
    }
    void disableChannelFilter(ChannelFilter& filter) {
      read_disable_cancel_callbacks_->runCallbacks(&filter);
      filter.moveBetweenLists(filters_, disabled_filters_);
    }

    stream_id_t streamId() const { return parent_.transport_.streamId(); }
    const AuthInfo& authInfo() const { return parent_.transport_.authInfo(); }
    Envoy::Event::Dispatcher& connectionDispatcher() const { return *parent_.transport_.connectionDispatcher(); }

    [[nodiscard]]
    Envoy::Common::CallbackHandlePtr addInterruptCallback(std::function<void(absl::Status, TransportCallbacks& transport)> cb) override;

    void runInterruptCallbacks(absl::Status err) override {
      interrupt_callbacks_->runCallbacks(err, parent_.transport_);
      // Reset the interrupt callback manager. This will deactivate all existing handles such that
      // deleting them becomes a no-op.
      interrupt_callbacks_ = std::make_unique<Envoy::Common::CallbackManager<void, absl::Status, TransportCallbacks&>>();
    }

    ChannelFilterCallbacks& createFilterCallbacks(ChannelFilter& filter, const std::string& filter_type) override {
      auto fc = std::make_unique<ChannelFilterCallbacksImpl>(filter, filter_type, *this);
      Envoy::LinkedList::moveIntoList(std::move(fc), filter_callbacks_);
      return *filter_callbacks_.front();
    }

    ReadDisableHandlePtr connectionReadDisable(ChannelFilter* by_filter = nullptr);

    void onServerDraining();

    ChannelIDManager& channelIDManagerForTest() { return channel_id_mgr_; }

  private:
    friend class ConnectionService;
    friend class ChannelFilterCallbacksImpl;

    // Initiates a channel close from Envoy, bypassing the normal channel close sequence. This will
    // propagate to both peers and close the channel as normal.
    //
    // Warning: Before calling this function, ensure ChannelIDManager::isPreemptable() returns true
    // given the channel ID and local peer.
    //
    //
    // When preempting a channel, the following sequence of events occurs:
    //  1. The channel is marked as preempted (see ChannelIDManager::preempt)
    //  2. If any interrupt callbacks have been added, they are invoked.
    //  3. Envoy sends a ChannelClose message to the local peer.
    //  4. The local peer replies with its own ChannelClose message.
    //  5. The local Channel receives the close message, and sends a ChannelClose message of its own
    //     to the remote peer (if one exists).
    //  6. The local Channel is destroyed, and invokes ChannelCallbacks::cleanup(), releasing the
    //     channel ID for the local peer.
    //  7. The remote peer receives the ChannelClose message (sent in step 5) and replies with a
    //     ChannelClose message of its own.
    //  8. The remote channel processes the ChannelClose message, and sends one to its peer
    //     (the local peer from our perspective).
    //     Note: at this point, the local channel thinks it has already received a ChannelClose
    //     from its remote peer, so the real local client will have actually closed that channel
    //     and we can't send anything to it.
    //  9. The remote peer transport requests the ChannelIDManager to process its outgoing
    //     ChannelClose message (sent in step 8), and the ChannelIDManager returns a flag indicating
    //     the message should be dropped. The message is dropped.
    // 10. The remote peer's Channel is destroyed, and its channel ID is released. Both sides are
    //     now released, so the internal channel is freed.
    //
    // Preempting a channel will send a ChannelClose message to the *local* peer, regardless
    // of which side created the channel. Therefore, the local peer's channel must be in a state
    // where it is able to accept a ChannelClose, otherwise this is a protocol error. Whether or not
    // we can know the channel is in such a state depends on which peer originally opened the
    // channel:
    //
    // If the local peer sent the channel open request:
    //   This Channel instance would have received and forwarded a ChannelOpen message. If the
    //   remote peer replies with a ChannelOpenConfirmation message, this Channel instance would
    //   NOT have observed it. The channel is only open once the local peer receives the
    //   ChannelOpenConfirmation, but determining if this has occurred is not possible from this
    //   side.
    //
    // If the remote peer sent the channel open request:
    //   This Channel instance would NOT have observed the ChannelOpen message. If the local peer
    //   replies with a ChannelOpenConfirmation message, this Channel instance would have observed
    //   it and would be able to determine that the channel is open. However, there is still a
    //   possible race if the remote peer decides to send a ChannelClose request for another reason
    //   after the interrupt and before the local peer has a chance to reply with its own
    //   ChannelClose. If that happens, then the local peer would receive two ChannelClose messages
    //   for the same channel the second of which would be a protocol error.
    //
    // In general, therefore, it is not reliable for a single half of the transport to determine
    // whether it can initiate a channel close internally without causing a protocol error. Instead,
    // this state is tracked by the ChannelIDManager, which is shared between both sides of the
    // transport. When one side of the transport calls ChannelIDManager::preempt() on an eligible
    // ID (see ChannelIDManager::isPreemptable), it changes the channel's state to 'Preempted'.
    // Then, further calls to ChannelIDManager::processOutgoingChannelMsg can return a flag
    // indicating that the message about to be sent should instead be dropped.
    //
    // Note: In the shutdown() case, all local channels are closed at the same time. This usually
    // results in the local client sending a DisconnectMsg after the last channel is closed. When
    // that happens, the upstream is reset immediately and the sequence above skips over steps
    // 7-9, and step 10 happens when the filter chain is destroyed, while parent_.channel_callbacks_
    // is being deleted.
    void preempt(absl::Status err);

    void cleanup() override;
    absl::Status flushRemoteMsgQueue();
    absl::Status sendMessageRemoteDirect(wire::Message&& msg);

    bool didForwardChannelOpen() { return did_forward_channel_open_; }
    bool preempted() { return preempted_; }
    bool pendingDelete() { return pending_delete_; }

    ConnectionService& parent_;
    ChannelIDManager& channel_id_mgr_;
    const uint32_t channel_id_;
    uint32_t read_disable_count_{0};
    std::optional<std::string> channel_type_;
    const Peer local_peer_;
    const Peer remote_peer_;
    bool did_forward_channel_open_{false};
    bool preempted_{false};
    bool server_draining_{false};
    bool flush_queue_error_{false};
    bool pending_delete_{false};
    Stats::ScopeSharedPtr scope_;
    Envoy::Event::TimerPtr close_timer_;
    Envoy::OptRef<ChannelStatsProvider> stats_provider_;
    std::unique_ptr<Envoy::Common::CallbackManager<void, ChannelFilter*>> read_disable_cancel_callbacks_;
    std::unique_ptr<Envoy::Common::CallbackManager<void, absl::Status, TransportCallbacks&>> interrupt_callbacks_;

    // Order is very important here, filters_ must be destroyed before queued_remote_msgs_
    // (see comment in onReadDisableHandleDestroyed()), and the channel id must be released after
    // the remote message queue is flushed, which would occur during destruction of filters_.
    const Envoy::Cleanup channel_id_release_;
    std::deque<wire::Message> queued_remote_msgs_;
    const Envoy::Cleanup post_filter_cleanup_checks_;
    std::list<std::unique_ptr<ChannelFilterCallbacksImpl>> filter_callbacks_;
    std::list<ChannelFilterPtr> filters_;
    std::list<ChannelFilterPtr> disabled_filters_;
  };

protected:
  ConnectionServiceOptions options_;
  TransportCallbacks& transport_;

  const Peer local_peer_;
  const Peer remote_peer_;
  Envoy::OptRef<MessageDispatcher<wire::Message>> msg_dispatcher_;

  // field order is important: callbacks must not be destroyed before the channels are
  std::list<std::unique_ptr<ChannelCallbacksImpl>> channel_callbacks_;
  absl::flat_hash_map<uint32_t, std::unique_ptr<Channel>> channels_;
  Envoy::Common::CallbackHandlePtr drain_callback_;
};

class HijackedChannelCallbacks {
public:
  virtual ~HijackedChannelCallbacks() = default;
  virtual void initHandoff(pomerium::extensions::ssh::SSHChannelControlAction_HandOffUpstream*) PURE;
  virtual pomerium::extensions::ssh::InternalCLIModeHint modeHint() const PURE;
};

class DownstreamConnectionService final : public ConnectionService,
                                          public StreamMgmtServerMessageHandler,
                                          public ChannelEventCallbacks {
  friend class OpenHijackedChannelMiddleware;

public:
  DownstreamConnectionService(const ConnectionServiceOptions& options,
                              TransportCallbacks& callbacks,
                              std::shared_ptr<StreamTracker> stream_tracker);

  void onStreamBegin(Network::Connection& connection);
  void onStreamEnd();
  void enableChannelHijack(HijackedChannelCallbacks& hijack_callbacks,
                           const pomerium::extensions::ssh::InternalTarget& config,
                           Envoy::Grpc::RawAsyncClientSharedPtr grpc_client);
  void disableChannelHijack();

  void sendChannelEvent(const pomerium::extensions::ssh::ChannelEvent& ev) override;

  using ConnectionService::handleMessage;
  using ConnectionService::registerMessageHandlers;

  void registerMessageHandlers(StreamMgmtServerMessageDispatcher& dispatcher) override;
  absl::Status handleMessage(Grpc::ResponsePtr<ServerMessage>&& message) override;

  Envoy::Common::CallbackHandlePtr onServerDraining(std::chrono::milliseconds delay,
                                                    Envoy::Event::Dispatcher& dispatcher,
                                                    std::function<void()> complete_cb) override;

private:
  void onStatsTimerFired();

  DownstreamTransportCallbacks& transport_;

  std::shared_ptr<StreamTracker> stream_tracker_;
  std::unique_ptr<StreamHandle> stream_handle_;
  std::unique_ptr<SshMessageMiddleware> open_hijacked_channel_middleware_;
  Envoy::Event::TimerPtr stats_timer_;
};

class UpstreamConnectionService final : public ConnectionService,
                                        public UpstreamService {
public:
  UpstreamConnectionService(const ConnectionServiceOptions& options,
                            UpstreamTransportCallbacks& callbacks,
                            std::shared_ptr<StreamTracker> stream_tracker)
      : ConnectionService(options, callbacks, Peer::Upstream),
        stream_tracker_(stream_tracker) {}
  absl::Status requestService() override;
  absl::Status onServiceAccepted() override;

  void onStreamBegin(Network::Connection& connection) {
    stream_handle_ = stream_tracker_->setUpstream(transport_.streamId(), connection, *this);
  }
  void onStreamEnd() {
    stream_handle_.reset();
  }

  Envoy::Common::CallbackHandlePtr onServerDraining(std::chrono::milliseconds delay,
                                                    Envoy::Event::Dispatcher& dispatcher,
                                                    std::function<void()> complete_cb) override;

private:
  std::shared_ptr<StreamTracker> stream_tracker_;
  std::unique_ptr<StreamHandle> stream_handle_;
};

} // namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec
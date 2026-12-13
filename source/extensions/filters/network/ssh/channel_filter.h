#pragma once

#include "source/extensions/filters/network/ssh/channel.h"
#include "source/extensions/filters/network/ssh/filter_state_objects.h"
#include "source/extensions/filters/network/ssh/wire/messages.h"
#include "source/common/common/linked_object.h"
#pragma clang unsafe_buffer_usage begin
#include "envoy/event/dispatcher.h"
#pragma clang unsafe_buffer_usage end

namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec {

class ChannelFilter : public Envoy::LinkedObject<ChannelFilter> {
public:
  virtual ~ChannelFilter() = default;
  std::string_view filterType() const { return filter_type_; }

  // Called just before a message is about to be forwarded to the peer.
  // Errors returned from this function will tear down the entire connection. The interruptChannel
  // API should be used when only this channel should be closed.
  virtual absl::Status onMessageForward(const wire::Message& msg) PURE;

private:
  friend class ChannelFilterManager;
  virtual void setCallbacks(ChannelFilterCallbacks& callbacks) PURE;
  void setFilterType(const std::string& filter_type) {
    filter_type_ = filter_type;
  }

  std::string filter_type_;
};

class ReadDisableHandle {
public:
  virtual ~ReadDisableHandle() PURE;
};
inline ReadDisableHandle::~ReadDisableHandle() {}

using ReadDisableHandlePtr = std::unique_ptr<ReadDisableHandle>;

class ChannelFilterCallbacks : public ChannelReadOnlyCallbacks {
public:
  virtual ~ChannelFilterCallbacks() = default;
  // Initiate a channel close sequence which will close the channel for all peers. All previously
  // registered interrupt callbacks (ChannelCallbacks::addInterruptCallback) will be invoked. The
  // provided error is passed to these callbacks.
  // Returns true if the connection was successfully interrupted, otherwise false. Some channel
  // states are not interruptable, for example if the channel is already in the process of being
  // closed.
  // This does not necessarily terminate the connection, but the downstream client may disconnect
  // if this was the last open channel. See ConnectionService::preempt for more details.
  //
  // If the channel is open, all ReadDisableHandle instances obtained from connectionReadDisable()
  // will be canceled when this function is called.
  virtual bool interruptChannel(absl::Status err) PURE;

  // Returns this channel's stream ID.
  virtual stream_id_t streamId() const PURE;

  // Returns this connection's auth info.
  virtual const AuthInfo& authInfo() const PURE;

  // Returns this connection's dispatcher. The dispatcher may be obtained from either the upstream
  // or downstream connection depending on the direction of this channel, but both dispatchers
  // will be for the same thread.
  virtual Envoy::Event::Dispatcher& connectionDispatcher() const PURE;

  // Temporarily disable reads for the connection until the returned handle is destroyed. This can
  // be used to apply backpressure if the filter can't keep up, to avoid blocking the worker thread.
  // It is strongly recommended to accompany this with a separate timer to avoid keeping the
  // connection disabled for too long.
  //
  // If this is called from within onMessageForward(), the message that is currently being handled
  // will not be forwarded until reads are re-enabled. The message will not be passed to
  // onMessageForward() a second time.
  //
  // TODO: this is a bit of a hack. The proper way to support this would be to suppress channel
  // window updates (the way it is handled for reverse tunnels) and use an internal buffer to allow
  // other channels to receive messages, but we currently don't manage flow control ourselves for
  // normal channels.
  [[nodiscard]]
  virtual ReadDisableHandlePtr connectionReadDisable() PURE;

  // Can be called by the channel filter to disable itself permanently. The filter will no longer
  // receive any callbacks. Any active ReadDisableHandles created by the calling filter will be
  // canceled.
  // The channel filter may not be destroyed immediately. It is guaranteed that the filter will not
  // outlive the channel, but do not rely on the filter being destroyed in a timely manner.
  // Calling any other methods in ChannelFilterCallbacks after this method is called is undefined
  // behavior.
  virtual void disableFilter() PURE;
};

using ChannelFilterPtr = std::unique_ptr<ChannelFilter>;

} // namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec

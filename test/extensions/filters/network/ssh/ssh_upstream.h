#pragma once

#include "envoy/network/filter.h"
#include "source/extensions/filters/network/ssh/channel_filter_config.h"
#include "source/extensions/filters/network/ssh/service_connection.h"
#include "source/extensions/filters/network/ssh/service_userauth.h"
#include "source/extensions/filters/network/ssh/transport_base.h"
#include "source/extensions/filters/network/ssh/message_handler.h"
#include "source/extensions/filters/network/ssh/wire/messages.h"
#include "test/extensions/filters/network/ssh/ssh_integration_common.h"

namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec {

class SshFakeUpstreamHandlerCodecCallbacks {
public:
  virtual ~SshFakeUpstreamHandlerCodecCallbacks() = default;
  virtual void onDecodingFailure(absl::string_view reason = {}) PURE;
  virtual void writeToConnection(Buffer::Instance& buffer) PURE;
  virtual Envoy::OptRef<Envoy::Network::Connection> connection() PURE;
};

class SshFakeUpstreamHandlerCodec {
public:
  virtual ~SshFakeUpstreamHandlerCodec() = default;
  virtual void setCodecCallbacks(SshFakeUpstreamHandlerCodecCallbacks&) PURE;
  virtual void decode(Envoy::Buffer::Instance& buffer, bool end_stream) PURE;
};

template <>
struct codec_traits<SshFakeUpstreamHandlerCodec> {
  using callbacks_type = SshFakeUpstreamHandlerCodecCallbacks;
  static constexpr DirectionTags direction_read = clientKeys;
  static constexpr DirectionTags direction_write = serverKeys;
  static constexpr auto kex_mode = KexMode::Server;
  static constexpr std::string_view name = "server";
  static constexpr auto version_exchange_mode = VersionExchangeMode::Server;
};

class FakeUpstreamChannel : public Channel,
                            public Envoy::Logger::Loggable<Envoy::Logger::Id::filter> {
public:
  FakeUpstreamChannel(uint32_t channel_id,                  // for logs and passing to on_channel_created
                      Envoy::Event::Dispatcher& dispatcher, // for passing to on_channel_created
                      ChannelMsgHandlerFunc msg_handler,
                      std::shared_ptr<SshFakeUpstreamHandlerOpts> handler_opts);
  ~FakeUpstreamChannel();

  void setChannelCallbacks(ChannelCallbacks& callbacks) override;
  absl::Status readChannelOpen(wire::ChannelOpenMsg&& msg) override;
  absl::Status readMessage(wire::ChannelMessage&& msg) override;

  uint32_t channel_id_;
  Envoy::Event::Dispatcher& dispatcher_;
  ChannelMsgHandlerFunc msg_handler_;
  std::shared_ptr<SshFakeUpstreamHandlerOpts> handler_opts_;
  absl::AnyInvocable<void()> on_channel_destroyed_;
};

class SshFakeUpstreamHandler : public SecretsProviderImpl,
                               public FakeUpstreamHandlerCallbacks,
                               public FakeSshUpstreamHandlerApi,
                               public Envoy::Network::ConnectionCallbacks,
                               public Envoy::Event::DispatcherThreadDeletable,
                               public TransportBase<SshFakeUpstreamHandlerCodec> {
public:
  SshFakeUpstreamHandler(Server::Configuration::ServerFactoryContext& context,
                         std::shared_ptr<pomerium::extensions::ssh::CodecConfig> config,
                         std::shared_ptr<SshFakeUpstreamHandlerOpts> opts);

  ~SshFakeUpstreamHandler();
  class CodecCallbacks : public SshFakeUpstreamHandlerCodecCallbacks {
  public:
    explicit CodecCallbacks(Network::Connection& connection);
    void onDecodingFailure(absl::string_view reason = {}) override;
    void writeToConnection(Buffer::Instance& buffer) override;
    Envoy::OptRef<Envoy::Network::Connection> connection() override;

    Network::Connection& connection_;
  };

  class ReadFilter : public Envoy::Network::ReadFilter,
                     public std::enable_shared_from_this<ReadFilter> {
  public:
    ReadFilter(SshFakeUpstreamHandler& parent)
        : parent_(parent) {}
    // Envoy::Network::ReadFilter
    Network::FilterStatus onData(Buffer::Instance& data, bool end_stream) override;
    Network::FilterStatus onNewConnection() override;
    void initializeReadFilterCallbacks(Envoy::Network::ReadFilterCallbacks& callbacks) override;

  private:
    Envoy::Network::ReadFilterCallbacks* read_filter_callbacks_{nullptr};
    SshFakeUpstreamHandler& parent_;
  };

  void onNewConnection(Network::Connection& connection) override;
  void onEvent(Envoy::Network::ConnectionEvent event) override;

  void onAboveWriteBufferHighWatermark() override {}
  void onBelowWriteBufferLowWatermark() override {}

  void requestChannelOpen() override;
  void closeConnection(Network::ConnectionCloseType type) override;

protected:
  class FakeUpstreamConnectionService : public ConnectionService {
  public:
    FakeUpstreamConnectionService(SshFakeUpstreamHandler& parent);
    absl::Status handleMessage(wire::Message&& msg) override;
    Envoy::Common::CallbackHandlePtr onServerDraining(std::chrono::milliseconds,
                                                      Envoy::Event::Dispatcher& dispatcher,
                                                      std::function<void()> complete_cb) override;

    void requestChannelOpen();

  private:
    SshFakeUpstreamHandler& parent_;
  };

  class FakeUpstreamUserAuthService : public UserAuthService {
  public:
    FakeUpstreamUserAuthService(SshFakeUpstreamHandler& parent);
    void registerMessageHandlers(SshMessageDispatcher& dispatcher);
    absl::Status handleMessage(wire::Message&& msg);

  private:
    SshFakeUpstreamHandler& parent_;
  };

  Envoy::OptRef<Envoy::Event::Dispatcher> connectionDispatcher() const override {
    ASSERT(dispatcher_.has_value());
    return dispatcher_;
  }

  // TransportBase
  void forward(wire::Message&&, FrameTags = EffectiveCommon) override {
    PANIC("unused");
  }
  AuthInfo& authInfo() override {
    PANIC("unused");
  }

  ChannelIDManager& channelIdManager() override {
    return channel_id_manager_;
  }

  ChannelFilterManager& channelFilterManager() override {
    return channel_filter_manager_;
  }

  stream_id_t streamId() const override {
    return 42; // unused, except in logs
  }

  void registerMessageHandlers(MessageDispatcher<wire::Message>& dispatcher) override;
  absl::Status handleMessage(wire::Message&& msg) override;

private:
  // order is important here
  std::shared_ptr<pomerium::extensions::ssh::CodecConfig> config_;
  ChannelIDManager channel_id_manager_{10};
  ChannelFilterManager channel_filter_manager_{ChannelFilterManager::unused_in_this_test{}};
  MessageDispatcher<wire::Message>* msg_dispatcher_{};
  Envoy::Event::SchedulableCallbackPtr close_callback_;
  Network::ConnectionCloseType connection_close_type_{};
  std::shared_ptr<SshFakeUpstreamHandlerOpts> opts_;
  std::unique_ptr<CodecCallbacks> codec_callbacks_;
  std::shared_ptr<ReadFilter> read_filter_;
  Envoy::OptRef<Network::Connection> connection_;
  Envoy::OptRef<Envoy::Event::Dispatcher> dispatcher_;
  std::unique_ptr<FakeUpstreamUserAuthService> user_auth_service_;
  std::unique_ptr<FakeUpstreamConnectionService> connection_service_;
};

// Handles a single grpc connection to a fake upstream
class GrpcFakeUpstreamHandler : public FakeUpstreamHandlerCallbacks,
                                public FakeUpstreamHandlerApi,
                                public Envoy::Network::ConnectionCallbacks,
                                public Envoy::Http::ServerConnectionCallbacks,
                                public Envoy::Event::DispatcherThreadDeletable {
public:
  GrpcFakeUpstreamHandler(Server::Configuration::ServerFactoryContext& context,
                          std::shared_ptr<UntypedGrpcFakeUpstreamHandlerOpts> opts,
                          FakeUpstreamShim& fake_upstream);
  ~GrpcFakeUpstreamHandler();

  void closeConnection(Network::ConnectionCloseType type) override;
  void onNewConnection(Network::Connection& connection) override;

  void onEvent(Envoy::Network::ConnectionEvent event) override;
  void onAboveWriteBufferHighWatermark() override {}
  void onBelowWriteBufferLowWatermark() override {}

  // ServerConnectionCallbacks
  Http::RequestDecoder& newStream(Http::ResponseEncoder& response_encoder, bool is_internally_created = false) override;

  void onGoAway(Http::GoAwayErrorCode error_code) override {
    (void)error_code;
  }

  class ReadFilter : public Envoy::Network::ReadFilter,
                     public Envoy::Logger::Loggable<Envoy::Logger::Id::filter>,
                     public std::enable_shared_from_this<ReadFilter> {
  public:
    ReadFilter(GrpcFakeUpstreamHandler& parent)
        : parent_(parent) {}
    // Envoy::Network::ReadFilter
    Network::FilterStatus onData(Buffer::Instance& data, bool end_stream) override;
    Network::FilterStatus onNewConnection() override;
    void initializeReadFilterCallbacks(Envoy::Network::ReadFilterCallbacks& callbacks) override;

  private:
    Envoy::Network::ReadFilterCallbacks* read_filter_callbacks_{nullptr};
    GrpcFakeUpstreamHandler& parent_;
  };

private:
  Server::Configuration::ServerFactoryContext& context_;
  std::shared_ptr<UntypedGrpcFakeUpstreamHandlerOpts> opts_;
  FakeUpstreamShim& fake_upstream_;
  Envoy::Event::SchedulableCallbackPtr close_callback_;
  Network::ConnectionCloseType connection_close_type_{};
  Envoy::Random::RandomGeneratorImpl random_;
  std::shared_ptr<ReadFilter> read_filter_;
  Envoy::OptRef<Network::Connection> connection_;
  Envoy::OptRef<Envoy::Event::Dispatcher> dispatcher_;
  Envoy::Http::ServerConnectionPtr codec_;
  std::list<std::unique_ptr<UntypedFakeGrpcStream>> streams_;
};

} // namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec
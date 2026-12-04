#include "source/extensions/filters/network/ssh/filter_state_objects.h"
#include "source/extensions/filters/network/ssh/id_manager.h"
#include "source/extensions/filters/network/ssh/openssh.h"
#include "source/extensions/filters/network/ssh/server_transport.h"
#include "source/extensions/filters/network/ssh/transport_base.h"
#include "source/extensions/filters/network/ssh/wire/common.h"
#include "source/extensions/filters/network/ssh/wire/messages.h"
#include "test/extensions/filters/network/generic_proxy/mocks/codec.h"
#include "test/extensions/filters/network/ssh/test_env_util.h"
#include "test/extensions/filters/network/ssh/wire/test_field_reflect.h" // IWYU pragma: keep
#include "test/extensions/filters/network/ssh/test_mocks.h"              // IWYU pragma: keep
#include "test/extensions/filters/network/ssh/test_util.h"
#include "test/mocks/network/connection.h"
#include "test/mocks/grpc/mocks.h"
#include "test/mocks/server/server_factory_context.h"
#include "test/test_common/proto_equal.h"
#include "test/test_common/test_common.h"
#include "test/test_common/registry.h"
#include "source/extensions/filters/network/ssh/service_connection.h" // IWYU pragma: keep
#include "source/extensions/filters/network/ssh/service_userauth.h"   // IWYU pragma: keep
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include <algorithm>
#include <chrono>
#include <cstdlib>

extern "C" {
#include "openssh/ssh2.h"
}

namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec {
namespace test {

using namespace pomerium::extensions::ssh;

// NOLINTBEGIN(readability-identifier-naming)
class ServerTransportTest : public testing::Test {
public:
  ServerTransportTest()
      : server_config_(newConfig()),
        client_host_key_(*openssh::SSHKey::generate(KEY_ED25519, 256)),
        secrets_provider_(*server_config_),
        transport_([this] {
          ON_CALL(server_factory_context_.drain_manager_, addOnDrainCloseCb)
            .WillByDefault([this](Network::DrainDirection, Network::DrainDecision::DrainCloseCb cb) {
              return drain_close_callbacks_.add(std::move(cb));
            });
          ON_CALL(server_factory_context_.drain_manager_, startDrainSequence)
            .WillByDefault([this](Network::DrainDirection, std::function<void()> completion) {
              ASSERT_OK(drain_close_callbacks_.runCallbacks(std::chrono::milliseconds{}));
              completion();
            });
          return SshServerTransport(
            server_factory_context_,
            server_config_,
            [this] {
              auto client = std::make_shared<testing::NiceMock<Grpc::MockAsyncClient>>();
              ON_CALL(*client, startRaw("pomerium.extensions.ssh.StreamManagement", "ManageStream", _, _))
                .WillByDefault(Invoke([this](absl::string_view, absl::string_view,
                                             Envoy::Grpc::RawAsyncStreamCallbacks& callbacks,
                                             const Http::AsyncClient::StreamOptions&) {
                  // dynamic cast the reference, not the pointer, so that failures throw an exception instead
                  // of returning nullptr
                  ASSERT(manage_stream_callbacks_ == nullptr);
                  manage_stream_callbacks_ = &dynamic_cast<Envoy::Grpc::AsyncStreamCallbacks<ServerMessage>&>(callbacks);
                  return &manage_stream_stream_;
                }));
              ON_CALL(*client, startRaw("pomerium.extensions.ssh.StreamManagement", "ServeChannel", _, _))
                .WillByDefault(Invoke([this](absl::string_view, absl::string_view,
                                             Envoy::Grpc::RawAsyncStreamCallbacks& callbacks,
                                             const Http::AsyncClient::StreamOptions&) {
                  serve_channel_callbacks_.push_back(&dynamic_cast<Envoy::Grpc::AsyncStreamCallbacks<ChannelMessage>&>(callbacks));
                  return &serve_channel_stream_;
                }));

              return client;
            },
            StreamTracker::fromContext(server_factory_context_),
            secrets_provider_);
        }()) {}

  const wire::KexInitMsg kex_init_ = {
    .cookie = {{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}},
    .kex_algorithms = {{"curve25519-sha256"s, "ext-info-c"s, "kex-strict-c-v00@openssh.com"s}},
    .server_host_key_algorithms = {{"ssh-ed25519"s}},
    .encryption_algorithms_client_to_server = {{"chacha20-poly1305@openssh.com"s}},
    .encryption_algorithms_server_to_client = {{"chacha20-poly1305@openssh.com"s}},
    .compression_algorithms_client_to_server = {{"none"s}},
    .compression_algorithms_server_to_client = {{"none"s}},
  };
  const Algorithms kex_algs_ = {
    .kex = "curve25519-sha256"s,
    .host_key = "ssh-ed25519"s,
    .client_to_server = {
      .cipher = "chacha20-poly1305@openssh.com"s,
      .compression = "none"s,
    },
    .server_to_client = {
      .cipher = "chacha20-poly1305@openssh.com"s,
      .compression = "none"s,
    },
  };

  void SetUp() {
    transport_.setCodecCallbacks(server_codec_callbacks_);
    ON_CALL(server_codec_callbacks_, writeToConnection(_))
      .WillByDefault([this](Envoy::Buffer::Instance& buffer) {
        output_buffer_.move(buffer);
      });
    EXPECT_CALL(server_codec_callbacks_, writeToConnection(_))
      .Times(AnyNumber());
    ON_CALL(server_codec_callbacks_, connection())
      .WillByDefault(Return(makeOptRef<Network::Connection>(mock_connection_)));
    EXPECT_CALL(server_codec_callbacks_, connection())
      .Times(AnyNumber());

    transport_.onConnected();
    // check that the connection dispatcher is set after onConnected()
    ASSERT_TRUE(transport_.connectionDispatcher().has_value());
    ASSERT_EQ(transport_.connectionDispatcher().ptr(), &mock_connection_.dispatcher_);

    // Replace the transport's ChannelIDManager to set the starting channel ID to 100. This makes
    // it easier to differentiate internal IDs in tests. The default starting ID is also 0, which
    // causes fields to be omitted when printing protobuf messages.
    // ChannelIDManager is not copyable or movable so we need to reconstruct it in-place. It is
    // normally created in the onConnected() callback above.
    ChannelIDManager* mgr = &transport_.channelIdManager();
    ASSERT(mgr->numActiveChannels() == 0);
    mgr->~ChannelIDManager();
    new (mgr) ChannelIDManager(100, 100);

    DoInitialKeyExchange();
  }

  void DoInitialKeyExchange() {
    // Perform a manual key exchange as the client and set up a packet cipher
    input_buffer_.add("SSH-2.0-TestClient\r\n");
    transport_.decode(input_buffer_, false);
    EXPECT_TRUE(output_buffer_.startsWith("SSH-2.0-Envoy\r\n"));
    output_buffer_.drain(15);
    wire::KexInitMsg serverKexInit;
    ASSERT_OK(wire::decodePacket(output_buffer_, serverKexInit).status());
    ASSERT_OK(wire::encodePacket(input_buffer_, kex_init_, 8, 0).status());
    transport_.decode(input_buffer_, false);
    HandshakeMagics magics{
      .client_version = "SSH-2.0-TestClient"_bytes,
      .server_version = "SSH-2.0-Envoy"_bytes,
      .client_kex_init = *wire::encodeTo<bytes>(kex_init_),
      .server_kex_init = *wire::encodeTo<bytes>(serverKexInit),
    };
    // we can just pick an algorithm, not testing the packet cipher itself here

    DirectionalPacketCipherFactoryRegistry reg;
    reg.registerType<Chacha20Poly1305CipherFactory>();
    Curve25519Sha256KexAlgorithmFactory f;
    auto kexAlg = f.create(&magics, &kex_algs_, client_host_key_.get());
    auto ourEcdhInit = kexAlg->buildClientInit();
    ASSERT_OK(wire::encodePacket(input_buffer_, ourEcdhInit, 8, 0).status());
    transport_.decode(input_buffer_, false);

    wire::Message serverEcdhReply;
    ASSERT_OK(wire::decodePacket(output_buffer_, serverEcdhReply).status());
    auto r = kexAlg->handleClientRecv(serverEcdhReply);
    ASSERT_OK(r.status());
    ASSERT_TRUE(r->has_value());
    (**r)->session_id = (**r)->exchange_hash; // this needs to be set manually
    current_session_id_ = (**r)->session_id;

    client_cipher_ = makePacketCipherFromKexResult<ClientCodec>(reg, (*r)->get());
    ASSERT_NE(nullptr, client_cipher_);

    ASSERT_OK(wire::encodePacket(input_buffer_, wire::NewKeysMsg{}, 8, 0).status());
    transport_.decode(input_buffer_, false);
    wire::NewKeysMsg serverNewKeys;
    ASSERT_OK(wire::decodePacket(output_buffer_, serverNewKeys).status());
  }

  void SetAuthInfo(AuthInfoSharedPtr info) {
    ASSERT(!mock_connection_.streamInfo().filterState()->hasDataWithName(AuthInfoFilterStateKey));
    mock_connection_.streamInfo().filterState()->setData(
      AuthInfoFilterStateKey, info,
      StreamInfo::FilterState::StateType::Mutable,
      StreamInfo::FilterState::LifeSpan::Request,
      StreamInfo::StreamSharingMayImpactPooling::SharedWithUpstreamConnectionOnce);
  }

  absl::Status WriteMsg(wire::Message&& msg) {
    Buffer::OwnedImpl buf;
    if (auto n = wire::encodePacket(buf, msg,
                                    client_cipher_->blockSize(openssh::CipherMode::Write),
                                    client_cipher_->aadSize(openssh::CipherMode::Write));
        !n.ok()) {
      return n.status();
    }
    if (auto stat = client_cipher_->encryptPacket(write_seqnum_++, input_buffer_, buf); !stat.ok()) {
      return stat;
    }
    if (msg.msg_type() == wire::SshMessageType::NewKeys) {
      write_seqnum_ = 0;
    }
    transport_.decode(input_buffer_, false);
    return absl::OkStatus();
  }

  absl::Status ReadMsg(auto& msg) {
    Buffer::OwnedImpl buf;
    if (auto n = client_cipher_->decryptPacket(read_seqnum_++, buf, output_buffer_); !n.ok()) {
      return n.status();
    }
    auto stat = wire::decodePacket(buf, msg);
    if (!stat.ok()) {
      return stat.status();
    }
    if (msg.msg_type() == wire::SshMessageType::NewKeys) {
      read_seqnum_ = 0;
    }
    return absl::OkStatus();
  }

  absl::Status ReadExtInfo() {
    wire::ExtInfoMsg serverExtInfo;
    return ReadMsg(serverExtInfo);
  }

  absl::Status RequestUserAuthService() {
    wire::ServiceRequestMsg serviceReq{.service_name = "ssh-userauth"s};
    RETURN_IF_NOT_OK(WriteMsg(wire::Message{serviceReq}));
    wire::ServiceAcceptMsg serviceAccept;
    RETURN_IF_NOT_OK(ReadMsg(serviceAccept));
    EXPECT_EQ("ssh-userauth", serviceAccept.service_name);
    return serviceAccept.service_name == "ssh-userauth"
             ? absl::OkStatus()
             : absl::InternalError("test failure");
  }

  std::pair<wire::Message, ClientMessage> BuildUserAuthMessages(const openssh::SSHKey& client_key) {
    wire::UserAuthRequestMsg authReq;
    authReq.username = "test@example";
    authReq.service_name = "ssh-connection";
    wire::PubKeyUserAuthRequestMsg pubkeyReq{
      .has_signature = true,
      .public_key_alg = std::string(client_key.keyTypeName()),
      .public_key = client_key.toPublicKeyBlob(),
    };
    Envoy::Buffer::OwnedImpl sig;
    wire::write_opt<wire::LengthPrefixed>(sig, *current_session_id_);
    wire::field<std::string, wire::LengthPrefixed> methodName{"publickey"s};
    EXPECT_OK(wire::encodeMsg(sig, authReq.msg_type(),
                              authReq.username,
                              authReq.service_name,
                              methodName,
                              pubkeyReq.has_signature,
                              pubkeyReq.public_key_alg,
                              pubkeyReq.public_key)
                .status());
    pubkeyReq.signature = *client_key.sign(linearizeToSpan(sig));

    AuthenticationRequest grpcAuthReq;
    grpcAuthReq.set_protocol("ssh");
    grpcAuthReq.set_service("ssh-connection");
    grpcAuthReq.set_auth_method("publickey");
    grpcAuthReq.set_hostname("example");
    grpcAuthReq.set_username("test");

    PublicKeyMethodRequest method_req;
    method_req.set_public_key(pubkeyReq.public_key->data(), pubkeyReq.public_key->size());
    method_req.set_public_key_alg(pubkeyReq.public_key_alg);
    auto clientKeyFp = client_key.rawFingerprint();
    method_req.set_public_key_fingerprint_sha256(clientKeyFp.data(), clientKeyFp.size());
    EXPECT_TRUE(grpcAuthReq.mutable_method_request()->PackFrom(method_req));

    ClientMessage clientMsg;
    *clientMsg.mutable_auth_request() = grpcAuthReq;
    authReq.request = std::move(pubkeyReq);
    return {wire::Message{std::move(authReq)}, std::move(clientMsg)};
  }

  std::pair<wire::Message, ClientMessage> BuildKeyboardInteractiveUserAuthMessages() {
    wire::UserAuthRequestMsg authReq{
      .username = "test@example"s,
      .service_name = "ssh-connection"s,
      .request = wire::KeyboardInteractiveUserAuthRequestMsg{},
    };
    AuthenticationRequest grpcAuthReq;
    grpcAuthReq.set_protocol("ssh");
    grpcAuthReq.set_service("ssh-connection");
    grpcAuthReq.set_auth_method("keyboard-interactive");
    grpcAuthReq.set_hostname("example");
    grpcAuthReq.set_username("test");

    KeyboardInteractiveMethodRequest method_req;
    EXPECT_TRUE(grpcAuthReq.mutable_method_request()->PackFrom(method_req));

    ClientMessage clientMsg;
    *clientMsg.mutable_auth_request() = grpcAuthReq;
    return {wire::Message{std::move(authReq)}, std::move(clientMsg)};
  }

  std::pair<wire::Message, ClientMessage> BuildKeyboardInteractiveInfoResponseMessages() {
    ClientMessage clientMsg;
    clientMsg.mutable_info_response()->set_method("keyboard-interactive");
    KeyboardInteractiveInfoPromptResponses promptResp;
    EXPECT_TRUE(clientMsg.mutable_info_response()->mutable_response()->PackFrom(promptResp));
    return {wire::Message{wire::UserAuthInfoResponseMsg{}}, std::move(clientMsg)};
  }

  void ExpectHandlePomeriumGrpcAuthRequestNormal(const ClientMessage& client_msg) {
    PublicKeyMethodRequest publicKeyMethodRequest;
    EXPECT_TRUE(client_msg.auth_request().method_request().UnpackTo(&publicKeyMethodRequest));

    EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(client_msg), false))
      .WillOnce([this, publicKeyMethodRequest](Buffer::InstancePtr&, bool) {
        auto response = std::make_unique<ServerMessage>();
        auto* allow = response->mutable_auth_response()->mutable_allow();
        allow->set_login_name("test");
        auto* upstream = allow->mutable_upstream();
        upstream->set_hostname("example");
        util::populateAuthContext(*allow->mutable_auth_context(), publicKeyMethodRequest);
        manage_stream_callbacks_->onReceiveMessage(std::move(response));
      });
  }

  void ExpectHandlePomeriumGrpcAuthRequestHijack(const ClientMessage& clientMsg, bool add_well_known_metadata = false) {
    PublicKeyMethodRequest publicKeyMethodRequest;
    EXPECT_TRUE(clientMsg.auth_request().method_request().UnpackTo(&publicKeyMethodRequest));

    EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(clientMsg), false))
      .WillOnce([this, publicKeyMethodRequest, add_well_known_metadata](Buffer::InstancePtr&, bool) {
        auto response = std::make_unique<ServerMessage>();
        auto* allow = response->mutable_auth_response()->mutable_allow();
        util::populateAuthContext(*allow->mutable_auth_context(), publicKeyMethodRequest);

        auto* internal = allow->mutable_internal();
        (*internal->mutable_set_metadata()->mutable_filter_metadata())["foo"] = Protobuf::Struct{};
        if (add_well_known_metadata) {
          pomerium::extensions::ssh::FilterMetadata sshMetadata;
          sshMetadata.set_stream_id(999); // not otherwise set by us
          ASSERT_TRUE((*internal->mutable_set_metadata()->mutable_typed_filter_metadata())["com.pomerium.ssh"].PackFrom(sshMetadata));
        }
        manage_stream_callbacks_->onReceiveMessage(std::move(response));
      });
  }

  void ExpectUpstreamConnectEvent() {
    ClientMessage upstreamConnectMsg{};
    upstreamConnectMsg.mutable_event()->mutable_upstream_connected();
    EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(upstreamConnectMsg), false));
  }

  void ExpectDecodingSuccess(std::string host = "example") {
    EXPECT_CALL(server_codec_callbacks_, onDecodingSuccess(_, _)) // header frame overload
      .WillOnce(Invoke([this, host](RequestHeaderFramePtr frame, absl::optional<StartTime>) {
        EXPECT_EQ(host, frame->host());
        EXPECT_EQ("ssh", frame->protocol());
        EXPECT_EQ(transport_.streamId(), frame->frameFlags().streamId());
        EXPECT_EQ(0, frame->frameFlags().rawFlags());
        EXPECT_EQ(FrameTags::RequestHeader | FrameTags::EffectiveHeader, frame->frameFlags().frameTags());
      }));
  }

  void ExpectSendOnServeChannelStream(const ChannelMessage& msg, bool end_stream = false) {
    EXPECT_CALL(serve_channel_stream_, sendMessageRaw_(ProtoBufferStrictEq(msg), end_stream));
  }

  void ExpectSendOnServeChannelStream(wire::Encoder auto const& msg, bool end_stream = false) {
    ChannelMessage channelMsg;
    *channelMsg.mutable_raw_bytes()->mutable_value() = *wire::encodeTo<std::string>(msg);
    EXPECT_CALL(serve_channel_stream_, sendMessageRaw_(ProtoBufferStrictEq(channelMsg), end_stream));
  }

  void ExpectSendOnManagementStream(const ClientMessage& msg) {
    EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(msg), false));
  }

  // stream_index identifies the specific stream (in order of creation), if multiple streams are
  // created during a test.
  void ReceiveOnServeChannelStream(const ChannelMessage& msg, size_t stream_index = 0) {
    auto ptr = std::make_unique<ChannelMessage>(msg);
    serve_channel_callbacks_[stream_index]->onReceiveMessage(std::move(ptr));
  }

  void SetupChannelFilterManager() {
    ON_CALL(channel_filter_factory_config_, createEmptyConfigProto)
      .WillByDefault([] {
        return std::make_unique<Envoy::Protobuf::StringValue>();
      });
    ON_CALL(channel_filter_factory_config_, name)
      .WillByDefault(Return("test_channel_filter"));

    ExtensionConfigList enabledChannelFilters;
    {
      auto* factoryConfig = enabledChannelFilters.Add();
      factoryConfig->set_name("test_channel_filter");
      Envoy::Protobuf::StringValue v;
      v.set_value("factory_config");
      ASSERT_TRUE(factoryConfig->mutable_typed_config()->PackFrom(v));
    }

    inject_ = std::make_unique<Registry::InjectFactory<ChannelFilterFactoryConfig>>(channel_filter_factory_config_);

    auto* channelFilterMgr = &transport_.channelFilterManager();
    channelFilterMgr->~ChannelFilterManager();
    new (channelFilterMgr) ChannelFilterManager(enabledChannelFilters, server_factory_context_);
  }

  testing::NiceMock<Server::Configuration::MockServerFactoryContext> server_factory_context_;
  std::shared_ptr<pomerium::extensions::ssh::CodecConfig> server_config_;
  Envoy::Common::CallbackManager<absl::Status, std::chrono::milliseconds> drain_close_callbacks_;

  seqnum_t read_seqnum_{};
  seqnum_t write_seqnum_{};
  std::optional<bytes> current_session_id_;
  std::unique_ptr<PacketCipher> client_cipher_;
  Envoy::Buffer::OwnedImpl input_buffer_;
  Envoy::Buffer::OwnedImpl output_buffer_;
  openssh::SSHKeyPtr client_host_key_;
  TestSecretsProvider secrets_provider_;
  testing::NiceMock<MockChannelFilterFactoryConfig> channel_filter_factory_config_;
  std::unique_ptr<Registry::InjectFactory<ChannelFilterFactoryConfig>> inject_;
  testing::StrictMock<MockServerCodecCallbacks> server_codec_callbacks_;
  testing::NiceMock<Envoy::Network::MockServerConnection> mock_connection_;
  Envoy::Grpc::AsyncStreamCallbacks<ServerMessage>* manage_stream_callbacks_{};
  std::vector<Envoy::Grpc::AsyncStreamCallbacks<ChannelMessage>*> serve_channel_callbacks_;
  testing::NiceMock<Grpc::MockAsyncStream> manage_stream_stream_;
  testing::NiceMock<Grpc::MockAsyncStream> serve_channel_stream_;
  SshServerTransport transport_;

private:
  std::shared_ptr<pomerium::extensions::ssh::CodecConfig> newConfig() {
    auto conf = std::make_shared<pomerium::extensions::ssh::CodecConfig>();
    for (auto keyName : {"rsa_1", "ed25519_1"}) {
      auto hostKeyFile = copyTestdataToWritableTmp(absl::StrCat("regress/unittests/sshkey/testdata/", keyName), 0600);
      conf->add_host_keys()->set_filename(hostKeyFile);
    }
    auto userCaKeyFile = copyTestdataToWritableTmp("regress/unittests/sshkey/testdata/ed25519_2", 0600);
    conf->mutable_user_ca_key()->set_filename(userCaKeyFile);
    return conf;
  }
};
MATCHER_P(RequestCommonFrameWithMsg, msg, "") {
  const auto& actual = dynamic_cast<const SSHRequestCommonFrame&>(*arg).message();
  if (wire::Message{std::move(msg)} == actual) {
    return true;
  }
  *result_listener << actual;
  return false;
}
// NOLINTEND(readability-identifier-naming)

TEST_F(ServerTransportTest, Disconnect) {
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("received disconnect: by application"sv));

  ASSERT_OK(WriteMsg(wire::DisconnectMsg{
    .reason_code = SSH2_DISCONNECT_BY_APPLICATION,
  }));
}

TEST_F(ServerTransportTest, Terminate) {
  ASSERT_OK(ReadExtInfo());

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("test error"sv));

  transport_.terminate(absl::ResourceExhaustedError("test error"));

  wire::DisconnectMsg disconnect;
  ASSERT_OK(ReadMsg(disconnect));
  EXPECT_EQ(disconnect.description, "Resource Exhausted: test error");
}

TEST_F(ServerTransportTest, TerminateTwice) {
  ASSERT_OK(ReadExtInfo());

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("test error"sv));

  transport_.terminate(absl::ResourceExhaustedError("test error"));
  transport_.terminate(absl::InternalError("ignored"));

  wire::DisconnectMsg disconnect;
  ASSERT_OK(ReadMsg(disconnect));
  EXPECT_EQ(disconnect.description, "Resource Exhausted: test error");
}

// Validate the server's initial ExtInfoMsg
TEST_F(ServerTransportTest, InitialExtInfo) {
  wire::ExtInfoMsg serverExtInfo;
  ASSERT_OK(ReadMsg(serverExtInfo));
  EXPECT_TRUE(serverExtInfo.hasExtension<wire::PingExtension>());
  EXPECT_TRUE(serverExtInfo.hasExtension<wire::ExtInfoInAuthExtension>());

  for (const auto& ext : *serverExtInfo.extensions) {
    ASSERT_TRUE(ext.extension.has_value());
    ext.extension.visit(
      [](const wire::PingExtension& ping) {
        ASSERT_EQ("0", ping.version);
      },
      [](const wire::ExtInfoInAuthExtension& ext) {
        ASSERT_EQ("0", ext.version);
      },
      [](const wire::ServerSigAlgsExtension& ext) {
        ASSERT_THAT(*ext.public_key_algorithms_accepted,
                    testing::UnorderedElementsAre(
                      "ssh-ed25519"s,
                      "ecdsa-sha2-nistp256"s,
                      "ecdsa-sha2-nistp384"s,
                      "ecdsa-sha2-nistp521"s,
                      "rsa-sha2-512"s,
                      "rsa-sha2-256"s,
                      "ssh-mldsa44-ed25519"s));
      },
      []<typename T>(const T&) {
        FAIL() << "unexpected extension: " << T::submsg_key << " (this test likely needs to be updated)";
      });
  }
}

TEST_F(ServerTransportTest, UnimplementedMessages) {
  ASSERT_OK(ReadExtInfo());

  Buffer::OwnedImpl buffer;
  wire::write(buffer, wire::SshMessageType(200));
  wire::Message msg;
  EXPECT_OK(msg.decode(buffer, buffer.length()).status());
  EXPECT_FALSE(msg.has_value()); // sanity check

  for (uint32_t i = 0; i < 10; i++) {
    ASSERT_OK(WriteMsg(auto(msg)));
    wire::UnimplementedMsg unimplemented;
    ASSERT_OK(ReadMsg(unimplemented));
    EXPECT_EQ(i, unimplemented.sequence_number);
  }
}

TEST_F(ServerTransportTest, HostKeysProve) {
  ASSERT_OK(ReadExtInfo());

  auto hostKeys = openssh::loadHostKeys(server_config_->host_keys());

  std::vector<bytes> hostKeyBlobs;
  for (const auto& hostKey : *hostKeys) {
    hostKeyBlobs.push_back(hostKey->toPublicKeyBlob());
  }

  ASSERT_OK(WriteMsg(wire::GlobalRequestMsg{
    .request = {wire::HostKeysProveRequestMsg{.hostkeys = hostKeyBlobs}},
  }));

  wire::GlobalRequestSuccessMsg response;
  ASSERT_OK(ReadMsg(response));
  ASSERT_OK(response.resolve<wire::HostKeysProveResponseMsg>());

  for (size_t i = 0; i < hostKeys->size(); i++) {
    Envoy::Buffer::OwnedImpl tmp;
    wire::write_opt<wire::LengthPrefixed>(tmp, "hostkeys-prove-00@openssh.com"s);
    wire::write_opt<wire::LengthPrefixed>(tmp, *current_session_id_);
    wire::write_opt<wire::LengthPrefixed>(tmp, hostKeyBlobs[i]);
    ASSERT_OK((*hostKeys)[i]->verify(response.response.get<wire::HostKeysProveResponseMsg>()
                                       .signatures[i],
                                     wire::flushTo<bytes>(tmp)));
  }
}

TEST_F(ServerTransportTest, HostKeysProve_InvalidRequest) {
  ASSERT_OK(ReadExtInfo());

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("error handling HostKeysProveRequest: invalid format"));
  ASSERT_OK(WriteMsg(wire::GlobalRequestMsg{
    .request = {wire::HostKeysProveRequestMsg{.hostkeys = {{"not a public key blob"_bytes}}}},
  }));
  wire::DisconnectMsg disconnect;
  ASSERT_OK(ReadMsg(disconnect));
  EXPECT_EQ(disconnect.description, "Invalid Argument: error handling HostKeysProveRequest: invalid format");
}

TEST_F(ServerTransportTest, HostKeysProve_NotServerKey) {
  ASSERT_OK(ReadExtInfo());

  auto randomKey = *openssh::SSHKey::generate(KEY_ED25519, 256);
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("error handling HostKeysProveRequest: requested key is invalid"));
  ASSERT_OK(WriteMsg(wire::GlobalRequestMsg{
    .request = {wire::HostKeysProveRequestMsg{
      .hostkeys = {{randomKey->toPublicKeyBlob()}},
    }},
  }));

  wire::DisconnectMsg disconnect;
  ASSERT_OK(ReadMsg(disconnect));
  EXPECT_EQ(disconnect.description, "Invalid Argument: error handling HostKeysProveRequest: requested key is invalid");
}

TEST_F(ServerTransportTest, HostKeysProve_NoKeyForAlgorithm) {
  ASSERT_OK(ReadExtInfo());

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("error handling HostKeysProveRequest: requested key is invalid"));
  auto dsaKey = *openssh::SSHKey::generate(KEY_ECDSA, 256);
  ASSERT_OK(WriteMsg(wire::GlobalRequestMsg{
    .request = {wire::HostKeysProveRequestMsg{
      .hostkeys = {{dsaKey->toPublicKeyBlob()}},
    }},
  }));
  wire::DisconnectMsg disconnect;
  ASSERT_OK(ReadMsg(disconnect));
  EXPECT_EQ(disconnect.description, "Invalid Argument: error handling HostKeysProveRequest: requested key is invalid");
}

TEST_F(ServerTransportTest, TcpipForwardRequest_UpstreamNotReady) {
  ASSERT_OK(ReadExtInfo());
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("unexpected message received: GlobalRequest (80)"))
    .Times(1);

  ASSERT_OK(WriteMsg(wire::GlobalRequestMsg{
    .want_reply = true,
    .request = wire::TcpipForwardMsg{},
  }));
}

TEST_F(ServerTransportTest, TcpipForwardCancel_UpstreamNotReady) {
  ASSERT_OK(ReadExtInfo());
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("unexpected message received: GlobalRequest (80)"))
    .Times(1);

  ASSERT_OK(WriteMsg(wire::GlobalRequestMsg{
    .want_reply = true,
    .request = wire::CancelTcpipForwardMsg{},
  }));
}

class ClientMessagesPreUserAuthTest : public ServerTransportTest, public testing::WithParamInterface<std::tuple<wire::Message, std::string_view>> {
public:
  void SetUp() override {
    ServerTransportTest::SetUp();
    wire::ExtInfoMsg serverExtInfo;
    ASSERT_OK(ReadMsg(serverExtInfo));
  }
};

TEST_P(ClientMessagesPreUserAuthTest, ClientMessagesPreUserAuth) {
  // the only messages the client should be allowed to send right now (immediately after kex)
  // are:
  // - ServiceRequest (ssh-userauth only)
  // - GlobalRequest (HostKeysProve only)
  // - Ignore
  // - Debug
  // - Unimplemented
  // - Disconnect
  // - Ping/Pong
  // - KexInit, to initiate a key re-exchange
  // - ExtInfo (the server always supports it)
  // Any other known message should result in an immediate disconnect. Unknown messages will be
  // dropped and replied to with an UnimplementedMsg, as per RFC4253 § 11.4.

  auto [msg, err] = GetParam();
  if (!err.empty()) {
    EXPECT_CALL(server_codec_callbacks_, onDecodingFailure(_))
      .WillOnce([err](std::string_view actual) {
        EXPECT_EQ(err, actual);
      });
  }
  ASSERT_OK(WriteMsg(std::move(msg)));
  if (!err.empty()) {
    // for KexInitMsg, the server sends its KexInit reply before checking the algorithms
    if (msg.msg_type() == wire::SshMessageType::KexInit) {
      wire::KexInitMsg serverKexInit;
      ASSERT_OK(ReadMsg(serverKexInit));
    }
    wire::DisconnectMsg serverDisconnect;
    ASSERT_OK(ReadMsg(serverDisconnect));
    EXPECT_THAT(*serverDisconnect.description, HasSubstr(err));
    EXPECT_EQ(2 /*SSH2_DISCONNECT_PROTOCOL_ERROR*/, *serverDisconnect.reason_code);
  }
}

INSTANTIATE_TEST_SUITE_P(ClientMessagesPreUserAuth, ClientMessagesPreUserAuthTest,
                         testing::ValuesIn(std::vector<std::tuple<wire::Message, std::string_view>>{
                           {wire::ServiceRequestMsg{.service_name = "ssh-userauth"s}, ""sv},
                           {wire::ServiceRequestMsg{.service_name = "ssh-connection"s}, "invalid service name"sv},
                           {wire::GlobalRequestMsg{.request = {wire::HostKeysProveRequestMsg{}}}, ""sv},
                           {wire::GlobalRequestMsg{}, "unexpected message received: GlobalRequest (80)"sv},
                           {wire::GlobalRequestMsg{.request = {wire::HostKeysMsg{}}}, "unexpected global request: hostkeys-00@openssh.com"sv},
                           {wire::GlobalRequestSuccessMsg{}, "unexpected message received: RequestSuccess (81)"sv},
                           {wire::GlobalRequestFailureMsg{}, "unexpected message received: RequestFailure (82)"sv},
                           {wire::IgnoreMsg{.data = "foo"_bytes}, ""sv},
                           {wire::DebugMsg{.message = "foo"s}, ""sv},
                           {wire::UnimplementedMsg{.sequence_number = 1234}, ""sv},
                           {wire::ExtInfoMsg{}, ""sv},
                           {wire::KexInitMsg{}, "no common algorithm for key exchange; client offered: []; server offered: [\"mlkem768x25519-sha256\", \"curve25519-sha256\", \"curve25519-sha256@libssh.org\"]"sv},

                           {wire::ServiceAcceptMsg{}, "unexpected message received: ServiceAccept (6)"sv},
                           {wire::NewKeysMsg{}, "unexpected message received: NewKeys (21)"sv},
                           {wire::UserAuthRequestMsg{}, "unexpected message received: UserAuthRequest (50)"sv},
                           {wire::UserAuthFailureMsg{}, "unexpected message received: UserAuthFailure (51)"sv},
                           {wire::UserAuthSuccessMsg{}, "unexpected message received: UserAuthSuccess (52)"sv},
                           {wire::UserAuthBannerMsg{}, "unexpected message received: UserAuthBanner (53)"sv},
                           {wire::ChannelOpenMsg{}, "unexpected message received: ChannelOpen (90)"sv},
                           {wire::ChannelOpenConfirmationMsg{}, "unexpected message received: ChannelOpenConfirmation (91)"sv},
                           {wire::ChannelOpenFailureMsg{}, "unexpected message received: ChannelOpenFailure (92)"sv},
                           {wire::ChannelWindowAdjustMsg{}, "unexpected message received: ChannelWindowAdjust (93)"sv},
                           {wire::ChannelDataMsg{}, "unexpected message received: ChannelData (94)"sv},
                           {wire::ChannelExtendedDataMsg{}, "unexpected message received: ChannelExtendedData (95)"sv},
                           {wire::ChannelEOFMsg{}, "unexpected message received: ChannelEOF (96)"sv},
                           {wire::ChannelCloseMsg{}, "unexpected message received: ChannelClose (97)"sv},
                           {wire::ChannelRequestMsg{}, "unexpected message received: ChannelRequest (98)"sv},
                           {wire::ChannelSuccessMsg{}, "unexpected message received: ChannelSuccess (99)"sv},
                           {wire::ChannelFailureMsg{}, "unexpected message received: ChannelFailure (100)"sv},
                           {wire::PingMsg{}, ""sv},
                           {wire::PongMsg{}, ""sv},
                         }));

class ServerTransportLoadHostKeysTest : public ServerTransportTest {
public:
  void SetUp() override {}
};

TEST_F(ServerTransportTest, SuccessfulUserAuth_NormalMode) {
  ASSERT_OK(ReadExtInfo());

  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);

  ASSERT_OK(RequestUserAuthService());
  auto [authReq, clientMsg] = BuildUserAuthMessages(*clientKey);

  ExpectHandlePomeriumGrpcAuthRequestNormal(clientMsg);
  ExpectDecodingSuccess();
  ExpectUpstreamConnectEvent();

  ASSERT_OK(WriteMsg(std::move(authReq)));
}

TEST_F(ServerTransportTest, SuccessfulUserAuth_NormalMode_UpstreamConnectionFails) {
  ASSERT_OK(ReadExtInfo());

  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);

  ASSERT_OK(RequestUserAuthService());
  auto [authReq, clientMsg] = BuildUserAuthMessages(*clientKey);

  ExpectHandlePomeriumGrpcAuthRequestNormal(clientMsg);
  EXPECT_CALL(server_codec_callbacks_, onDecodingSuccess(_, _)) // header frame overload
    .WillOnce(Invoke([this](RequestHeaderFramePtr frame, absl::optional<StartTime>) {
      // Mimic what generic proxy does here: build a response frame with respond(), then pass it
      // to encode()
      GenericProxy::MockEncodingContext ctx;

      auto respHeader = transport_.respond(absl::UnavailableError("no_healthy_upstream"), "test", *frame);
      auto res = transport_.encode(*respHeader, ctx);
      EXPECT_OK(res);
    }));

  ASSERT_OK(WriteMsg(std::move(authReq)));
}

TEST_F(ServerTransportTest, ForwardGlobalRequests) {
  ASSERT_OK(ReadExtInfo());

  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);

  ASSERT_OK(RequestUserAuthService());
  auto [authReq, clientMsg] = BuildUserAuthMessages(*clientKey);

  ExpectHandlePomeriumGrpcAuthRequestNormal(clientMsg);
  ExpectDecodingSuccess();
  ExpectUpstreamConnectEvent();

  ASSERT_OK(WriteMsg(std::move(authReq)));

  // When the upstream is available, some global requests should be forwarded
  wire::GlobalRequestMsg tcpipForwardMsg{
    .want_reply = true,
    .request = wire::TcpipForwardMsg{},
  };
  wire::GlobalRequestMsg cancelTcpipForwardMsg{
    .want_reply = true,
    .request = wire::CancelTcpipForwardMsg{},
  };
  EXPECT_CALL(server_codec_callbacks_, onDecodingSuccess(RequestCommonFrameWithMsg(tcpipForwardMsg)));
  EXPECT_CALL(server_codec_callbacks_, onDecodingSuccess(RequestCommonFrameWithMsg(cancelTcpipForwardMsg)));

  ASSERT_OK(WriteMsg(auto(tcpipForwardMsg)));
  ASSERT_OK(WriteMsg(auto(cancelTcpipForwardMsg)));
}

// NOLINTBEGIN(readability-identifier-naming)
class ChannelFilterConfigTest : public ServerTransportTest {
public:
  void SetUp() override {
    ServerTransportTest::SetUp();

    ON_CALL(channel_filter_factory_config_, createChannelFilterFactory)
      .WillByDefault([&](const google::protobuf::Message& config, const Envoy::Server::Configuration::ServerFactoryContext&) {
        EXPECT_EQ("factory_config", dynamic_cast<const Envoy::Protobuf::StringValue&>(config).value());

        auto factory = std::make_unique<testing::NiceMock<MockChannelFilterFactory>>();
        ON_CALL(*factory, createEmptyConfigProto)
          .WillByDefault([] {
            return std::make_unique<Envoy::Protobuf::StringValue>();
          });
        return factory;
      });
    SetupChannelFilterManager();
  }
};
// NOLINTEND(readability-identifier-naming)

TEST_F(ChannelFilterConfigTest, ConfigureChannelFilters) {
  ASSERT_OK(ReadExtInfo());

  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);

  ASSERT_OK(RequestUserAuthService());
  auto [authReq, clientMsg] = BuildUserAuthMessages(*clientKey);

  EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(clientMsg), false))
    .WillOnce([this, &clientKey](Buffer::InstancePtr&, bool) {
      auto response = std::make_unique<ServerMessage>();
      auto* allow = response->mutable_auth_response()->mutable_allow();
      allow->set_login_name("test");
      util::populateAuthContext(*allow->mutable_auth_context(), *clientKey);

      auto* upstream = allow->mutable_upstream();
      upstream->set_hostname("example");

      // configure channel filters
      auto* filter = upstream->add_channel_filters();
      filter->set_name("test_channel_filter");
      Envoy::Protobuf::StringValue filterConfig;
      filterConfig.set_value("filter_config");
      ASSERT_TRUE(filter->mutable_typed_config()->PackFrom(filterConfig));

      manage_stream_callbacks_->onReceiveMessage(std::move(response));
    });
  ExpectDecodingSuccess();
  ExpectUpstreamConnectEvent();

  ASSERT_OK(WriteMsg(std::move(authReq)));

  EXPECT_EQ(1, transport_.channelFilterManager().numConfiguredFilters());
  EXPECT_EQ(std::vector<std::string>{{"test_channel_filter"}},
            transport_.channelFilterManager().allFilterNames());
}

TEST_F(ChannelFilterConfigTest, ConfigureChannelFilters_InvalidChannelFilterConfig) {
  ASSERT_OK(ReadExtInfo());

  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);

  ASSERT_OK(RequestUserAuthService());
  auto [authReq, clientMsg] = BuildUserAuthMessages(*clientKey);

  EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(clientMsg), false))
    .WillOnce([this, &clientKey](Buffer::InstancePtr&, bool) {
      auto response = std::make_unique<ServerMessage>();
      auto* allow = response->mutable_auth_response()->mutable_allow();
      allow->set_login_name("test");
      auto* upstream = allow->mutable_upstream();
      upstream->set_hostname("example");
      util::populateAuthContext(*allow->mutable_auth_context(), *clientKey);

      auto* filter = upstream->add_channel_filters();
      filter->set_name("test_channel_filter");
      Envoy::Protobuf::Int64Value filterConfig;
      filterConfig.set_value(1234);
      ASSERT_TRUE(filter->mutable_typed_config()->PackFrom(filterConfig));

      manage_stream_callbacks_->onReceiveMessage(std::move(response));
    });

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure(HasSubstr("invalid channel filter config")));
  ASSERT_OK(WriteMsg(std::move(authReq)));

  EXPECT_EQ(0, transport_.channelFilterManager().numConfiguredFilters());
  EXPECT_TRUE(transport_.channelFilterManager().allFilterNames().empty());
}

TEST_F(ChannelFilterConfigTest, ConfigureChannelFilters_ChannelFilterNotFound) {
  ASSERT_OK(ReadExtInfo());

  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);

  ASSERT_OK(RequestUserAuthService());
  auto [authReq, clientMsg] = BuildUserAuthMessages(*clientKey);

  EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(clientMsg), false))
    .WillOnce([this, &clientKey](Buffer::InstancePtr&, bool) {
      auto response = std::make_unique<ServerMessage>();
      auto* allow = response->mutable_auth_response()->mutable_allow();
      allow->set_login_name("test");
      auto* upstream = allow->mutable_upstream();
      upstream->set_hostname("example");
      util::populateAuthContext(*allow->mutable_auth_context(), *clientKey);

      auto* filter = upstream->add_channel_filters();
      filter->set_name("test_channel_filter");
      Envoy::Protobuf::StringValue filterConfig;
      filterConfig.set_value("filter_config");
      ASSERT_TRUE(filter->mutable_typed_config()->PackFrom(filterConfig));

      // add another filter that doesn't exist
      upstream->add_channel_filters()
        ->set_name("nonexistent");

      manage_stream_callbacks_->onReceiveMessage(std::move(response));
    });

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure(HasSubstr("authorization server requested an unknown channel filter: 'nonexistent'")));
  ASSERT_OK(WriteMsg(std::move(authReq)));

  EXPECT_EQ(0, transport_.channelFilterManager().numConfiguredFilters());
  EXPECT_TRUE(transport_.channelFilterManager().allFilterNames().empty());
}

// NOLINTBEGIN(readability-identifier-naming)
class HijackedModeTest : public ServerTransportTest {
public:
  absl::Status SetupHijackedMode() {
    RETURN_IF_NOT_OK(ReadExtInfo());

    auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);

    RETURN_IF_NOT_OK(RequestUserAuthService());
    auto [authReq, clientMsg] = BuildUserAuthMessages(*clientKey);

    ExpectHandlePomeriumGrpcAuthRequestHijack(clientMsg);
    // no decoding success or upstream connect

    RETURN_IF_NOT_OK(WriteMsg(std::move(authReq)));
    wire::UserAuthSuccessMsg success;
    RETURN_IF_NOT_OK(ReadMsg(success));
    return absl::OkStatus();
  }

  absl::StatusOr<uint32_t> StartChannel(bool expect_failure = false,
                                        pomerium::extensions::ssh::InternalCLIModeHint expect_mode_hint = {}) {
    auto nextInternalId = transport_.channelIdManager().nextInternalIdForTest();

    // The allow response can contain metadata which will be sent back at the start of the
    // ServeChannel RPC, to help identify the stream or pass arbitrary data between the rpc handlers.
    ChannelMessage metadataReq;
    (*metadataReq.mutable_metadata()->mutable_filter_metadata())["foo"] = Protobuf::Struct{};
    pomerium::extensions::ssh::FilterMetadata sshMetadata;
    sshMetadata.set_channel_id(nextInternalId);
    sshMetadata.set_mode_hint(expect_mode_hint);
    EXPECT_TRUE((*metadataReq.mutable_metadata()->mutable_typed_filter_metadata())["com.pomerium.ssh"].PackFrom(sshMetadata));

    // when the downstream sends messages, they should be written to the hijacked stream
    wire::ChannelOpenMsg open;
    open.request = wire::SessionChannelOpenMsg{};
    open.sender_channel = ++last_downstream_id_;
    open.initial_window_size = wire::ChannelWindowSize;
    open.max_packet_size = wire::ChannelMaxPacketSize;
    if (!expect_failure) {
      IN_SEQUENCE;
      ExpectSendOnServeChannelStream(metadataReq);
      ExpectSendOnServeChannelStream(open);
    }
    RETURN_IF_NOT_OK(WriteMsg(std::move(open)));

    return nextInternalId;
  }

  // note: uses the most recently started downstream ID
  void SendChannelOpenConfirmation(uint32_t internal_id, size_t stream_index = 0) {
    ASSERT(last_downstream_id_ != 0);
    SendChannelMsgToDownstream(
      internal_id,
      wire::ChannelOpenConfirmationMsg{
        .recipient_channel = last_downstream_id_,
        .sender_channel = internal_id,
        .initial_window_size = wire::ChannelWindowSize,
        .max_packet_size = wire::ChannelMaxPacketSize,
      },
      stream_index);
  }

  void SendChannelOpenFailure(size_t stream_index = 0) {
    ASSERT(last_downstream_id_ != 0);
    wire::ChannelOpenFailureMsg msg;
    msg.recipient_channel = last_downstream_id_;
    msg.reason_code = SSH2_OPEN_ADMINISTRATIVELY_PROHIBITED;
    msg.description = "test error"s;
    auto channelMsg = std::make_unique<ChannelMessage>();
    *channelMsg->mutable_raw_bytes()->mutable_value() = *wire::encodeTo<std::string>(msg);
    serve_channel_callbacks_[stream_index]->onReceiveMessage(std::move(channelMsg));
  }

  absl::Status SendChannelDataFromDownstream(uint32_t internal_id, bytes data) {
    wire::ChannelDataMsg msg;
    msg.recipient_channel = internal_id;
    msg.data = std::move(data);
    ExpectSendOnServeChannelStream(msg);
    return WriteMsg(std::move(msg));
  }

  // To check for errors here, use
  // EXPECT_CALL(server_codec_callbacks_, onDecodingFailure(...));
  void SendChannelDataToDownstream(uint32_t internal_id, bytes data, size_t stream_index = 0) {
    wire::ChannelDataMsg msg;
    msg.recipient_channel = internal_id;
    msg.data = std::move(data);

    auto channelMsg = std::make_unique<ChannelMessage>();
    *channelMsg->mutable_raw_bytes()->mutable_value() = *wire::encodeTo<std::string>(msg);
    serve_channel_callbacks_[stream_index]->onReceiveMessage(std::move(channelMsg));
  }

  void SendChannelMsgToDownstream(uint32_t internal_id, wire::ChannelMsg auto&& msg, size_t stream_index = 0) {
    msg.recipient_channel = internal_id;
    auto channelMsg = std::make_unique<ChannelMessage>();
    *channelMsg->mutable_raw_bytes()->mutable_value() = *wire::encodeTo<std::string>(msg);
    serve_channel_callbacks_[stream_index]->onReceiveMessage(std::move(channelMsg));
  }

protected:
  uint32_t last_downstream_id_ = 0;
};
// NOLINTEND(readability-identifier-naming)

TEST_F(HijackedModeTest, HijackedMode) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());
  SendChannelOpenConfirmation(*channel1);

  wire::ChannelOpenConfirmationMsg confirm;
  ASSERT_OK(ReadMsg(confirm));

  ASSERT_OK(SendChannelDataFromDownstream(*channel1, "ping"_bytes));
  SendChannelDataToDownstream(*channel1, "pong"_bytes);

  wire::ChannelDataMsg msg;
  ASSERT_OK(ReadMsg(msg));
  ASSERT_EQ(msg.recipient_channel, 1u);
  ASSERT_EQ(msg.data, "pong"_bytes);
}

TEST_F(HijackedModeTest, HijackedMode_AddWellKnownMetadata) {
  ASSERT_OK(ReadExtInfo());

  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);
  ASSERT_OK(RequestUserAuthService());
  auto [authReq, clientMsg] = BuildUserAuthMessages(*clientKey);

  ExpectHandlePomeriumGrpcAuthRequestHijack(clientMsg, true); // sets stream_id in metadata
  ASSERT_OK(WriteMsg(std::move(authReq)));
  wire::UserAuthSuccessMsg success;
  ASSERT_OK(ReadMsg(success));

  ChannelMessage metadataReq;
  (*metadataReq.mutable_metadata()->mutable_filter_metadata())["foo"] = Protobuf::Struct{};
  pomerium::extensions::ssh::FilterMetadata sshMetadata;
  sshMetadata.set_channel_id(transport_.channelIdManager().nextInternalIdForTest());
  sshMetadata.set_stream_id(999); // the stream_id should be passed through
  ASSERT_TRUE((*metadataReq.mutable_metadata()->mutable_typed_filter_metadata())["com.pomerium.ssh"].PackFrom(sshMetadata));

  wire::ChannelOpenMsg open;
  open.request = wire::SessionChannelOpenMsg{};
  open.sender_channel = 1;
  open.initial_window_size = wire::ChannelWindowSize;
  open.max_packet_size = wire::ChannelMaxPacketSize;
  {
    IN_SEQUENCE;
    ExpectSendOnServeChannelStream(metadataReq);
    ExpectSendOnServeChannelStream(open);
  }
  ASSERT_OK(WriteMsg(std::move(open)));
}

TEST_F(HijackedModeTest, HijackedMode_ErrorStartingChannelOnChannelOpenMsg) {
  ASSERT_OK(SetupHijackedMode());
  // simulate an error that would cause the channel open to fail, such as channel exhaustion
  while (transport_.channelIdManager().allocateNewChannel(Peer::Downstream).ok())
    ;
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("error starting channel: failed to allocate ID"));
  ASSERT_OK(StartChannel(true).status()); // expect failure
}

TEST_F(HijackedModeTest, HijackedMode_WrongFirstDownstreamMessage) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("unexpected message received before channel open confirmation: ChannelData (94)"));
  wire::ChannelDataMsg msg;
  msg.recipient_channel = *channel1;
  msg.data = "ping"_bytes;
  ASSERT_OK(WriteMsg(std::move(msg)));
}

TEST_F(HijackedModeTest, HijackedMode_WrongFirstUpstreamMessage) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());

  // Since this is an internal error, it will terminate the connection
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("expected ChannelOpenConfirmation or ChannelOpenFailure, got ChannelData (94)"));
  SendChannelMsgToDownstream(*channel1, wire::ChannelDataMsg{
                                          .recipient_channel = *channel1,
                                          .data = "invalid"_bytes,
                                        });
}

TEST_F(HijackedModeTest, HijackedMode_WrongFirstUpstreamMessage_ChannelClose) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());

  // Since this is an internal error, it will terminate the connection
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("expected ChannelOpenConfirmation or ChannelOpenFailure, got ChannelClose (97)"));
  SendChannelMsgToDownstream(*channel1, wire::ChannelCloseMsg{
                                          .recipient_channel = *channel1,
                                        });
}

TEST_F(HijackedModeTest, HijackedMode_WrongChannelOpenConfirmation) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());

  SendChannelOpenConfirmation(*channel1);
  wire::ChannelOpenConfirmationMsg confirm;
  ASSERT_OK(ReadMsg(confirm));

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("unexpected ChannelOpenConfirmation message"));
  SendChannelOpenConfirmation(*channel1);
}

TEST_F(HijackedModeTest, HijackedMode_WrongChannelOpenFailure) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());

  SendChannelOpenConfirmation(*channel1);
  wire::ChannelOpenConfirmationMsg confirm;
  ASSERT_OK(ReadMsg(confirm));

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("unexpected ChannelOpenFailure message"));
  SendChannelOpenFailure();
}

TEST_F(HijackedModeTest, HijackedMode_OpenChannelFromUpstreamUnimplemented) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());

  SendChannelOpenConfirmation(*channel1);
  wire::ChannelOpenConfirmationMsg confirm;
  ASSERT_OK(ReadMsg(confirm));

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("cannot open channels from a hijacked stream"));
  wire::ChannelOpenMsg msg;
  msg.sender_channel = 12345;
  msg.channel_type() = "foo"s;
  auto channelMsg = std::make_unique<ChannelMessage>();
  *channelMsg->mutable_raw_bytes()->mutable_value() = *wire::encodeTo<std::string>(msg);
  serve_channel_callbacks_[0]->onReceiveMessage(std::move(channelMsg));
}

TEST_F(HijackedModeTest, HijackedMode_UnknownMessageFromUpstream) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());

  SendChannelOpenConfirmation(*channel1);
  wire::ChannelOpenConfirmationMsg confirm;
  ASSERT_OK(ReadMsg(confirm));

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("received unknown channel message: 110")); // 'n'=110
  auto channelMsg = std::make_unique<ChannelMessage>();
  *channelMsg->mutable_raw_bytes()->mutable_value() = "not a message";
  serve_channel_callbacks_[0]->onReceiveMessage(std::move(channelMsg));
}

TEST_F(HijackedModeTest, HijackedMode_InvalidMessageFromUpstream) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());

  SendChannelOpenConfirmation(*channel1);
  wire::ChannelOpenConfirmationMsg confirm;
  ASSERT_OK(ReadMsg(confirm));

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("received invalid channel message: short read"));
  auto channelMsg = std::make_unique<ChannelMessage>();
  *channelMsg->mutable_raw_bytes()->mutable_value() = {static_cast<char>(94)};
  serve_channel_callbacks_[0]->onReceiveMessage(std::move(channelMsg));
}

TEST_F(HijackedModeTest, HijackedMode_MultipleChannels) {
  ASSERT_OK(SetupHijackedMode());

  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());
  SendChannelOpenConfirmation(*channel1, 0); // grpc stream 0

  {
    wire::ChannelOpenConfirmationMsg confirm;
    ASSERT_OK(ReadMsg(confirm));
  }

  {
    ASSERT_OK(SendChannelDataFromDownstream(*channel1, "ping 1"_bytes));
    SendChannelDataToDownstream(*channel1, "pong 1"_bytes, 0);
    wire::ChannelDataMsg msg;
    ASSERT_OK(ReadMsg(msg));
    ASSERT_EQ(msg.recipient_channel, 1u);
    ASSERT_EQ(msg.data, "pong 1"_bytes);
  }

  // open a second channel
  auto channel2 = StartChannel();
  ASSERT_OK(channel2.status());
  SendChannelOpenConfirmation(*channel2, 1); // grpc stream 1
  {
    wire::ChannelOpenConfirmationMsg confirm;
    ASSERT_OK(ReadMsg(confirm));
  }

  {
    ASSERT_OK(SendChannelDataFromDownstream(*channel2, "ping 2"_bytes));
    SendChannelDataToDownstream(*channel2, "pong 2"_bytes, 1);
    wire::ChannelDataMsg msg2;
    ASSERT_OK(ReadMsg(msg2));
    ASSERT_EQ(msg2.recipient_channel, 2u);
    ASSERT_EQ(msg2.data, "pong 2"_bytes);
  }

  {
    SendChannelDataToDownstream(*channel1, "more data for channel 1"_bytes, 0);
    wire::ChannelDataMsg msg;
    ASSERT_OK(ReadMsg(msg));
    ASSERT_EQ(msg.recipient_channel, 1u);
    ASSERT_EQ(msg.data, "more data for channel 1"_bytes);
  }
}

TEST_F(HijackedModeTest, HijackedMode_ChannelOpenFailure) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());
  SendChannelOpenFailure();
  wire::ChannelOpenFailureMsg failure;
  ASSERT_OK(ReadMsg(failure));
  ASSERT_EQ(SSH2_OPEN_ADMINISTRATIVELY_PROHIBITED, *failure.reason_code);
  ASSERT_EQ("test error", *failure.description);
}

TEST_F(HijackedModeTest, HijackedMode_InvalidChannelControlMsg) {
  ASSERT_OK(SetupHijackedMode());
  ASSERT_OK(StartChannel());
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("received invalid channel message: missing control action"));
  auto channelMsg = std::make_unique<ChannelMessage>();
  channelMsg->mutable_channel_control();
  serve_channel_callbacks_[0]->onReceiveMessage(std::move(channelMsg));
}

TEST_F(HijackedModeTest, HijackedMode_InvalidChannelControlMsg_EmptyControlAction) {
  ASSERT_OK(SetupHijackedMode());
  ASSERT_OK(StartChannel());
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("received invalid channel message: failed to unpack control action"));
  auto channelMsg = std::make_unique<ChannelMessage>();
  channelMsg->mutable_channel_control()->mutable_control_action();
  serve_channel_callbacks_[0]->onReceiveMessage(std::move(channelMsg));
}

TEST_F(HijackedModeTest, HijackedMode_InvalidChannelControlMsg_UnpackFailed) {
  ASSERT_OK(SetupHijackedMode());
  ASSERT_OK(StartChannel());
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("received invalid channel message: failed to unpack control action"));
  auto channelMsg = std::make_unique<ChannelMessage>();
  ASSERT_TRUE(channelMsg->mutable_channel_control()->mutable_control_action()->PackFrom(Protobuf::StringValue{}));
  serve_channel_callbacks_[0]->onReceiveMessage(std::move(channelMsg));
}

TEST_F(HijackedModeTest, HijackedMode_InvalidChannelControlMsg_InvalidSshControlAction) {
  ASSERT_OK(SetupHijackedMode());
  ASSERT_OK(StartChannel());
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("received invalid channel message: unknown action type: 0"));
  auto channelMsg = std::make_unique<ChannelMessage>();
  ASSERT_TRUE(channelMsg->mutable_channel_control()->mutable_control_action()->PackFrom(SSHChannelControlAction{}));
  serve_channel_callbacks_[0]->onReceiveMessage(std::move(channelMsg));
}

TEST_F(HijackedModeTest, HijackedMode_InvalidControlMsg) {
  ASSERT_OK(SetupHijackedMode());
  ASSERT_OK(StartChannel());
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("received invalid channel message: unknown message type: 0"));
  auto channelMsg = std::make_unique<ChannelMessage>();
  serve_channel_callbacks_[0]->onReceiveMessage(std::move(channelMsg));
}

TEST_F(HijackedModeTest, HijackedMode_InterruptConfig) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());

  SendChannelOpenConfirmation(*channel1);
  wire::ChannelOpenConfirmationMsg confirm;
  ASSERT_OK(ReadMsg(confirm));

  auto channelMsg = std::make_unique<ChannelMessage>();
  SSHChannelControlAction action;
  *action.mutable_set_interrupt_options()->mutable_send_channel_data() = "goodbye world";
  ASSERT_TRUE(channelMsg->mutable_channel_control()->mutable_control_action()->PackFrom(action));

  serve_channel_callbacks_[0]->onReceiveMessage(std::move(channelMsg));

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("server shutting down"));
  server_factory_context_.drainManager().startDrainSequence(Network::DrainDirection::All, [] {});
  wire::ChannelDataMsg msg;
  ASSERT_OK(ReadMsg(msg));
  ASSERT_EQ("goodbye world"_bytes, *msg.data);

  wire::ChannelCloseMsg close;
  close.recipient_channel = confirm.recipient_channel;
  ASSERT_OK(ReadMsg(close));
  // Respond to the channel close. This should forward the message to the hijacked grpc stream,
  // which is then disconnected. We will not receive a ChannelClose from the grpc server, but the
  // hijacked channel will attempt to reply to the ChannelClose message. This reply will be dropped
  // since the channel should now be in the Bereft state, having both sent and received a
  // ChannelClose. The hijacked channel did not observe the ChannelClose sent by the preemption,
  // only the reply.
  ExpectSendOnServeChannelStream(
    wire::ChannelCloseMsg{
      .recipient_channel = *channel1,
    },
    true); // <- end_stream
  ASSERT_OK(WriteMsg(wire::ChannelCloseMsg{
    .recipient_channel = *channel1,
  }));

  wire::DisconnectMsg serverDisconnect;
  ASSERT_OK(ReadMsg(serverDisconnect));
  EXPECT_THAT(*serverDisconnect.description, HasSubstr("server shutting down"));
  EXPECT_EQ(SSH2_DISCONNECT_SERVICE_NOT_AVAILABLE, *serverDisconnect.reason_code);
}

TEST_F(HijackedModeTest, ServerClosesChannel) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());

  SendChannelOpenConfirmation(*channel1);
  wire::ChannelOpenConfirmationMsg confirm;
  ASSERT_OK(ReadMsg(confirm));

  // Server-initiated channel close
  SendChannelMsgToDownstream(*channel1, wire::ChannelCloseMsg{});
  wire::ChannelCloseMsg close;
  ASSERT_OK(ReadMsg(close));
  ASSERT_EQ(last_downstream_id_, *close.recipient_channel);

  // Reply
  ExpectSendOnServeChannelStream(wire::ChannelCloseMsg{
    .recipient_channel = *channel1,
  });
  ASSERT_OK(WriteMsg(wire::ChannelCloseMsg{
    .recipient_channel = *channel1,
  }));
}

TEST_F(HijackedModeTest, ServerClosesChannelAndDisconnectsEarly) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());

  SendChannelOpenConfirmation(*channel1);
  wire::ChannelOpenConfirmationMsg confirm;
  ASSERT_OK(ReadMsg(confirm));

  // Server-initiated channel close
  SendChannelMsgToDownstream(*channel1, wire::ChannelCloseMsg{});
  wire::ChannelCloseMsg close;
  ASSERT_OK(ReadMsg(close));
  ASSERT_EQ(last_downstream_id_, *close.recipient_channel);

  // Before the client can respond, the server disconnects early (it shouldn't do this, but there is
  // nothing stopping it)
  serve_channel_callbacks_[0]->onRemoteClose(Envoy::Grpc::Status::Canceled, "test error");

  // The channel should remain alive until the client responds, but the grpc client is gone so
  // there's nothing to forward. The channel should then be destroyed as normal
  ASSERT_OK(WriteMsg(wire::ChannelCloseMsg{
    .recipient_channel = *channel1,
  }));
}

TEST_F(HijackedModeTest, ClientClosesChannel) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());

  SendChannelOpenConfirmation(*channel1);
  wire::ChannelOpenConfirmationMsg confirm;
  ASSERT_OK(ReadMsg(confirm));

  // Client-initiated channel close
  ExpectSendOnServeChannelStream(wire::ChannelCloseMsg{
                                   .recipient_channel = *channel1,
                                 },
                                 true); // <- end_stream
  ASSERT_OK(WriteMsg(wire::ChannelCloseMsg{
    .recipient_channel = *channel1,
  }));
  wire::ChannelCloseMsg close;
  ASSERT_OK(ReadMsg(close));
  ASSERT_EQ(last_downstream_id_, *close.recipient_channel);
}

TEST_F(HijackedModeTest, HijackedMode_StreamDisconnectBeforeChannelOpen) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());

  // NOTE: status code Canceled is important here; this will not terminate the connection, only
  // Internal will.
  serve_channel_callbacks_[0]->onRemoteClose(Envoy::Grpc::Status::Canceled, "test error");

  // There should not be a channel close sent, since the channel was never fully opened. It should
  // instead send a ChannelOpenFailure.
  wire::ChannelOpenFailureMsg failure;
  ASSERT_OK(ReadMsg(failure));
  EXPECT_THAT(*failure.description, HasSubstr("test error"));
}

TEST_F(HijackedModeTest, HijackedMode_StreamDisconnectAfterChannelOpen) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());

  SendChannelOpenConfirmation(*channel1);
  wire::ChannelOpenConfirmationMsg confirm;
  ASSERT_OK(ReadMsg(confirm));

  // On an unexpected disconnect, the channel should be interrupted
  serve_channel_callbacks_[0]->onRemoteClose(Envoy::Grpc::Status::Canceled, "test non-internal error");

  wire::ChannelCloseMsg close;
  close.recipient_channel = confirm.recipient_channel;
  ASSERT_OK(ReadMsg(close));
}

TEST_F(HijackedModeTest, HijackedMode_StreamDisconnectWithInternalErrorAfterChannelOpen) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());

  SendChannelOpenConfirmation(*channel1);
  wire::ChannelOpenConfirmationMsg confirm;
  ASSERT_OK(ReadMsg(confirm));

  // On an internal error, terminate the connection.
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("test internal error"));
  serve_channel_callbacks_[0]->onRemoteClose(Envoy::Grpc::Status::Internal, "test internal error");

  wire::DisconnectMsg close;
  ASSERT_OK(ReadMsg(close));
  EXPECT_THAT(*close.description, HasSubstr("test internal error"));
}

TEST_F(HijackedModeTest, HijackedMode_StreamDisconnectAfterChannelOpenWithInterruptConfig) {
  ASSERT_OK(SetupHijackedMode());
  auto channel1 = StartChannel();
  ASSERT_OK(channel1.status());

  SendChannelOpenConfirmation(*channel1);
  wire::ChannelOpenConfirmationMsg confirm;
  ASSERT_OK(ReadMsg(confirm));

  auto channelMsg = std::make_unique<ChannelMessage>();
  SSHChannelControlAction action;
  *action.mutable_set_interrupt_options()->mutable_send_channel_data() = "goodbye world";
  ASSERT_TRUE(channelMsg->mutable_channel_control()->mutable_control_action()->PackFrom(action));
  serve_channel_callbacks_[0]->onReceiveMessage(std::move(channelMsg));

  // On an unexpected disconnect, the channel should be interrupted. Since there is an interrupt
  // config set, we should receive the configured channel data first before the channel close.
  serve_channel_callbacks_[0]->onRemoteClose(Envoy::Grpc::Status::Canceled, "test error");

  wire::ChannelDataMsg data;
  ASSERT_OK(ReadMsg(data));
  ASSERT_EQ("goodbye world"_bytes, *data.data);

  wire::ChannelCloseMsg close;
  close.recipient_channel = confirm.recipient_channel;
  ASSERT_OK(ReadMsg(close));
}

TEST_F(HijackedModeTest, HijackedMode_NoChannelRequest) {
  ASSERT_OK(SetupHijackedMode());
  // The ServeChannel stream is only started on a ChannelOpen request after auth success. If
  // none is sent no connection should be started.
}

TEST_F(HijackedModeTest, TcpipForwardRequestSuccess) {
  ASSERT_OK(SetupHijackedMode());

  ClientMessage expectedClientMsg;
  expectedClientMsg.mutable_global_request()->set_want_reply(true);
  auto* forwardRequest = expectedClientMsg.mutable_global_request()->mutable_tcpip_forward_request();
  forwardRequest->set_remote_address("test_address");
  forwardRequest->set_remote_port(0);

  EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(expectedClientMsg), false))
    .WillOnce([this](Buffer::InstancePtr&, bool) {
      // simulate the server responding
      auto response = std::make_unique<ServerMessage>();
      response->mutable_global_request_response()->set_success(true);
      response->mutable_global_request_response()->mutable_tcpip_forward_response()->set_server_port(1234);
      manage_stream_callbacks_->onReceiveMessage(std::move(response));
    });

  // This mimics the behavior of openssh client when the -R flag is used. The global request is sent
  // after UserAuthSuccess is received, and before ChannelOpen is sent.
  ASSERT_OK(WriteMsg(wire::GlobalRequestMsg{
    .want_reply = true,
    .request = wire::TcpipForwardMsg{
      .remote_address = "test_address"s,
      .remote_port = 0,
    },
  }));

  wire::GlobalRequestSuccessMsg actualReply;
  ASSERT_OK(ReadMsg(actualReply));
  ASSERT_OK(actualReply.resolve<wire::TcpipForwardResponseMsg>());

  wire::GlobalRequestSuccessMsg expectedReply{
    .response = wire::TcpipForwardResponseMsg{
      .server_port = 1234,
    },
  };
  ASSERT_EQ(expectedReply, actualReply);

  // The global request is sent to the management server before the channel open request,
  // but since the messages are not sent on the same grpc stream, the management server may
  // not receive the messages in the same order. To avoid a logic race, the server transport
  // will set the mode hint in the filter metadata when the channel is opened.
  EXPECT_OK(StartChannel(false, pomerium::extensions::ssh::MODE_TUNNEL_STATUS));
}

TEST_F(HijackedModeTest, TcpipForwardRequestSuccess_NoExtraData) {
  ASSERT_OK(SetupHijackedMode());

  ClientMessage expectedClientMsg;
  expectedClientMsg.mutable_global_request()->set_want_reply(true);
  auto* forwardRequest = expectedClientMsg.mutable_global_request()->mutable_tcpip_forward_request();
  forwardRequest->set_remote_address("test_address");
  forwardRequest->set_remote_port(1234);

  EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(expectedClientMsg), false))
    .WillOnce([this](Buffer::InstancePtr&, bool) {
      auto response = std::make_unique<ServerMessage>();
      response->mutable_global_request_response()->set_success(true);
      // no message-specific extra data
      manage_stream_callbacks_->onReceiveMessage(std::move(response));
    });

  ASSERT_OK(WriteMsg(wire::GlobalRequestMsg{
    .want_reply = true,
    .request = wire::TcpipForwardMsg{
      .remote_address = "test_address"s,
      .remote_port = 1234,
    },
  }));

  wire::GlobalRequestSuccessMsg expectedReply; // should be empty
  ASSERT_OK(ReadMsg(expectedReply));
  ASSERT_FALSE(expectedReply.response.has_value());
  ASSERT_FALSE(expectedReply.response.has_unknown_value());
}

TEST_F(HijackedModeTest, TcpipForwardRequestFailure) {
  ASSERT_OK(SetupHijackedMode());

  ClientMessage expectedClientMsg;
  expectedClientMsg.mutable_global_request()->set_want_reply(true);
  auto* forwardRequest = expectedClientMsg.mutable_global_request()->mutable_tcpip_forward_request();
  forwardRequest->set_remote_address("test_address");
  forwardRequest->set_remote_port(1234);

  EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(expectedClientMsg), false))
    .WillOnce([this](Buffer::InstancePtr&, bool) {
      auto response = std::make_unique<ServerMessage>();
      response->mutable_global_request_response()->set_success(false);
      manage_stream_callbacks_->onReceiveMessage(std::move(response));
    });

  ASSERT_OK(WriteMsg(wire::GlobalRequestMsg{
    .want_reply = true,
    .request = wire::TcpipForwardMsg{
      .remote_address = "test_address"s,
      .remote_port = 1234,
    },
  }));

  wire::GlobalRequestFailureMsg expectedReply;
  ASSERT_OK(ReadMsg(expectedReply));
}

TEST_F(HijackedModeTest, TcpipForwardRequestFailureWithDebugMessage) {
  ASSERT_OK(SetupHijackedMode());

  ClientMessage expectedClientMsg;
  expectedClientMsg.mutable_global_request()->set_want_reply(true);
  auto* forwardRequest = expectedClientMsg.mutable_global_request()->mutable_tcpip_forward_request();
  forwardRequest->set_remote_address("test_address");
  forwardRequest->set_remote_port(1234);

  EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(expectedClientMsg), false))
    .WillOnce([this](Buffer::InstancePtr&, bool) {
      auto response = std::make_unique<ServerMessage>();
      response->mutable_global_request_response()->set_success(false);
      response->mutable_global_request_response()->set_debug_message("test debug message");
      manage_stream_callbacks_->onReceiveMessage(std::move(response));
    });

  ASSERT_OK(WriteMsg(wire::GlobalRequestMsg{
    .want_reply = true,
    .request = wire::TcpipForwardMsg{
      .remote_address = "test_address"s,
      .remote_port = 1234,
    },
  }));

  wire::DebugMsg debugMsg;
  ASSERT_OK(ReadMsg(debugMsg));
  EXPECT_EQ("test debug message", *debugMsg.message);
  EXPECT_TRUE(debugMsg.always_display);

  wire::GlobalRequestFailureMsg expectedReply;
  ASSERT_OK(ReadMsg(expectedReply));
}

TEST_F(HijackedModeTest, TcpipForwardRequestInvalidServerMessage) {
  ASSERT_OK(SetupHijackedMode());

  ClientMessage expectedClientMsg;
  expectedClientMsg.mutable_global_request()->set_want_reply(true);
  expectedClientMsg.mutable_global_request()->mutable_tcpip_forward_request();

  EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(expectedClientMsg), false))
    .WillOnce([this](Buffer::InstancePtr&, bool) {
      auto response = std::make_unique<ServerMessage>();
      manage_stream_callbacks_->onReceiveMessage(std::move(response));
    });

  // this should fail at the message dispatcher level
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure(fmt::format("management server error: unexpected message received: {}",
                                                                     ServerMessage::MessageCase::MESSAGE_NOT_SET)));
  ASSERT_OK(WriteMsg(wire::GlobalRequestMsg{
    .want_reply = true,
    .request = wire::TcpipForwardMsg{},
  }));
}

TEST_F(HijackedModeTest, CancelTcpipForwardRequest) {
  ASSERT_OK(SetupHijackedMode());

  ClientMessage expectedClientMsg;
  expectedClientMsg.mutable_global_request()->set_want_reply(true);
  auto* forwardRequest = expectedClientMsg.mutable_global_request()->mutable_cancel_tcpip_forward_request();
  forwardRequest->set_remote_address("test_address");
  forwardRequest->set_remote_port(1234);

  EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(expectedClientMsg), false))
    .WillOnce([this](Buffer::InstancePtr&, bool) {
      auto response = std::make_unique<ServerMessage>();
      response->mutable_global_request_response()->set_success(true);
      manage_stream_callbacks_->onReceiveMessage(std::move(response));
    });

  ASSERT_OK(WriteMsg(wire::GlobalRequestMsg{
    .want_reply = true,
    .request = wire::CancelTcpipForwardMsg{
      .remote_address = "test_address"s,
      .remote_port = 1234,
    },
  }));

  wire::GlobalRequestSuccessMsg actualReply;
  ASSERT_OK(ReadMsg(actualReply));
  ASSERT_FALSE(actualReply.response.has_value());
  ASSERT_FALSE(actualReply.response.has_unknown_value());
}

// NOLINTBEGIN(readability-identifier-naming)
class HandoffTest : public ServerTransportTest {
public:
  absl::Status PrepareHandoff(const openssh::SSHKey& client_key) {
    RETURN_IF_NOT_OK(ReadExtInfo());

    RETURN_IF_NOT_OK(RequestUserAuthService());
    auto [authReq, clientMsg] = BuildUserAuthMessages(client_key);

    ExpectHandlePomeriumGrpcAuthRequestHijack(clientMsg);

    RETURN_IF_NOT_OK(WriteMsg(std::move(authReq)));
    wire::UserAuthSuccessMsg success;
    RETURN_IF_NOT_OK(ReadMsg(success));

    ChannelMessage metadataReq;
    (*metadataReq.mutable_metadata()->mutable_filter_metadata())["foo"] = Protobuf::Struct{};
    pomerium::extensions::ssh::FilterMetadata sshMetadata;
    sshMetadata.set_channel_id(100);
    EXPECT_TRUE((*metadataReq.mutable_metadata()->mutable_typed_filter_metadata())["com.pomerium.ssh"].PackFrom(sshMetadata));

    // when the downstream opens a channel, it should start a new stream
    wire::ChannelOpenMsg open;
    open.request = wire::SessionChannelOpenMsg{};
    open.sender_channel = 1;
    open.initial_window_size = wire::ChannelWindowSize;
    open.max_packet_size = wire::ChannelMaxPacketSize;
    {
      IN_SEQUENCE;
      ExpectSendOnServeChannelStream(metadataReq);
      ExpectSendOnServeChannelStream(open);
    }
    RETURN_IF_NOT_OK(WriteMsg(std::move(open)));
    return absl::OkStatus();
  }

  void SendChannelOpenConfirmation() {
    // bind the upstream channel to simulate the handoff
    ASSERT_OK(transport_.channelIdManager().bindChannelID(100,
                                                          PeerLocalID{
                                                            .channel_id = 2,
                                                            .local_peer = Peer::Upstream,
                                                          },
                                                          BindMode::Confirmed));
    auto channelMsg = std::make_unique<ChannelMessage>();
    auto confirmation = wire::ChannelOpenConfirmationMsg{
      .recipient_channel = 100,
      .sender_channel = 100,
      .initial_window_size = wire::ChannelWindowSize,
      .max_packet_size = wire::ChannelMaxPacketSize,
    };
    *channelMsg->mutable_raw_bytes()->mutable_value() = *wire::encodeTo<std::string>(confirmation);
    serve_channel_callbacks_[0]->onReceiveMessage(std::move(channelMsg));
  }

  ChannelMessage BuildHandOffChannelMessage(const openssh::SSHKey& client_key) {
    ChannelMessage ctrl;
    SSHChannelControlAction action;
    auto* handoff = action.mutable_hand_off();
    auto* downstreamInfo = handoff->mutable_downstream_channel_info();
    downstreamInfo->set_downstream_channel_id(1);
    downstreamInfo->set_internal_upstream_channel_id(100);
    downstreamInfo->set_channel_type("session");
    downstreamInfo->set_initial_window_size(wire::ChannelWindowSize);
    downstreamInfo->set_max_packet_size(wire::ChannelMaxPacketSize);
    auto* ptyInfo = handoff->mutable_downstream_pty_info();
    ptyInfo->set_term_env("xterm-256color");
    ptyInfo->set_height_rows(24);
    ptyInfo->set_width_columns(80);
    auto* allow = handoff->mutable_upstream_auth();
    allow->set_login_name("test");
    auto* upstream = allow->mutable_upstream();
    upstream->set_hostname("example");
    util::populateAuthContext(*allow->mutable_auth_context(), client_key);

    EXPECT_TRUE(ctrl.mutable_channel_control()->mutable_control_action()->PackFrom(action));
    return ctrl;
  }
};

// NOLINTEND(readability-identifier-naming)

TEST_F(HandoffTest, HandoffMode) {
  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);
  ASSERT_OK(PrepareHandoff(*clientKey));
  SendChannelOpenConfirmation();
  ExpectUpstreamConnectEvent();
  EXPECT_CALL(mock_connection_, readDisable(true));
  ExpectDecodingSuccess();
  ReceiveOnServeChannelStream(BuildHandOffChannelMessage(*clientKey));
  serve_channel_callbacks_[0]->onRemoteClose(Envoy::Grpc::Status::Canceled, "handoff");

  // any messages sent by the downstream after handoff should be forwarded
  EXPECT_CALL(server_codec_callbacks_,
              onDecodingSuccess(
                RequestCommonFrameWithMsg(wire::ChannelDataMsg{
                  .recipient_channel = 2,
                  .data = "hello world"_bytes,
                }))); // 1-arg overload
  ASSERT_OK(WriteMsg(wire::ChannelDataMsg{
    .recipient_channel = 100,
    .data = "hello world"_bytes,
  }));
}

TEST_F(HandoffTest, HandoffMode_Mirror) {
  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);
  ASSERT_OK(PrepareHandoff(*clientKey));
  SendChannelOpenConfirmation();
  ChannelMessage ctrl;
  SSHChannelControlAction action;
  auto* handoff = action.mutable_hand_off();
  auto* allow = handoff->mutable_upstream_auth();
  allow->set_login_name("test");
  allow->mutable_mirror_session();
  util::populateAuthContext(*allow->mutable_auth_context(), *clientKey);
  ASSERT_TRUE(ctrl.mutable_channel_control()->mutable_control_action()->PackFrom(action));
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("session mirroring feature not available"));
  ReceiveOnServeChannelStream(ctrl);
}

TEST_F(HandoffTest, HandoffMode_Internal) {
  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);
  ASSERT_OK(PrepareHandoff(*clientKey));
  SendChannelOpenConfirmation();
  ChannelMessage ctrl;
  SSHChannelControlAction action;
  auto* handoff = action.mutable_hand_off();
  auto* allow = handoff->mutable_upstream_auth();
  allow->set_login_name("test");
  allow->mutable_internal();
  util::populateAuthContext(*allow->mutable_auth_context(), *clientKey);
  ASSERT_TRUE(ctrl.mutable_channel_control()->mutable_control_action()->PackFrom(action));
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("received invalid handoff message: unexpected target: internal"));
  ReceiveOnServeChannelStream(ctrl);
}

TEST_F(HandoffTest, HandoffMode_StartHandoffBeforeChannelOpenConfirmation) {
  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);
  ASSERT_OK(PrepareHandoff(*clientKey));
  SSHChannelControlAction action;
  action.mutable_hand_off(); // any handoff message should trigger this error, contents don't matter
  ChannelMessage ctrl;
  ASSERT_TRUE(ctrl.mutable_channel_control()->mutable_control_action()->PackFrom(action));
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("handoff requested before channel open confirmation"));
  ReceiveOnServeChannelStream(ctrl);
}

TEST_F(HandoffTest, HandoffMode_StartDirectTcpipHandoffBeforeChannelOpenConfirmation) {
  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);
  ASSERT_OK(PrepareHandoff(*clientKey));
  ChannelMessage ctrl;
  SSHChannelControlAction action;
  action.mutable_hand_off()->mutable_upstream_auth()->mutable_upstream()->set_direct_tcpip(true);
  util::populateAuthContext(*action.mutable_hand_off()->mutable_upstream_auth()->mutable_auth_context(), *clientKey);

  auto* downstreamInfo = action.mutable_hand_off()->mutable_downstream_channel_info();
  downstreamInfo->set_downstream_channel_id(1);
  downstreamInfo->set_internal_upstream_channel_id(100);
  ASSERT_TRUE(ctrl.mutable_channel_control()->mutable_control_action()->PackFrom(action));

  ExpectUpstreamConnectEvent();
  ExpectDecodingSuccess(""); // empty host for direct-tcpip
  ReceiveOnServeChannelStream(ctrl);
  serve_channel_callbacks_[0]->onRemoteClose(Envoy::Grpc::Status::Canceled, "handoff");
}

TEST_F(HandoffTest, HandoffMode_StartDirectTcpipHandoffAfterChannelOpenConfirmation) {
  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);
  ASSERT_OK(PrepareHandoff(*clientKey));
  SendChannelOpenConfirmation();
  ChannelMessage ctrl;
  SSHChannelControlAction action;
  action.mutable_hand_off()->mutable_upstream_auth()->mutable_upstream()->set_direct_tcpip(true);
  util::populateAuthContext(*action.mutable_hand_off()->mutable_upstream_auth()->mutable_auth_context(), *clientKey);

  auto* downstreamInfo = action.mutable_hand_off()->mutable_downstream_channel_info();
  downstreamInfo->set_downstream_channel_id(1);
  downstreamInfo->set_internal_upstream_channel_id(100);
  ASSERT_TRUE(ctrl.mutable_channel_control()->mutable_control_action()->PackFrom(action));

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("direct-tcpip handoff requested after channel open confirmation"));
  ReceiveOnServeChannelStream(ctrl);
}

TEST_F(HandoffTest, HandoffMode_UpstreamConnectionFails) {
  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);
  ASSERT_OK(PrepareHandoff(*clientKey));
  SendChannelOpenConfirmation();

  EXPECT_CALL(mock_connection_, readDisable(true));
  EXPECT_CALL(server_codec_callbacks_, onDecodingSuccess(_, _)) // header frame overload
    .WillOnce(Invoke([this](RequestHeaderFramePtr frame, absl::optional<StartTime>) {
      GenericProxy::MockEncodingContext ctx;
      auto respHeader = transport_.respond(absl::UnavailableError("no_healthy_upstream"), "test", *frame);
      auto res = transport_.encode(*respHeader, ctx);
      EXPECT_OK(res);
    }));

  ReceiveOnServeChannelStream(BuildHandOffChannelMessage(*clientKey));
  serve_channel_callbacks_[0]->onRemoteClose(Envoy::Grpc::Status::Canceled, "handoff");
}

TEST_F(HandoffTest, HandoffMode_HandoffMsgMissingDownstreamChannelInfo) {
  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);
  ASSERT_OK(PrepareHandoff(*clientKey));

  SendChannelOpenConfirmation();

  ChannelMessage ctrl;
  SSHChannelControlAction action;
  auto* handoff = action.mutable_hand_off();
  auto* allow = handoff->mutable_upstream_auth();
  allow->set_login_name("test");
  auto* upstream = allow->mutable_upstream();
  *upstream->mutable_hostname() = "example";
  util::populateAuthContext(*allow->mutable_auth_context(), *clientKey);
  ASSERT_TRUE(ctrl.mutable_channel_control()->mutable_control_action()->PackFrom(action));

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("received invalid handoff message: missing downstream channel info"));
  ReceiveOnServeChannelStream(ctrl);
}

TEST_F(HandoffTest, HandoffMode_ConfigureChannelFilters) {
  EXPECT_CALL(channel_filter_factory_config_, createChannelFilterFactory)
    .WillOnce([&](const google::protobuf::Message& config, const Envoy::Server::Configuration::ServerFactoryContext&) {
      EXPECT_EQ("factory_config", dynamic_cast<const Envoy::Protobuf::StringValue&>(config).value());

      auto factory = std::make_unique<testing::NiceMock<MockChannelFilterFactory>>();
      EXPECT_CALL(*factory, createEmptyConfigProto)
        .WillOnce([] {
          return std::make_unique<Envoy::Protobuf::StringValue>();
        });
      return factory;
    });
  SetupChannelFilterManager();

  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);
  ASSERT_OK(PrepareHandoff(*clientKey));

  SendChannelOpenConfirmation();
  ExpectUpstreamConnectEvent();
  EXPECT_CALL(mock_connection_, readDisable(true));
  ExpectDecodingSuccess();

  auto msg = BuildHandOffChannelMessage(*clientKey);
  SSHChannelControlAction action;
  ASSERT_TRUE(msg.mutable_channel_control()->mutable_control_action()->UnpackTo(&action));
  auto* filter = action.mutable_hand_off()->mutable_upstream_auth()->mutable_upstream()->add_channel_filters();
  filter->set_name("test_channel_filter");
  Envoy::Protobuf::StringValue v;
  v.set_value("filter_config");
  ASSERT_TRUE(filter->mutable_typed_config()->PackFrom(v));
  ASSERT_TRUE(msg.mutable_channel_control()->mutable_control_action()->PackFrom(action));

  ReceiveOnServeChannelStream(msg);
  serve_channel_callbacks_[0]->onRemoteClose(Envoy::Grpc::Status::Canceled, "handoff");

  EXPECT_EQ(1, transport_.channelFilterManager().numConfiguredFilters());
  EXPECT_EQ(std::vector<std::string>{{"test_channel_filter"}},
            transport_.channelFilterManager().allFilterNames());
}

TEST_F(HandoffTest, HandoffMode_ConfigureChannelFiltersError) {
  EXPECT_CALL(channel_filter_factory_config_, createChannelFilterFactory)
    .WillOnce([&](const google::protobuf::Message& config, const Envoy::Server::Configuration::ServerFactoryContext&) {
      EXPECT_EQ("factory_config", dynamic_cast<const Envoy::Protobuf::StringValue&>(config).value());

      auto factory = std::make_unique<testing::NiceMock<MockChannelFilterFactory>>();
      EXPECT_CALL(*factory, createEmptyConfigProto)
        .WillOnce([] {
          return std::make_unique<Envoy::Protobuf::StringValue>();
        });
      return factory;
    });
  SetupChannelFilterManager();

  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);
  ASSERT_OK(PrepareHandoff(*clientKey));

  SendChannelOpenConfirmation();
  // Upstream connect event, readDisable(true), and decoding success should not occur

  auto msg = BuildHandOffChannelMessage(*clientKey);
  SSHChannelControlAction action;
  ASSERT_TRUE(msg.mutable_channel_control()->mutable_control_action()->UnpackTo(&action));
  auto* filter = action.mutable_hand_off()->mutable_upstream_auth()->mutable_upstream()->add_channel_filters();
  filter->set_name("test_channel_filter");
  Envoy::Protobuf::Int64Value v;
  v.set_value(1234);
  ASSERT_TRUE(filter->mutable_typed_config()->PackFrom(v));
  ASSERT_TRUE(msg.mutable_channel_control()->mutable_control_action()->PackFrom(action));

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure(HasSubstr("invalid channel filter config")));
  ReceiveOnServeChannelStream(msg);

  EXPECT_EQ(0, transport_.channelFilterManager().numConfiguredFilters());
  EXPECT_TRUE(transport_.channelFilterManager().allFilterNames().empty());
}

TEST_F(ServerTransportTest, SuccessfulUserAuth_MirrorMode) {
  auto state = std::make_shared<AuthInfo>();
  state->channel_mode = ChannelMode::Mirror;
#ifndef SSH_EXPERIMENTAL
  EXPECT_THROW_WITH_MESSAGE(transport_.initUpstream(state),
                            EnvoyException,
                            "mirroring not supported");
#else
  EXPECT_NO_THROW(transport_.initUpstream(state));
#endif
}

TEST_F(ServerTransportTest, PomeriumDisconnectsDuringAuth) {
  ASSERT_OK(ReadExtInfo());

  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);

  ASSERT_OK(RequestUserAuthService());
  auto [authReq, clientMsg] = BuildUserAuthMessages(*clientKey);

  EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(clientMsg), false))
    .WillOnce([this](Buffer::InstancePtr&, bool) {
      manage_stream_callbacks_->onRemoteClose(Envoy::Grpc::Status::Internal, "test error");
    });

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("management server error: test error"));
  ASSERT_OK(WriteMsg(std::move(authReq)));
}

TEST_F(ServerTransportTest, PomeriumDisconnectsDuringAuthWithPermissionDenied) {
  // PermissionDenied is a special case, it won't prepend the "management server error" prefix
  ASSERT_OK(ReadExtInfo());

  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);

  ASSERT_OK(RequestUserAuthService());
  auto [authReq, clientMsg] = BuildUserAuthMessages(*clientKey);

  EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(clientMsg), false))
    .WillOnce([this](Buffer::InstancePtr&, bool) {
      manage_stream_callbacks_->onRemoteClose(Envoy::Grpc::Status::PermissionDenied, "not authorized");
    });

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("not authorized"));
  ASSERT_OK(WriteMsg(std::move(authReq)));
}

TEST_F(ServerTransportTest, InvalidMessageReceived) {
  // Can't happen under normal circumstances, but still a possible error
  EXPECT_EQ(absl::InternalError("received invalid message: UserAuthRequest (50)"),
            transport_.handleMessage(wire::Message{wire::UserAuthRequestMsg{}}));
}

class ClientMessagesPostUserAuthTest : public ServerTransportTest,
                                       public testing::WithParamInterface<std::tuple<wire::Message, std::string_view>> {
  void SetUp() override {
    ServerTransportTest::SetUp();

    ASSERT_OK(ReadExtInfo());
    auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);

    ASSERT_OK(RequestUserAuthService());
    auto [authReq, clientMsg] = BuildUserAuthMessages(*clientKey);

    ExpectHandlePomeriumGrpcAuthRequestNormal(clientMsg);
    ExpectDecodingSuccess();
    ExpectUpstreamConnectEvent();

    ASSERT_OK(WriteMsg(std::move(authReq)));
  }
};

TEST_P(ClientMessagesPostUserAuthTest, ClientMessagesPostUserAuth) {
  // After user auth is complete:
  // - the client is allowed to make requests to the connection service
  // - the client is *not* allowed to make requests to the user auth service (at least currently)
  // - global requests will be forwarded to the upstream

  auto [msg, err] = GetParam();
  if (!err.empty()) {
    EXPECT_CALL(server_codec_callbacks_, onDecodingFailure(_))
      .WillOnce([err](std::string_view actual) {
        EXPECT_THAT(actual, HasSubstr(err));
      });
  } else {
    msg.visit(
      [this](wire::ChannelMsg auto const&) {
        EXPECT_CALL(server_codec_callbacks_, onDecodingFailure(_)); // common frame overload
      },
      [this](const wire::ChannelOpenMsg&) {
        EXPECT_CALL(server_codec_callbacks_, onDecodingSuccess(_));
      },
      [this](const wire::GlobalRequestMsg& req) {
        // we still handle HostKeysProve
        if (!req.request.holds_alternative<wire::HostKeysProveRequestMsg>()) {
          EXPECT_CALL(server_codec_callbacks_, onDecodingSuccess(_));
        }
      },
      [this](const wire::GlobalRequestSuccessMsg&) {
        EXPECT_CALL(server_codec_callbacks_, onDecodingSuccess(_));
      },
      [this](const wire::GlobalRequestFailureMsg&) {
        EXPECT_CALL(server_codec_callbacks_, onDecodingSuccess(_));
      },
      [](const auto&) {});
  }
  ASSERT_OK(WriteMsg(std::move(msg)));
  if (!err.empty()) {
    // for KexInitMsg, the server sends its KexInit reply before checking the algorithms
    if (msg.msg_type() == wire::SshMessageType::KexInit) {
      wire::KexInitMsg serverKexInit;
      ASSERT_OK(ReadMsg(serverKexInit));
    }
    wire::DisconnectMsg serverDisconnect;
    ASSERT_OK(ReadMsg(serverDisconnect));
    EXPECT_THAT(*serverDisconnect.description, HasSubstr(err));
    EXPECT_EQ(2 /*SSH2_DISCONNECT_PROTOCOL_ERROR*/, *serverDisconnect.reason_code);
  }
}

INSTANTIATE_TEST_SUITE_P(ClientMessagesPostUserAuth, ClientMessagesPostUserAuthTest,
                         testing::ValuesIn(std::vector<std::tuple<wire::Message, std::string_view>>{
                           {wire::ServiceRequestMsg{.service_name = "ssh-userauth"s}, "unexpected message received: ServiceRequest (5)"sv},
                           {wire::ServiceRequestMsg{.service_name = "ssh-connection"s}, "unexpected message received: ServiceRequest (5)"sv},
                           {wire::GlobalRequestMsg{.request = {wire::HostKeysProveRequestMsg{}}}, ""sv},
                           {wire::GlobalRequestMsg{}, ""sv},
                           {wire::GlobalRequestMsg{.request = {wire::HostKeysMsg{}}}, "unexpected global request: hostkeys-00@openssh.com"sv},
                           {wire::GlobalRequestSuccessMsg{}, ""sv},
                           {wire::GlobalRequestFailureMsg{}, ""sv},
                           {wire::IgnoreMsg{.data = "foo"_bytes}, ""sv},
                           {wire::DebugMsg{.message = "foo"s}, ""sv},
                           {wire::UnimplementedMsg{.sequence_number = 1234}, ""sv},
                           {wire::ExtInfoMsg{}, "unexpected message received: ExtInfo (7)"sv},
                           {wire::KexInitMsg{}, "no common algorithm for key exchange; client offered: []; server offered: [\"mlkem768x25519-sha256\", \"curve25519-sha256\", \"curve25519-sha256@libssh.org\"]"sv},

                           {wire::ServiceAcceptMsg{}, "unexpected message received: ServiceAccept (6)"sv},
                           {wire::NewKeysMsg{}, "unexpected message received: NewKeys (21)"sv},
                           {wire::UserAuthRequestMsg{}, "unexpected message received: UserAuthRequest (50)"sv},
                           {wire::UserAuthFailureMsg{}, "unexpected message received: UserAuthFailure (51)"sv},
                           {wire::UserAuthSuccessMsg{}, "unexpected message received: UserAuthSuccess (52)"sv},
                           {wire::UserAuthBannerMsg{}, "unexpected message received: UserAuthBanner (53)"sv},
                           {wire::ChannelOpenMsg{}, ""sv},
                           {wire::ChannelOpenConfirmationMsg{}, "received invalid ChannelOpenConfirmation message: unknown channel 0"sv},
                           {wire::ChannelOpenFailureMsg{}, "received invalid ChannelOpenFailure message: unknown channel 0"sv},
                           {wire::ChannelWindowAdjustMsg{}, "received message from Downstream for unknown channel 0: ChannelWindowAdjust"sv},
                           {wire::ChannelDataMsg{}, "received message from Downstream for unknown channel 0: ChannelData"sv},
                           {wire::ChannelExtendedDataMsg{}, "received message from Downstream for unknown channel 0: ChannelExtendedData"sv},
                           {wire::ChannelEOFMsg{}, "received message from Downstream for unknown channel 0: ChannelEOF"sv},
                           {wire::ChannelCloseMsg{}, "received message from Downstream for unknown channel 0: ChannelClose"sv},
                           {wire::ChannelRequestMsg{}, "received message from Downstream for unknown channel 0: ChannelRequest"sv},
                           {wire::ChannelSuccessMsg{}, "received message from Downstream for unknown channel 0: ChannelSuccess"sv},
                           {wire::ChannelFailureMsg{}, "received message from Downstream for unknown channel 0: ChannelFailure"sv},
                           {wire::PingMsg{}, ""sv},
                           {wire::PongMsg{}, ""sv},
                         }));

TEST_F(ServerTransportTest, EncodeEffectiveHeader) {
  ASSERT_OK(ReadExtInfo());
  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);

  ASSERT_OK(RequestUserAuthService());
  auto [authReq, clientMsg] = BuildUserAuthMessages(*clientKey);

  ExpectHandlePomeriumGrpcAuthRequestNormal(clientMsg);
  ExpectDecodingSuccess();
  ExpectUpstreamConnectEvent();
  ASSERT_OK(WriteMsg(std::move(authReq)));

  GenericProxy::MockEncodingContext ctx;
  SSHResponseCommonFrame frame(wire::IgnoreMsg{}, EffectiveHeader);

  EXPECT_CALL(server_codec_callbacks_, writeToConnection(_));
  ASSERT_OK(transport_.encode(frame, ctx).status());
}

TEST_F(ServerTransportTest, EncodeEffectiveHeaderSentinel) {
  ASSERT_OK(ReadExtInfo());
  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);

  ASSERT_OK(RequestUserAuthService());
  auto [authReq, clientMsg] = BuildUserAuthMessages(*clientKey);

  ExpectHandlePomeriumGrpcAuthRequestNormal(clientMsg);
  ExpectDecodingSuccess();
  ExpectUpstreamConnectEvent();
  ASSERT_OK(WriteMsg(std::move(authReq)));

  GenericProxy::MockEncodingContext ctx;
  SSHResponseCommonFrame frame(wire::IgnoreMsg{}, FrameTags(EffectiveHeader | Sentinel));

  ASSERT_OK(transport_.encode(frame, ctx).status());
}

TEST_F(ServerTransportTest, EncodeEffectiveHeaderEnablePingForwarding) {
  wire::ExtInfoMsg serverExtInfo;
  ASSERT_OK(ReadMsg(serverExtInfo));
  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);

  ASSERT_OK(RequestUserAuthService());
  auto [authReq, clientMsg] = BuildUserAuthMessages(*clientKey);

  ExpectHandlePomeriumGrpcAuthRequestNormal(clientMsg);
  ExpectDecodingSuccess();
  ExpectUpstreamConnectEvent();
  ASSERT_OK(WriteMsg(std::move(authReq)));

  // cheat: this is normally set by upstream user auth service
  transport_.authInfo().upstream_ext_info = serverExtInfo;

  GenericProxy::MockEncodingContext ctx;
  SSHResponseCommonFrame frame(wire::IgnoreMsg{}, EffectiveHeader);

  EXPECT_CALL(server_codec_callbacks_, writeToConnection(_));
  ASSERT_OK(transport_.encode(frame, ctx).status());
}

TEST_F(ServerTransportTest, EncodeEffectiveHeaderHandoffComplete) {
  ASSERT_OK(ReadExtInfo());

  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);

  ASSERT_OK(RequestUserAuthService());
  auto [authReq, clientMsg] = BuildUserAuthMessages(*clientKey);

  ExpectHandlePomeriumGrpcAuthRequestHijack(clientMsg);

  ASSERT_OK(WriteMsg(std::move(authReq)));
  wire::UserAuthSuccessMsg success;
  ASSERT_OK(ReadMsg(success));

  ChannelMessage metadataReq;
  (*metadataReq.mutable_metadata()->mutable_filter_metadata())["foo"] = Protobuf::Struct{};
  pomerium::extensions::ssh::FilterMetadata sshMetadata;
  sshMetadata.set_channel_id(transport_.channelIdManager().nextInternalIdForTest());
  ASSERT_TRUE((*metadataReq.mutable_metadata()->mutable_typed_filter_metadata())["com.pomerium.ssh"].PackFrom(sshMetadata));

  wire::ChannelOpenMsg open;
  open.request = wire::SessionChannelOpenMsg{};
  open.sender_channel = 1;
  open.initial_window_size = wire::ChannelWindowSize;
  open.max_packet_size = wire::ChannelMaxPacketSize;
  {
    IN_SEQUENCE;
    ExpectSendOnServeChannelStream(metadataReq);
    ExpectSendOnServeChannelStream(open);
  }
  ASSERT_OK(WriteMsg(std::move(open)));

  // bind the upstream channel to simulate the handoff
  ASSERT_OK(transport_.channelIdManager().bindChannelID(100,
                                                        PeerLocalID{
                                                          .channel_id = 2,
                                                          .local_peer = Peer::Upstream,
                                                        },
                                                        BindMode::Confirmed));
  auto channelMsg = std::make_unique<ChannelMessage>();
  auto confirmation = wire::ChannelOpenConfirmationMsg{
    .recipient_channel = 100,
    .sender_channel = 100,
    .initial_window_size = wire::ChannelWindowSize,
    .max_packet_size = wire::ChannelMaxPacketSize,
  };
  *channelMsg->mutable_raw_bytes()->mutable_value() = *wire::encodeTo<std::string>(confirmation);
  serve_channel_callbacks_[0]->onReceiveMessage(std::move(channelMsg));

  ExpectUpstreamConnectEvent();

  ChannelMessage ctrl;
  SSHChannelControlAction action;
  auto* allow = action.mutable_hand_off()->mutable_upstream_auth();
  allow->set_login_name("test");
  auto* upstream = allow->mutable_upstream();
  *upstream->mutable_hostname() = "example";
  util::populateAuthContext(*allow->mutable_auth_context(), *clientKey);
  auto* downstreamInfo = action.mutable_hand_off()->mutable_downstream_channel_info();
  downstreamInfo->set_downstream_channel_id(1);
  downstreamInfo->set_internal_upstream_channel_id(100);
  downstreamInfo->set_channel_type("session");
  downstreamInfo->set_initial_window_size(wire::ChannelWindowSize);
  downstreamInfo->set_max_packet_size(wire::ChannelMaxPacketSize);
  ASSERT_TRUE(ctrl.mutable_channel_control()->mutable_control_action()->PackFrom(action));
  EXPECT_CALL(mock_connection_, readDisable(true));
  ExpectDecodingSuccess();
  ReceiveOnServeChannelStream(ctrl);

  GenericProxy::MockEncodingContext ctx;
  SSHResponseCommonFrame frame(wire::IgnoreMsg{}, FrameTags(EffectiveHeader | Sentinel));

  EXPECT_CALL(mock_connection_, readDisable(false));
  ASSERT_OK(transport_.encode(frame, ctx).status());
}

TEST_F(ServerTransportTest, EncodeEffectiveCommon) {
  GenericProxy::MockEncodingContext ctx;
  SSHResponseCommonFrame frame(wire::IgnoreMsg{}, EffectiveCommon);
  EXPECT_CALL(server_codec_callbacks_, writeToConnection(_));
  ASSERT_OK(transport_.encode(frame, ctx).status());
}

class ServerTransportResponseCodeTest : public ServerTransportTest,
                                        public testing::WithParamInterface<std::tuple<std::string_view, uint32_t>> {};

TEST_P(ServerTransportResponseCodeTest, ResponseHeaderFrameFlags) {
  auto [msg, expectedCode] = GetParam();
  auto authInfo = std::make_shared<AuthInfo>();
  authInfo->stream_id = 1234;
  SetAuthInfo(authInfo);
  SSHRequestHeaderFrame mockHeaderFrame("example", 1234);
  auto status = absl::Status(absl::StatusCode::kInternal, msg);
  auto responseFrame = transport_.respond(status, "", mockHeaderFrame);
  // The header frame returned by respond() should have end_stream and drain_close set. This is
  // somewhat of a special case - the generic proxy framework requires at least end_stream set,
  // which we normally do not set for response header frames (they are required to be the first
  // frame sent to the downstream, but are usually not the last frame sent). respond() is called
  // by generic proxy in a few cases, e.g. if the upstream fails. In those cases, the frame must
  // have end_stream set, otherwise an error will be raised and the connection will stall.
  ASSERT_EQ(ResponseHeader, responseFrame->frameFlags().frameTags());
  ASSERT_EQ(1234, responseFrame->frameFlags().streamId());
  ASSERT_TRUE(responseFrame->frameFlags().endStream());
  ASSERT_TRUE(responseFrame->frameFlags().drainClose());

  auto dc = extractFrameMessage(*responseFrame);
  dc.visit(
    [&](const wire::DisconnectMsg& dc) {
      EXPECT_EQ(expectedCode, *dc.reason_code);
      EXPECT_EQ(statusToString(status), dc.description);
    },
    [](const auto&) {
      FAIL() << "wrong message type";
    });
}

TEST_P(ServerTransportResponseCodeTest, RespondAdditionalMessage) {
  auto [msg, expectedCode] = GetParam();
  auto authInfo = std::make_shared<AuthInfo>();
  authInfo->stream_id = 1234;
  SetAuthInfo(authInfo);
  SSHRequestHeaderFrame mockHeaderFrame("example", 1234);
  auto status = absl::Status(absl::StatusCode::kInternal, msg);
  auto responseFrame = transport_.respond(status, "additional message", mockHeaderFrame);
  auto dc = extractFrameMessage(*responseFrame);
  dc.visit(
    [&](const wire::DisconnectMsg& dc) {
      EXPECT_EQ(expectedCode, dc.reason_code);
      auto expectedMsg = fmt::format("{}: [additional message]", statusToString(status));
      EXPECT_EQ(expectedMsg, dc.description);
    },
    [](const auto&) {
      FAIL() << "wrong message type";
    });
}

INSTANTIATE_TEST_SUITE_P(ServerTransportResponseCode, ServerTransportResponseCodeTest,
                         testing::ValuesIn(std::vector<std::tuple<std::string_view, uint32_t>>{
                           {"cluster_not_found", SSH2_DISCONNECT_HOST_NOT_ALLOWED_TO_CONNECT},
                           {"route_not_found", SSH2_DISCONNECT_HOST_NOT_ALLOWED_TO_CONNECT},
                           {"cluster_maintain_mode", SSH2_DISCONNECT_SERVICE_NOT_AVAILABLE},
                           {"no_healthy_upstream", SSH2_DISCONNECT_SERVICE_NOT_AVAILABLE},
                           {"timeout", SSH2_DISCONNECT_CONNECTION_LOST},
                           {"local_reset", SSH2_DISCONNECT_CONNECTION_LOST},
                           {"connection_termination", SSH2_DISCONNECT_CONNECTION_LOST},
                           {"protocol_error", SSH2_DISCONNECT_PROTOCOL_ERROR},
                           {"anything else", SSH2_DISCONNECT_BY_APPLICATION},
                         }));

TEST_F(ServerTransportTest, HandleRekey) {
  ASSERT_OK(ReadExtInfo());
  ASSERT_OK(WriteMsg(auto(kex_init_)));

  wire::KexInitMsg serverKexInit;
  ASSERT_OK(ReadMsg(serverKexInit));
  HandshakeMagics magics{
    .client_version = "SSH-2.0-TestClient"_bytes,
    .server_version = "SSH-2.0-Envoy"_bytes,
    .client_kex_init = *wire::encodeTo<bytes>(kex_init_),
    .server_kex_init = *wire::encodeTo<bytes>(serverKexInit),
  };
  DirectionalPacketCipherFactoryRegistry reg;
  reg.registerType<Chacha20Poly1305CipherFactory>();
  Curve25519Sha256KexAlgorithmFactory f;
  auto kexAlg = f.create(&magics, &kex_algs_, client_host_key_.get());
  ASSERT_OK(WriteMsg(kexAlg->buildClientInit()));
  wire::Message serverEcdhReply;
  ASSERT_OK(ReadMsg(serverEcdhReply));
  // the test is over after this, ignore the cipher
  ASSERT_OK(kexAlg->handleClientRecv(serverEcdhReply).status());
  ASSERT_OK(WriteMsg(wire::NewKeysMsg{}));
  wire::NewKeysMsg serverNewKeys;
  ASSERT_OK(ReadMsg(serverNewKeys));
  ASSERT_EQ(0, output_buffer_.length()); // there should be no ExtInfo sent
}

class StreamTrackerConnectionCallbacksTest : public ServerTransportTest,
                                             public testing::WithParamInterface<Network::ConnectionEvent> {};

TEST_P(StreamTrackerConnectionCallbacksTest, TestDisconnectEvent) {
  ASSERT_OK(ReadExtInfo());

  auto clientKey = *openssh::SSHKey::generate(KEY_ED25519, 256);

  ASSERT_OK(RequestUserAuthService());
  auto [authReq, clientMsg] = BuildUserAuthMessages(*clientKey);

  EXPECT_CALL(mock_connection_, addConnectionCallbacks(_));
  ExpectHandlePomeriumGrpcAuthRequestNormal(clientMsg);
  ExpectDecodingSuccess();
  ExpectUpstreamConnectEvent();

  ASSERT_OK(WriteMsg(std::move(authReq)));

  auto st = StreamTracker::fromContext(server_factory_context_);
  auto streamId = transport_.streamId();
  // ensure the connection is tracked
  CHECK_CALLED({
    st->tryLock(streamId, [&](Envoy::OptRef<StreamContext> sc) {
      CALLED;
      ASSERT_TRUE(sc.has_value());
    });
  });

  // send a disconnect event (either local or remote should do the same thing)
  mock_connection_.raiseEvent(GetParam());

  // ensure the tracked connection was ended
  CHECK_CALLED({
    st->tryLock(streamId, [&](Envoy::OptRef<StreamContext> sc) {
      CALLED;
      ASSERT_FALSE(sc.has_value());
    });
  });

  // no-op Network::ConnectionCallbacks methods, for coverage only
  transport_.onAboveWriteBufferHighWatermark();
  transport_.onBelowWriteBufferLowWatermark();
}

INSTANTIATE_TEST_SUITE_P(StreamTrackerConnectionCallbacks, StreamTrackerConnectionCallbacksTest,
                         testing::Values(Network::ConnectionEvent::LocalClose,
                                         Network::ConnectionEvent::RemoteClose));

// Stores test objects which must exist longer than ServerTransportTest
class HandshakeTimeoutTestBase {
public:
  HandshakeTimeoutTestBase()
      : api_(Api::createApiForTest(time_system_)),
        dispatcher_(api_->allocateDispatcher("test_thread")) {}

  Envoy::Event::SimulatedTimeSystem time_system_;
  Envoy::Api::ApiPtr api_;
  Envoy::Event::DispatcherPtr dispatcher_;
};

// NOLINTBEGIN(readability-identifier-naming)
class HandshakeTimeoutTest : public HandshakeTimeoutTestBase, // base class order is important
                             public ServerTransportTest {
public:
  void SetUp() override {
    // ignore default setup
  }

  virtual void initialize() {
    // IMPORTANT: start the dispatcher's monotonic time at some value > 0. The default monotonic
    // time of 0 is not realistic and can result in tests not failing when they should for some
    // types of bugs.
    time_system_.setMonotonicTime(std::chrono::seconds{rand() % 1000});
    ENVOY_LOG_MISC(debug, "[test] initial monotonic time: {}", time_system_.monotonicTime().time_since_epoch());
    dispatcher_->updateApproximateMonotonicTime();

    ASSERT(initialize_called_ == false);
    initialize_called_ = true;
    transport_.setCodecCallbacks(server_codec_callbacks_);
    client_cipher_ = std::make_unique<PacketCipher>(std::make_unique<NoCipher>(), std::make_unique<NoCipher>());
    ON_CALL(server_codec_callbacks_, writeToConnection(_))
      .WillByDefault([this](Envoy::Buffer::Instance& buffer) {
        output_buffer_.move(buffer);
      });
    EXPECT_CALL(server_codec_callbacks_, writeToConnection(_))
      .Times(AnyNumber());
    ON_CALL(server_codec_callbacks_, connection())
      .WillByDefault(Return(makeOptRef<Network::Connection>(mock_connection_)));
    ON_CALL(mock_connection_, dispatcher())
      .WillByDefault(ReturnRef(*dispatcher_));
    EXPECT_CALL(server_codec_callbacks_, connection())
      .Times(AnyNumber());
    EXPECT_CALL(server_codec_callbacks_, onDecodingFailure)
      .Times(AtMost(1));

    transport_.onConnected();
    // check that the connection dispatcher is set after onConnected()
    ASSERT(transport_.connectionDispatcher().has_value());
    ASSERT(transport_.connectionDispatcher().ptr() != &mock_connection_.dispatcher_);
    ASSERT(transport_.connectionDispatcher().ptr() == dispatcher_.get());
  }

  using MockEventFn = testing::StrictMock<testing::MockFunction<void(std::string_view)>>;
  struct VersionExchangeMockFunctions {
    std::unique_ptr<MockEventFn> before_client_version_sent = std::make_unique<MockEventFn>();
    std::unique_ptr<MockEventFn> on_partial_client_version_sent = std::make_unique<MockEventFn>();
    std::unique_ptr<MockEventFn> before_client_version_complete = std::make_unique<MockEventFn>();
  };

  struct KeyExchangeMockFunctions {
    std::unique_ptr<MockEventFn> before_client_kex_init = std::make_unique<MockEventFn>();
    std::unique_ptr<MockEventFn> before_client_kex_alg_init = std::make_unique<MockEventFn>();
    std::unique_ptr<MockEventFn> before_client_new_keys = std::make_unique<MockEventFn>();
  };

  struct MockFunctions : VersionExchangeMockFunctions, KeyExchangeMockFunctions {};

  struct HandshakeOpts {
    [[clang::require_explicit_initialization]] bool expect_timeout;
    [[clang::require_explicit_initialization]] absl::AnyInvocable<void(MockFunctions& mocks)> setup;
  };

  void RunEventLoopNonBlock() {
    dispatcher_->run(Envoy::Event::Dispatcher::RunType::NonBlock);
  }

  void Handshake(HandshakeOpts&& opts) {
    ASSERT(initialize_called_);

    MockFunctions mocks;
    opts.setup(mocks);

    auto timedOut = std::make_shared<bool>(false);
    auto expectedTimeoutMsg = std::make_shared<std::string>("version exchange timed out"s);
    ON_CALL(server_codec_callbacks_, onDecodingFailure)
      .WillByDefault([timedOut, expectedTimeoutMsg](std::string_view msg) {
        EXPECT_EQ(*expectedTimeoutMsg, msg);
        *timedOut = true;
      });

    RunEventLoopNonBlock();
    mocks.before_client_version_sent->Call("before_client_version_sent");
    if (*timedOut) {
      EXPECT_TRUE(opts.expect_timeout) << "version exchange timed out unexpectedly";
      return;
    }

    input_buffer_.add("SSH-2.0-TestClient");
    transport_.decode(input_buffer_, false);

    RunEventLoopNonBlock();
    mocks.on_partial_client_version_sent->Call("on_partial_client_version_sent");
    if (*timedOut) {
      EXPECT_TRUE(opts.expect_timeout) << "version exchange timed out unexpectedly";
      return;
    }

    mocks.before_client_version_complete->Call("before_client_version_complete");
    if (*timedOut) {
      EXPECT_TRUE(opts.expect_timeout) << "version exchange timed out unexpectedly";
      return;
    }

    input_buffer_.add("\r\n");
    transport_.decode(input_buffer_, false);
    // On the previous call to decode, version exchange completes and key exchange starts, so a
    // future timeout message would now say that key exchange timed out. As an implementation
    // detail, if the version exchange times out with 0ms remaining it is considered valid, but the
    // key exchange that follows will start with a 0ms timeout which will fire on the next event
    // loop cycle.
    *expectedTimeoutMsg = "key exchange timed out";

    RunEventLoopNonBlock();
    if (*timedOut) {
      EXPECT_TRUE(opts.expect_timeout) << "version exchange timed out unexpectedly";
      return;
    }
    output_buffer_.drain(15);
    RunEventLoopNonBlock();

    KeyExchange({
      .client_initiates = false, // doesnt matter here
      .expect_timeout = opts.expect_timeout ? KexTimeout : NoTimeout,
      .setup = [all_mocks = std::move(mocks)](KeyExchangeMockFunctions& mocks) mutable {
        auto tmp = std::move(all_mocks);
        std::swap(static_cast<KeyExchangeMockFunctions&>(tmp), mocks); // replace the subobject
        // let tmp go out of scope to verify the version exchange mock expectations
      },
    });
  }

  enum TimeoutOption {
    NoTimeout,
    KexTimeout,
    AuthTimeout
  };
  struct KeyExchangeOpts {
    [[clang::require_explicit_initialization]] bool client_initiates;
    [[clang::require_explicit_initialization]] TimeoutOption expect_timeout;
    [[clang::require_explicit_initialization]] absl::AnyInvocable<void(KeyExchangeMockFunctions& mocks)> setup;
  };

  void KeyExchange(KeyExchangeOpts&& opts) {
    ASSERT(initialize_called_);

    KeyExchangeMockFunctions mocks;
    opts.setup(mocks);

    auto timedOut = std::make_shared<bool>(false);

    std::string expectedMsg;
    if (opts.expect_timeout == KexTimeout) {
      expectedMsg = "key exchange timed out";
    } else if (opts.expect_timeout == AuthTimeout) {
      expectedMsg = "user auth timed out";
    } else {
      expectedMsg = "(note: call to onDecodingFailure is unexpected, or EXPECT_CALL is missing WillOnce())";
    }
    ON_CALL(server_codec_callbacks_, onDecodingFailure)
      .WillByDefault([expectedMsg, timedOut](std::string_view msg) {
        EXPECT_EQ(expectedMsg, msg);
        *timedOut = true;
      });

    RunEventLoopNonBlock();
    mocks.before_client_kex_init->Call("before_client_kex_init");
    if (*timedOut) {
      EXPECT_TRUE(opts.expect_timeout != NoTimeout) << "key exchange timed out unexpectedly";
      return;
    }
    wire::KexInitMsg serverKexInit;
    if (opts.client_initiates) {
      RunEventLoopNonBlock();
      ASSERT_OK(WriteMsg(auto(kex_init_)));
      RunEventLoopNonBlock();
      ASSERT_OK(ReadMsg(serverKexInit));
      RunEventLoopNonBlock();
    } else {
      RunEventLoopNonBlock();
      ASSERT_OK(ReadMsg(serverKexInit));
      RunEventLoopNonBlock();
      ASSERT_OK(WriteMsg(auto(kex_init_)));
      RunEventLoopNonBlock();
    }

    HandshakeMagics magics{
      .client_version = "SSH-2.0-TestClient"_bytes,
      .server_version = "SSH-2.0-Envoy"_bytes,
      .client_kex_init = *wire::encodeTo<bytes>(kex_init_),
      .server_kex_init = *wire::encodeTo<bytes>(serverKexInit),
    };
    DirectionalPacketCipherFactoryRegistry reg;
    reg.registerType<Chacha20Poly1305CipherFactory>();
    Curve25519Sha256KexAlgorithmFactory f;
    auto kexAlg = f.create(&magics, &kex_algs_, client_host_key_.get());
    auto ourEcdhInit = kexAlg->buildClientInit();

    RunEventLoopNonBlock();
    mocks.before_client_kex_alg_init->Call("before_client_kex_alg_init");
    if (*timedOut) {
      EXPECT_TRUE(opts.expect_timeout != NoTimeout) << "key exchange timed out unexpectedly";
      return;
    }

    RunEventLoopNonBlock();
    ASSERT_OK(WriteMsg(auto(ourEcdhInit)));
    RunEventLoopNonBlock();
    wire::Message serverEcdhReply;
    ASSERT_OK(ReadMsg(serverEcdhReply));
    RunEventLoopNonBlock();
    auto r = *kexAlg->handleClientRecv(serverEcdhReply);
    if (current_session_id_.has_value()) {
      (*r)->session_id = *current_session_id_;
    } else {
      (*r)->session_id = (*r)->exchange_hash;
      current_session_id_ = (*r)->session_id;
    }
    RunEventLoopNonBlock();

    mocks.before_client_new_keys->Call("before_client_new_keys");
    if (*timedOut) {
      EXPECT_TRUE(opts.expect_timeout != NoTimeout) << "key exchange timed out unexpectedly";
      return;
    }

    RunEventLoopNonBlock();
    ASSERT_OK(WriteMsg(wire::NewKeysMsg{}));
    RunEventLoopNonBlock();
    wire::NewKeysMsg serverNewKeys;
    ASSERT_OK(ReadMsg(serverNewKeys));
    RunEventLoopNonBlock();

    client_cipher_ = makePacketCipherFromKexResult<ClientCodec>(reg, r->get());

    if (*timedOut) {
      EXPECT_TRUE(opts.expect_timeout != NoTimeout) << "key exchange timed out unexpectedly";
      return;
    }
    EXPECT_TRUE(opts.expect_timeout == NoTimeout) << "key exchange completed unexpectedly";
  }

  [[nodiscard]] auto AdvanceTimeAction(std::chrono::milliseconds duration) {
    return [this, duration] {
      AdvanceTime(duration);
    };
  }

  void AdvanceTime(std::chrono::milliseconds duration) {
    time_system_.advanceTimeAndRun(duration, *dispatcher_, Dispatcher::RunType::Block);
  }

private:
  bool initialize_called_{false};
};
// NOLINTEND(readability-identifier-naming)

TEST_F(HandshakeTimeoutTest, TestTimeoutBeforeAnyDataReceived) {
  initialize();
  Handshake({
    .expect_timeout = true,
    .setup = [this](MockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_version_sent, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout + 1s)));
    },
  });
}

TEST_F(HandshakeTimeoutTest, TestTimeoutBeforeVersionExchangeCompleted) {
  initialize();

  Handshake({
    .expect_timeout = true,
    .setup = [this](MockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_version_sent, Call);
      EXPECT_CALL(*mocks.on_partial_client_version_sent, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout + 1s)));
    },
  });
}

TEST_F(HandshakeTimeoutTest, TestExactTimeoutOnVersionExchangeCompleted) {
  initialize();

  // Test the version exchange completing during the exact event loop cycle in which it times out
  Handshake({
    .expect_timeout = true,
    .setup = [this](MockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_version_sent, Call);
      EXPECT_CALL(*mocks.on_partial_client_version_sent, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout - 1s)));
      EXPECT_CALL(*mocks.before_client_version_complete, Call)
        .WillOnce(InvokeWithoutArgs([&] {
          // advance time but dont run the event loop, otherwise the timeout will fire
          time_system_.advanceTimeAsyncImpl(1s);
          dispatcher_->updateApproximateMonotonicTime();
        }));
    },
  });
}
TEST_F(HandshakeTimeoutTest, TestTimeoutOnVersionExchangeCompleted) {
  initialize();

  // Test the version exchange completing during the exact event loop cycle in which it times out,
  // but the elapsed duration is slightly longer than the timeout
  Handshake({
    .expect_timeout = true,
    .setup = [this](MockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_version_sent, Call);
      EXPECT_CALL(*mocks.on_partial_client_version_sent, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout - 1s)));
      EXPECT_CALL(*mocks.before_client_version_complete, Call)
        .WillOnce(InvokeWithoutArgs([&] {
          // advance time but dont run the event loop, otherwise the timeout will fire
          time_system_.advanceTimeAsyncImpl(1001ms);
          dispatcher_->updateApproximateMonotonicTime();
        }));
    },
  });
}

TEST_F(HandshakeTimeoutTest, TestTimeoutBeforeClientKexInit) {
  initialize();

  Handshake({
    .expect_timeout = true,
    .setup = [this](MockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_version_sent, Call);
      EXPECT_CALL(*mocks.on_partial_client_version_sent, Call);
      EXPECT_CALL(*mocks.before_client_version_complete, Call);
      EXPECT_CALL(*mocks.before_client_kex_init, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout + 1s)));
    },
  });
}

TEST_F(HandshakeTimeoutTest, TestTimeoutBeforeClientKexAlgInit) {
  initialize();

  Handshake({
    .expect_timeout = true,
    .setup = [this](MockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_version_sent, Call);
      EXPECT_CALL(*mocks.on_partial_client_version_sent, Call);
      EXPECT_CALL(*mocks.before_client_version_complete, Call);
      EXPECT_CALL(*mocks.before_client_kex_init, Call);
      EXPECT_CALL(*mocks.before_client_kex_alg_init, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout + 1s)));
    },
  });
}

TEST_F(HandshakeTimeoutTest, TestTimeoutBeforeClientNewKeys) {
  initialize();

  Handshake({
    .expect_timeout = true,
    .setup = [this](MockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_version_sent, Call);
      EXPECT_CALL(*mocks.on_partial_client_version_sent, Call);
      EXPECT_CALL(*mocks.before_client_version_complete, Call);
      EXPECT_CALL(*mocks.before_client_kex_init, Call);
      EXPECT_CALL(*mocks.before_client_kex_alg_init, Call);
      EXPECT_CALL(*mocks.before_client_new_keys, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout + 1s)));
    },
  });
}

TEST_F(HandshakeTimeoutTest, TestKexCompleteBeforeTimeout) {
  initialize();

  // for completeness/sanity checking
  Handshake({
    .expect_timeout = false,
    .setup = [](MockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_version_sent, Call);
      EXPECT_CALL(*mocks.on_partial_client_version_sent, Call);
      EXPECT_CALL(*mocks.before_client_version_complete, Call);
      EXPECT_CALL(*mocks.before_client_kex_init, Call);
      EXPECT_CALL(*mocks.before_client_kex_alg_init, Call);
      EXPECT_CALL(*mocks.before_client_new_keys, Call);
    },
  });
}

TEST_F(HandshakeTimeoutTest, TestSingleDurationForInitialVersionAndKeyExchange) {
  initialize();

  // The initial version + key exchange should use one timeout, so e.g. if the version exchange
  // takes 5 seconds, then the key exchange has 5 seconds to complete. This is so that the
  // configured timeout really is the actual timeout and is not doubled, since there are separate
  // timers for version exchange and key exchange but not separate config options. In practice the
  // version exchange almost always completes immediately and the timer is only used if the client
  // is doing something unusual.

  Handshake({
    .expect_timeout = true,
    .setup = [this](MockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_version_sent, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout * 3 / 10)));
      EXPECT_CALL(*mocks.on_partial_client_version_sent, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout * 3 / 10)));
      EXPECT_CALL(*mocks.before_client_version_complete, Call);
      EXPECT_CALL(*mocks.before_client_kex_init, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout * 3 / 10)));
      EXPECT_CALL(*mocks.before_client_kex_alg_init, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout * 3 / 10))); // should time out here
    },
  });
}

TEST_F(HandshakeTimeoutTest, TestHandshakeTimeoutDisabled) {
  server_config_->mutable_handshake_timeout()->set_seconds(0); // explicitly set the timeout to 0

  initialize();

  Handshake({
    .expect_timeout = false,
    .setup = [this](MockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_version_sent, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout + 1s)));
      EXPECT_CALL(*mocks.on_partial_client_version_sent, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout + 1s)));
      EXPECT_CALL(*mocks.before_client_version_complete, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout + 1s)));
      EXPECT_CALL(*mocks.before_client_kex_init, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout + 1s)));
      EXPECT_CALL(*mocks.before_client_kex_alg_init, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout + 1s)));
      EXPECT_CALL(*mocks.before_client_new_keys, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout + 1s)));
    },
  });
}

TEST_F(HandshakeTimeoutTest, TestAuthTimer) {
  initialize();

  Handshake({
    .expect_timeout = false,
    .setup = [](MockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_version_sent, Call);
      EXPECT_CALL(*mocks.on_partial_client_version_sent, Call);
      EXPECT_CALL(*mocks.before_client_version_complete, Call);
      EXPECT_CALL(*mocks.before_client_kex_init, Call);
      EXPECT_CALL(*mocks.before_client_kex_alg_init, Call);
      EXPECT_CALL(*mocks.before_client_new_keys, Call);
    },
  });
  ASSERT_FALSE(HasFailure());
  ASSERT_OK(ReadExtInfo());

  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("user auth timed out"))
    .WillOnce(Return()); // make sure the previous default handler is not used

  AdvanceTime(DefaultAuthTimeout + 1s);
}

TEST_F(HandshakeTimeoutTest, TestKeyReExchangeBeforeAuthUsesAuthTimeout) {
  initialize();

  // The auth timeout is started immediately after the initial key exchange timeout is stopped, so
  // that the client can't just chain key re-exchanges forever.
  // The client _can_ do key re-exchange(s) immediately, each of which would have their own timeout,
  // but only until the auth timeout elapses.

  Handshake({
    .expect_timeout = false,
    .setup = [](MockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_version_sent, Call);
      EXPECT_CALL(*mocks.on_partial_client_version_sent, Call);
      EXPECT_CALL(*mocks.before_client_version_complete, Call);
      EXPECT_CALL(*mocks.before_client_kex_init, Call);
      EXPECT_CALL(*mocks.before_client_kex_alg_init, Call);
      EXPECT_CALL(*mocks.before_client_new_keys, Call);
    },
  });
  ASSERT_FALSE(HasFailure());
  ASSERT_OK(ReadExtInfo());

  auto authTimeout = DefaultAuthTimeout;
  auto numSeconds = std::chrono::seconds{authTimeout}.count();
  for (int i = 0; i < numSeconds - 1; i++) {
    ASSERT_FALSE(HasFailure());
    KeyExchange({
      .client_initiates = true,
      .expect_timeout = NoTimeout,
      .setup = [this](KeyExchangeMockFunctions& mocks) {
        EXPECT_CALL(*mocks.before_client_kex_init, Call);
        EXPECT_CALL(*mocks.before_client_kex_alg_init, Call);
        EXPECT_CALL(*mocks.before_client_new_keys, Call)
          .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(1s)));
      },
    });
  }
  ASSERT_FALSE(HasFailure());
  // there should be 1 second left in the auth timeout
  KeyExchange({
    .client_initiates = true,
    .expect_timeout = AuthTimeout,
    .setup = [this](KeyExchangeMockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_kex_init, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(2s)));
    },
  });
}

TEST_F(HandshakeTimeoutTest, TestKeyReExchangeTimeout) {
  // disable auth timeout to test key exchange timeout in isolation
  server_config_->mutable_auth_timeout()->set_seconds(0);

  initialize();

  // Test that each key re-exchange after the initial one has its own timeout. The timeout is the
  // same as the configured handshake timeout.

  Handshake({
    .expect_timeout = false,
    .setup = [this](MockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_version_sent, Call);
      EXPECT_CALL(*mocks.on_partial_client_version_sent, Call);
      EXPECT_CALL(*mocks.before_client_version_complete, Call);
      EXPECT_CALL(*mocks.before_client_kex_init, Call);
      EXPECT_CALL(*mocks.before_client_kex_alg_init, Call);
      EXPECT_CALL(*mocks.before_client_new_keys, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout - 1s)));
    },
  });
  ASSERT_FALSE(HasFailure());
  ASSERT_OK(ReadExtInfo());

  KeyExchange({
    .client_initiates = true,
    .expect_timeout = NoTimeout,
    .setup = [this](KeyExchangeMockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_kex_init, Call);
      EXPECT_CALL(*mocks.before_client_kex_alg_init, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout - 1s)));
      EXPECT_CALL(*mocks.before_client_new_keys, Call);
    },
  });
  ASSERT_FALSE(HasFailure());
  KeyExchange({
    .client_initiates = true,
    .expect_timeout = KexTimeout,
    .setup = [this](KeyExchangeMockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_kex_init, Call);
      EXPECT_CALL(*mocks.before_client_kex_alg_init, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout - 1s)));
      EXPECT_CALL(*mocks.before_client_new_keys, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(2s)));
    },
  });
}

TEST_F(HandshakeTimeoutTest, TestKeyReExchangeTimeout_BeforeKexAlgInit) {
  server_config_->mutable_auth_timeout()->set_seconds(0);

  initialize();

  Handshake({
    .expect_timeout = false,
    .setup = [](MockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_version_sent, Call);
      EXPECT_CALL(*mocks.on_partial_client_version_sent, Call);
      EXPECT_CALL(*mocks.before_client_version_complete, Call);
      EXPECT_CALL(*mocks.before_client_kex_init, Call);
      EXPECT_CALL(*mocks.before_client_kex_alg_init, Call);
      EXPECT_CALL(*mocks.before_client_new_keys, Call);
    },
  });
  ASSERT_FALSE(HasFailure());
  ASSERT_OK(ReadExtInfo());

  KeyExchange({
    .client_initiates = true,
    .expect_timeout = KexTimeout,
    .setup = [this](KeyExchangeMockFunctions& mocks) {
      EXPECT_CALL(*mocks.before_client_kex_init, Call);
      EXPECT_CALL(*mocks.before_client_kex_alg_init, Call)
        .WillOnce(InvokeWithoutArgs(AdvanceTimeAction(DefaultHandshakeTimeout + 1s)));
    },
  });
}

// NOLINTBEGIN(readability-identifier-naming)
class UserAuthTimeoutTest : public HandshakeTimeoutTest,
                            public testing::WithParamInterface<bool> {
public:
  void initialize() override {
    if (!auth_timeout_enabled_) {
      server_config_->mutable_auth_timeout()->set_seconds(0);
    }
    HandshakeTimeoutTest::initialize();
    Handshake({
      .expect_timeout = false,
      .setup = [](MockFunctions& mocks) {
        EXPECT_CALL(*mocks.before_client_version_sent, Call);
        EXPECT_CALL(*mocks.on_partial_client_version_sent, Call);
        EXPECT_CALL(*mocks.before_client_version_complete, Call);
        EXPECT_CALL(*mocks.before_client_kex_init, Call);
        EXPECT_CALL(*mocks.before_client_kex_alg_init, Call);
        EXPECT_CALL(*mocks.before_client_new_keys, Call);
      },
    });
    ASSERT_FALSE(HasFailure());
    ASSERT_OK(ReadExtInfo());

    ON_CALL(server_codec_callbacks_, onDecodingFailure("user auth timed out"))
      .WillByDefault(InvokeWithoutArgs([this] {
        auth_timed_out_ = true;
      }));

    RunEventLoopNonBlock();
    ASSERT_FALSE(auth_timed_out_);
  }

  // Checks that the auth timeout can occur in the current state
  AssertionResult AuthWillTimeOut() {
    RunEventLoopNonBlock();
    if (auth_timeout_enabled_) {
      if (auth_timed_out_) {
        return AssertionResult(false) << "expected user auth to time out after advancing time, but it has already timed out";
      }
      EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("user auth timed out"));
      AdvanceTime(DefaultAuthTimeout + 1s);
      return AssertionResult(auth_timed_out_ == true) << "expected user auth to time out, but it did not";
    } else {
      return AuthWillNotTimeOut() << " (note: running tests with auth timeout disabled)";
    }
  }

  // Checks that the auth timeout can not occur in the current state
  AssertionResult AuthWillNotTimeOut() {
    RunEventLoopNonBlock();
    if (auth_timed_out_) {
      return AssertionResult(false) << "expected user auth not to time out after advancing time, but it has already timed out";
    }
    AdvanceTime(DefaultAuthTimeout + 1s);
    return AssertionResult(auth_timed_out_ == false) << "expected user auth not to time out, but it did";
  }

  struct AuthSequenceOpts {
    absl::AnyInvocable<bool()> after_public_key_denied;
    absl::AnyInvocable<bool()> after_public_key_accepted;
    absl::AnyInvocable<bool()> after_info_request_sent;
    absl::AnyInvocable<void()> after_sequence_complete;
  };

  void AuthSequence(AuthSequenceOpts opts) {
    auto clientKey1 = *openssh::SSHKey::generate(KEY_ED25519, 256);
    auto clientKey2 = *openssh::SSHKey::generate(KEY_ED25519, 256);
    auto [authReq1, clientMsg1] = BuildUserAuthMessages(*clientKey1);
    auto [authReq2, clientMsg2] = BuildUserAuthMessages(*clientKey2);
    auto [kbdIntAuthReq, kbdIntClientMsg] = BuildKeyboardInteractiveUserAuthMessages();
    auto [kbdIntInfoResp, kbdIntInfoRespClientMsg] = BuildKeyboardInteractiveInfoResponseMessages();
    bool sentClientMsg1{};
    bool sentClientMsg2{};
    bool sentKbdIntClientMsg{};
    bool sentKbdIntInfoRespClientMsg{};

    {
      IN_SEQUENCE;

      EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(clientMsg1), false))
        .WillOnce([&](Buffer::InstancePtr&, bool) {
          sentClientMsg1 = true;
        });

      if (opts.after_public_key_accepted != nullptr) {

        EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(clientMsg2), false))
          .WillOnce([&](Buffer::InstancePtr&, bool) {
            sentClientMsg2 = true;
          });

        if (opts.after_info_request_sent != nullptr) {

          EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(kbdIntClientMsg), false))
            .Times(AtMost(1))
            .WillOnce([&](Buffer::InstancePtr&, bool) {
              sentKbdIntClientMsg = true;
            });

          if (opts.after_sequence_complete != nullptr) {

            EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(kbdIntInfoRespClientMsg), false))
              .Times(AtMost(1))
              .WillOnce([&](Buffer::InstancePtr&, bool) {
                sentKbdIntInfoRespClientMsg = true;
              });

            ExpectDecodingSuccess();

            ClientMessage upstreamConnectMsg{};
            upstreamConnectMsg.mutable_event()->mutable_upstream_connected();
            EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(upstreamConnectMsg), false))
              .Times(AtMost(1));

            // after the sequence is complete, advancing time will trigger channel stats events
            ClientMessage channelStatsMsg;
            channelStatsMsg.mutable_event()->mutable_channel_event()->mutable_channel_stats()->mutable_stats_list()->mutable_items();
            EXPECT_CALL(manage_stream_stream_, sendMessageRaw_(ProtoBufferStrictEq(channelStatsMsg), false))
              .Times(AnyNumber());
          }
        }
      }
    }

    RunEventLoopNonBlock();
    ASSERT_OK(RequestUserAuthService());
    RunEventLoopNonBlock();
    ASSERT_FALSE(auth_timed_out_);

    // client sends a public key
    ASSERT_OK(WriteMsg(std::move(authReq1)));
    ASSERT_TRUE(sentClientMsg1);

    // while waiting for the server's reply, the auth timer should be paused
    ASSERT_TRUE(AuthWillNotTimeOut());

    {
      // server replies to tell the client they must use a different key
      auto response = std::make_unique<ServerMessage>();
      auto* deny = response->mutable_auth_response()->mutable_deny();
      deny->add_methods("publickey");
      manage_stream_callbacks_->onReceiveMessage(std::move(response));
    }
    RunEventLoopNonBlock();
    ASSERT_FALSE(auth_timed_out_);

    ASSERT_TRUE(opts.after_public_key_denied != nullptr);
    if (!opts.after_public_key_denied()) {
      return;
    }
    RunEventLoopNonBlock();
    ASSERT_FALSE(auth_timed_out_);

    {
      wire::UserAuthFailureMsg msg;
      ASSERT_OK(ReadMsg(msg));
      EXPECT_EQ(string_list{"publickey"}, *msg.methods);
      EXPECT_FALSE(*msg.partial);
    }
    RunEventLoopNonBlock();
    ASSERT_FALSE(auth_timed_out_);

    // client sends a new key
    ASSERT_OK(WriteMsg(std::move(authReq2)));
    ASSERT_TRUE(sentClientMsg2);

    // while waiting for the server's reply, the auth timer should be paused
    ASSERT_TRUE(AuthWillNotTimeOut());
    RunEventLoopNonBlock();

    {
      // server replies to accept the public key and start a keyboard-interactive method
      auto response = std::make_unique<ServerMessage>();
      auto* deny = response->mutable_auth_response()->mutable_deny();
      deny->set_partial(true);
      deny->add_methods("keyboard-interactive");
      manage_stream_callbacks_->onReceiveMessage(std::move(response));
    }
    RunEventLoopNonBlock();
    ASSERT_FALSE(auth_timed_out_);

    ASSERT_TRUE(opts.after_public_key_accepted != nullptr);
    if (!opts.after_public_key_accepted()) {
      return;
    }
    RunEventLoopNonBlock();
    ASSERT_FALSE(auth_timed_out_);

    {
      wire::UserAuthFailureMsg msg;
      ASSERT_OK(ReadMsg(msg));
      EXPECT_EQ(string_list{"keyboard-interactive"}, *msg.methods);
      EXPECT_TRUE(*msg.partial);
    }
    RunEventLoopNonBlock();
    ASSERT_FALSE(auth_timed_out_);

    // client sends a keyboard-interactive request
    ASSERT_OK(WriteMsg(std::move(kbdIntAuthReq)));
    ASSERT_TRUE(sentKbdIntClientMsg);

    // while waiting for the server's reply, the auth timer should be paused
    ASSERT_TRUE(AuthWillNotTimeOut());

    {
      // server replies with the url prompt
      auto response = std::make_unique<ServerMessage>();
      auto* info = response->mutable_auth_response()->mutable_info_request();
      info->set_method("keyboard-interactive");
      pomerium::extensions::ssh::KeyboardInteractiveInfoPrompts prompts{};
      prompts.set_name("foo");
      prompts.set_instruction("bar");
      ASSERT_TRUE(info->mutable_request()->PackFrom(prompts));
      manage_stream_callbacks_->onReceiveMessage(std::move(response));
    }
    RunEventLoopNonBlock();
    ASSERT_FALSE(auth_timed_out_);

    ASSERT_TRUE(opts.after_info_request_sent != nullptr);
    if (!opts.after_info_request_sent()) {
      return;
    }
    RunEventLoopNonBlock();
    ASSERT_FALSE(auth_timed_out_);

    // client receives the info request
    {
      wire::UserAuthInfoRequestMsg req;
      ASSERT_OK(ReadMsg(req));
      ASSERT_EQ("foo"s, *req.name);
      ASSERT_EQ("bar"s, *req.instruction);
      ASSERT_TRUE(req.prompts->empty());
    }
    RunEventLoopNonBlock();
    ASSERT_FALSE(auth_timed_out_);

    // client sends info response
    ASSERT_OK(WriteMsg(std::move(kbdIntInfoResp)));
    RunEventLoopNonBlock();
    ASSERT_TRUE(sentKbdIntInfoRespClientMsg);

    // while waiting for the server's reply, the auth timer should be paused
    ASSERT_TRUE(AuthWillNotTimeOut());

    // server replies with the allow response
    {
      auto response = std::make_unique<ServerMessage>();
      auto* allow = response->mutable_auth_response()->mutable_allow();
      allow->set_login_name("test");
      auto* upstream = allow->mutable_upstream();
      upstream->set_hostname("example");
      util::populateAuthContext(*allow->mutable_auth_context(), *clientKey2);
      manage_stream_callbacks_->onReceiveMessage(std::move(response));
    }
    RunEventLoopNonBlock();

    // After receiving the allow response, the auth timer should be stopped
    ASSERT_TRUE(AuthWillNotTimeOut());

    ASSERT_TRUE(opts.after_sequence_complete != nullptr);
    opts.after_sequence_complete();
    RunEventLoopNonBlock();
    ASSERT_FALSE(auth_timed_out_);
  }

  bool auth_timed_out_{false};
  const bool auth_timeout_enabled_ = GetParam();
};
// NOLINTEND(readability-identifier-naming)

TEST_P(UserAuthTimeoutTest, TestAuthTimeoutAfterKex) {
  initialize();
  ASSERT_TRUE(AuthWillTimeOut());
}

TEST_P(UserAuthTimeoutTest, TestAuthTimeoutAfterUserAuthServiceRequest) {
  initialize();
  ASSERT_OK(RequestUserAuthService());
  ASSERT_TRUE(AuthWillTimeOut());
}

TEST_P(UserAuthTimeoutTest, TestAuthTimeoutAfterPublicKeyDenied) {
  initialize();

  AuthSequence({
    .after_public_key_denied = [this] {
      EXPECT_TRUE(AuthWillTimeOut());
      return false;
    },
  });
}

TEST_P(UserAuthTimeoutTest, TestAuthTimeoutAfterPublicKeyAccepted) {
  initialize();

  AuthSequence({
    .after_public_key_denied = [] { return true; },
    .after_public_key_accepted = [this] {
      EXPECT_TRUE(AuthWillTimeOut());
      return false; //
    },
  });
}

TEST_P(UserAuthTimeoutTest, TestAuthTimeoutAfterInfoRequestSent) {
  initialize();

  AuthSequence({
    .after_public_key_denied = [] { return true; },
    .after_public_key_accepted = [] { return true; },
    .after_info_request_sent = [this] {
      EXPECT_TRUE(AuthWillTimeOut());
      return false; //
    },
  });
}

TEST_P(UserAuthTimeoutTest, TestNoAuthTimeoutAfterAuthSequenceComplete) {
  initialize();

  AuthSequence({
    .after_public_key_denied = [] { return true; },
    .after_public_key_accepted = [] { return true; },
    .after_info_request_sent = [] { return true; },
    .after_sequence_complete = [] {},
  });

  EXPECT_TRUE(AuthWillNotTimeOut());
}

TEST_P(UserAuthTimeoutTest, TestServerSendsInvalidAllowResponse) {
  initialize();

  // Tests the sanity check that the server will never send an allow response while waiting on
  // the client

#if defined(NDEBUG) || defined(ENVOY_CONFIG_COVERAGE)
  // if the ENVOY_BUG doesn't abort, then onDecodingFailure will be called instead
  EXPECT_CALL(server_codec_callbacks_, onDecodingFailure("management server error: invalid auth response"))
    .WillOnce(Return());
#endif

  EXPECT_ENVOY_BUG(
    AuthSequence({
      .after_public_key_denied = [this] -> bool {
        auto response = std::make_unique<ServerMessage>();
        auto* allow = response->mutable_auth_response()->mutable_allow();
        allow->set_login_name("test");
        auto* upstream = allow->mutable_upstream();
        upstream->set_hostname("example");
        manage_stream_callbacks_->onReceiveMessage(std::move(response));

#if defined(NDEBUG) || defined(ENVOY_CONFIG_COVERAGE)
        // if the error is non-fatal then it will close the management server connection, eventually
        // calling terminate(), but the event loop has to run for that to be processed.
        dispatcher_->run(Envoy::Event::Dispatcher::RunType::Block);
        return false;
#else
        std::unreachable();
#endif
      },
    }),
    "unexpected AllowResponse received from the management server");
}

INSTANTIATE_TEST_SUITE_P(UserAuthTimeout, UserAuthTimeoutTest,
                         testing::Values(true, false),
                         TestParameterNames({"TimeoutEnabled", "TimeoutDisabled"}));

} // namespace test
} // namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec
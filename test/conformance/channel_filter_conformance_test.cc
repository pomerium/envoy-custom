#include "api/extensions/bootstrap/dynamic_extension_loader/dynamic_extension_loader.pb.h"
#include "source/extensions/filters/network/ssh/channel_filter.h"
#include "source/extensions/filters/network/ssh/wire/messages.h"
#include "test/extensions/filters/network/ssh/ssh_connection_driver.h"
#include "test/extensions/filters/network/ssh/ssh_task.h"
#include "test/test_common/status_utility.h"
#include "gtest/gtest.h"
#include <barrier>
#include <thread>
#include "test/extensions/filters/network/ssh/ssh_integration_test.h"
#include "test/test_common/registry.h"
#include "envoy/extensions/filters/network/generic_proxy/v3/generic_proxy.pb.h"

#include "test/conformance/channel_filter_conformance_test_config.h"
#include "test/test_common/test_common.h"

namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec {
namespace test {

enum SyncPoint {
  CreateEmptyConfigProto,
  CreateReadFilter,
  CreateWriteFilter,

  NumSyncPoints,
};

struct Synchronizer {
  Synchronizer(std::unordered_set<SyncPoint> enabled_sync_points, ptrdiff_t concurrency, bool once)
      : barriers_([&]<size_t... I>(std::index_sequence<I...>) {
          return std::array{std::barrier<std::function<void()>>{
            concurrency, [this, once] { setEnabled(I, !once); }}...};
        }(std::make_index_sequence<NumSyncPoints>())) {
    for (size_t i = 0; i < NumSyncPoints; i++) {
      enabled_[i] = enabled_sync_points.contains(static_cast<SyncPoint>(i));
    }
  }

  template <SyncPoint SP>
  void syncPoint() {
    if (enabled_[SP]) {
      ENVOY_LOG_MISC(info, "thread {} arrived at sync point {}", std::this_thread::get_id(), std::to_underlying(SP));
      barriers_[SP].arrive_and_wait();
      ENVOY_LOG_MISC(info, "thread {} resuming after sync point {}", std::this_thread::get_id(), std::to_underlying(SP));
    }
  }

private:
  void setEnabled(size_t index, bool enabled) {
    enabled_[index] = enabled;
  }
  std::array<bool, NumSyncPoints> enabled_;
  std::array<std::barrier<std::function<void()>>, NumSyncPoints> barriers_;
};

class ShimChannelFilterCallbacks : public ChannelFilterCallbacks {
public:
  ShimChannelFilterCallbacks(ChannelFilterCallbacks& base, ChannelFilterType type)
      : base_(base),
        type_(type) {}

  bool interruptChannel(absl::Status err) override {
    return base_.interruptChannel(std::move(err));
  }

  stream_id_t streamId() const override {
    return base_.streamId();
  }

  const AuthInfo& authInfo() const override {
    return base_.authInfo();
  }

  Envoy::Event::Dispatcher& connectionDispatcher() const override {
    return base_.connectionDispatcher();
  }

  ReadDisableHandlePtr connectionReadDisable() override {
    return base_.connectionReadDisable();
  }

  uint32_t channelId() const override {
    return base_.channelId();
  }

  std::optional<std::string_view> channelType() const override {
    return base_.channelType();
  }

  Stats::Scope& scope() const override {
    return base_.scope();
  }

  ChannelFilterType getFilterType() const { return type_; }

private:
  ChannelFilterCallbacks& base_;
  ChannelFilterType type_;
};

class ShimChannelFilter : private std::unique_ptr<ShimChannelFilterCallbacks>, // destroyed after ChannelFilter
                          public ChannelFilter,
                          public TestChannelFilter {
public:
  ShimChannelFilter(ChannelFilterPtr base, std::unique_ptr<ShimChannelFilterCallbacks> shim_callbacks,
                    ChannelFilterConformanceTestEventCallbacks& event_callbacks)
      : std::unique_ptr<ShimChannelFilterCallbacks>(std::move(shim_callbacks)),
        base_(std::move(base)),
        event_callbacks_(event_callbacks) {
    EXPECT_TRUE(event_callbacks_.onChannelFilterCreated(callbacks(), filterType()));
  }

  ~ShimChannelFilter() {
    EXPECT_TRUE(event_callbacks_.onChannelFilterDestroyed(callbacks(), *this));
  }

  absl::Status onMessageForward(const wire::Message& msg) override {
    auto stat = base_->onMessageForward(msg);
    if (!stat.ok()) {
      return stat;
    }
    event_callbacks_.onMessageForwarded(callbacks(), *this, msg);
    return absl::OkStatus();
  }

  ChannelFilterType filterType() override {
    return callbacks().getFilterType();
  }

  ShimChannelFilterCallbacks& callbacks() {
    return *std::unique_ptr<ShimChannelFilterCallbacks>::get();
  }

private:
  ChannelFilterPtr base_;
  ChannelFilterConformanceTestEventCallbacks& event_callbacks_;
};

class ShimChannelFilterFactory : public ChannelFilterFactory {
public:
  ShimChannelFilterFactory(std::unique_ptr<ChannelFilterFactory> base, Synchronizer& sync,
                           ChannelFilterConformanceTestEventCallbacks& event_callbacks)
      : base_(std::move(base)),
        event_callbacks_(event_callbacks),
        sync_(sync) {
  }

  ProtobufTypes::MessagePtr createEmptyConfigProto() override {
    sync_.syncPoint<CreateEmptyConfigProto>();
    return base_->createEmptyConfigProto();
  }

  absl::StatusOr<ChannelFilterPtr> createReadFilter(const google::protobuf::Message& config,
                                                    ChannelFilterCallbacks& channel_callbacks) override {
    sync_.syncPoint<CreateReadFilter>();
    auto shimCallbacks = std::make_unique<ShimChannelFilterCallbacks>(channel_callbacks, ReadFilter);
    auto filter = base_->createReadFilter(config, *shimCallbacks);
    if (!filter.ok()) {
      return filter.status();
    }
    auto shimFilter = std::make_unique<ShimChannelFilter>(std::move(filter).value(), std::move(shimCallbacks), event_callbacks_);
    return shimFilter;
  }

  absl::StatusOr<ChannelFilterPtr> createWriteFilter(const google::protobuf::Message& config,
                                                     ChannelFilterCallbacks& channel_callbacks) override {
    sync_.syncPoint<CreateWriteFilter>();
    auto shimCallbacks = std::make_unique<ShimChannelFilterCallbacks>(channel_callbacks, WriteFilter);
    auto filter = base_->createWriteFilter(config, *shimCallbacks);
    if (!filter.ok()) {
      return filter.status();
    }
    auto shimFilter = std::make_unique<ShimChannelFilter>(std::move(filter).value(), std::move(shimCallbacks), event_callbacks_);
    return shimFilter;
  }

private:
  std::optional<stream_id_t> stream_id_;
  std::unique_ptr<ChannelFilterFactory> base_;
  ChannelFilterConformanceTestEventCallbacks& event_callbacks_;

  Synchronizer& sync_;
};

class ShimChannelFilterFactoryConfig : public ChannelFilterFactoryConfig {
public:
  ShimChannelFilterFactoryConfig(ChannelFilterFactoryConfig* original, Synchronizer& sync,
                                 ChannelFilterConformanceTestEventCallbacks& event_callbacks)
      : event_callbacks_(event_callbacks),
        sync_(sync),
        original_(original) {
  }

  Envoy::ProtobufTypes::MessagePtr createEmptyConfigProto() override {
    return original_->createEmptyConfigProto();
  }

  std::string name() const override {
    return original_->name();
  }

  virtual ChannelFilterFactoryPtr createChannelFilterFactory(const google::protobuf::Message& config,
                                                             Envoy::Server::Configuration::ServerFactoryContext& context) override {
    auto base = original_->createChannelFilterFactory(config, context);
    return std::make_unique<ShimChannelFilterFactory>(std::move(base), sync_, event_callbacks_);
  }

private:
  ChannelFilterConformanceTestEventCallbacks& event_callbacks_;
  Synchronizer& sync_;
  ChannelFilterFactoryConfig* original_;
};

class ChannelFilterConformanceTest : public testing::Test,
                                     public ChannelFilterConformanceTestEventCallbacks,
                                     public ChannelFilterConformanceTestCallbacks,
                                     public SshIntegrationTest {
public:
  ChannelFilterConformanceTest(std::unordered_set<SyncPoint> enabled_sync_points, size_t concurrency, bool sync_once)
      : SshIntegrationTest({"upstream1"}, Envoy::Network::Address::IpVersion::v4),
        config_(newChannelFilterConformanceTestConfig()),
        thread_synchronizer_(enabled_sync_points, concurrency, sync_once) {
    config_->setTestCallbacks(*this);
  }

  ChannelFilterConformanceTest()
      : ChannelFilterConformanceTest({}, 0, false) {}

protected:
  void addExtraClusters(envoy::config::bootstrap::v3::Bootstrap& bootstrap) override {
    ConfigHelperShimImpl configHelperShim{config_helper_};
    config_->addExtraClusters(bootstrap, configHelperShim, localhost(), concurrency_);
  }

  void addExtraUpstreams() override {
    config_->addExtraUpstreams(*this);
  }

  void initialize() override {
    if ((config_->properties() & ChannelFilterConformanceTestConfig::RequiresTestParams) != 0) {
      ASSERT_TRUE(config_->testParams().has_value());
    }
    ConfigureExtensionLoader();
    // TODO: this part is copied from filter_manager_test.cc, it should be moved into the base integration test
    config_helper_.addConfigModifier([this](envoy::config::bootstrap::v3::Bootstrap& bootstrap) {
      for (auto& listener : *bootstrap.mutable_static_resources()->mutable_listeners()) {
        if (listener.name() != "ssh") {
          continue;
        }
        // make sure connections are each handled by a different worker, if multiple workers are
        // configured
        listener.mutable_connection_balance_config()->mutable_exact_balance();

        auto* filter = listener.mutable_filter_chains(0)->mutable_filters(0);
        ASSERT(filter->name() == "generic_proxy"); // sanity check

        envoy::extensions::filters::network::generic_proxy::v3::GenericProxy genericProxyConfig;
        ASSERT_TRUE(filter->typed_config().UnpackTo(&genericProxyConfig));

        pomerium::extensions::ssh::CodecConfig sshCodecConfig;
        ASSERT_TRUE(genericProxyConfig.codec_config().typed_config().UnpackTo(&sshCodecConfig));

        auto* factoryConfig = sshCodecConfig.add_enabled_channel_filter_factories();
        factoryConfig->set_name(config_->channelFilterName());

        auto factoryConfigMsg = config_->newChannelFilterFactoryConfig();
        ASSERT_TRUE(factoryConfigMsg != nullptr);
        ASSERT_TRUE(factoryConfig->mutable_typed_config()->PackFrom(*factoryConfigMsg));

        ASSERT_TRUE(genericProxyConfig.mutable_codec_config()->mutable_typed_config()->PackFrom(sshCodecConfig));

        ASSERT_TRUE(filter->mutable_typed_config()->PackFrom(genericProxyConfig));
        break;
      }
    });

    SshIntegrationTest::initialize();

    auto status = FetchAdminApiStatus();
    ASSERT_OK(status);
    ASSERT_TRUE(CheckExtensionLoaded(*status, config_->extensionId()));

    auto original = Registry::FactoryRegistry<ChannelFilterFactoryConfig>::getFactory(config_->channelFilterName());
    ASSERT(original != nullptr);
    shim_ = std::make_unique<ShimChannelFilterFactoryConfig>(original, thread_synchronizer_, *this);
    inject_ = std::make_unique<Registry::InjectFactory<ChannelFilterFactoryConfig>>(*shim_);

    config_->initialize();
  }

  void finalize() {
    config_->finalize();
  }

  testing::AssertionResult onChannelFilterCreated(ChannelFilterCallbacks& filter_callbacks, ChannelFilterType filter_type) override {
    absl::ReaderMutexLock lock(event_listeners_mu_);
    for (auto& listener : event_listeners_) {
      if (auto r = listener->onChannelFilterCreated(filter_callbacks, filter_type); !r) {
        return r;
      }
    }
    return testing::AssertionResult(true);
  }
  testing::AssertionResult onChannelFilterDestroyed(ChannelFilterCallbacks& filter_callbacks, TestChannelFilter& test_filter) override {
    absl::ReaderMutexLock lock(event_listeners_mu_);
    for (auto& listener : event_listeners_) {
      if (auto r = listener->onChannelFilterDestroyed(filter_callbacks, test_filter); !r) {
        return r;
      }
    }
    return testing::AssertionResult(true);
  }
  void onMessageForwarded(ChannelFilterCallbacks& filter_callbacks, TestChannelFilter& test_filter, const wire::Message& message) override {
    absl::ReaderMutexLock lock(event_listeners_mu_);
    for (auto& listener : event_listeners_) {
      listener->onMessageForwarded(filter_callbacks, test_filter, message);
    }
  }

  SshIntegrationTestApi& api() override {
    return *this;
  }
  void addEventCallbacks(ChannelFilterConformanceTestEventCallbacks& cbs) override {
    absl::WriterMutexLock lock(event_listeners_mu_);
    ASSERT(!event_listeners_.contains(&cbs));
    event_listeners_.insert(&cbs);
  }
  void removeEventCallbacks(ChannelFilterConformanceTestEventCallbacks& cbs) override {
    absl::WriterMutexLock lock(event_listeners_mu_);
    ASSERT(event_listeners_.contains(&cbs));
    event_listeners_.erase(&cbs);
  }

  void ConfigureExtensionLoader() {
    auto path = Envoy::TestEnvironment::runfilesPath(config_->extensionPath(), config_->workspaceName());
    config_helper_.addConfigModifier([=, this](envoy::config::bootstrap::v3::Bootstrap& bootstrap) {
      if (!bootstrap.bootstrap_extensions().empty()) {
        PANIC("test bug: ConfigureExtensionLoader called twice");
      }
      auto* ext = bootstrap.add_bootstrap_extensions();
      ext->set_name("envoy.bootstrap.dynamic_extension_loader");
      pomerium::extensions::dynamic_extension_loader::Config config;
      config.add_paths(path);
      auto filterExtConfig = config_->newExtensionConfig();
      if (filterExtConfig != nullptr) {
        ASSERT_TRUE((*config.mutable_extension_configs())[config_->extensionId()].PackFrom(*filterExtConfig));
      }
      ASSERT_TRUE(ext->mutable_typed_config()->PackFrom(config));
    });
  }

  absl::StatusOr<Envoy::Json::ObjectSharedPtr> FetchAdminApiStatus() {
    auto response = Envoy::IntegrationUtil::makeSingleRequest(
      lookupPort("admin"), "GET", "/dynamic_extensions/status",
      "", Envoy::Http::CodecType::HTTP1, version_);

    if (!response->complete()) {
      return absl::InternalError("admin api request failed");
    }
    return Envoy::Json::Factory::loadFromString(response->body());
  }

  AssertionResult CheckExtensionLoaded(Envoy::Json::ObjectSharedPtr status, std::string id) {
    auto obj = status->getObjectArray("loaded");
    if (!obj.ok()) {
      return AssertionFailure() << obj.status();
    }
    for (const auto& entry : *obj) {
      if (*entry->getString("id") == id) {
        return AssertionSuccess();
      }
    }
    return AssertionFailure() << "extension was not reported as loaded by the admin api";
  }

  AssertionResult WaitForUserAuthWithFilter(std::shared_ptr<SshConnectionDriver> driver) {
    return driver->waitForUserAuth("user", "upstream1", [this](pomerium::extensions::ssh::AllowResponse& allow) {
      ASSERT_TRUE(allow.has_upstream()); // sanity check
      auto* filterConfig = allow.mutable_upstream()->add_channel_filters();
      filterConfig->set_name(config_->channelFilterName());
      auto channelFilterConfig = config_->newChannelFilterConfig();
      ASSERT_TRUE(filterConfig->mutable_typed_config()->PackFrom(*channelFilterConfig));
    });
  }
  absl::StatusOr<std::shared_ptr<SshConnectionDriver>> StartDownstream() {
    auto driver = makeSshConnectionDriver();
    driver->connect();
    if (auto r = driver->waitForKex(); !r) {
      return absl::InternalError(r.message());
    }
    return driver;
  }

  struct TestOpts {
    std::vector<bytes> sendBytesOnExec;
  };

  virtual SshFakeUpstreamHandlerOpts NewFakeUpstreamHandlerOpts(TestOpts opts = {}) {
    auto sharedOpts = std::make_shared<TestOpts>(std::move(opts));
    auto onChannelOpenRequest = [sharedOpts](wire::ChannelOpenMsg&) -> ChannelMsgHandlerFunc {
      return [sharedOpts, sent_close = std::make_shared<bool>(false)](wire::ChannelMessage&& msg, ChannelCallbacks& callbacks) -> absl::Status {
        return msg.visit(
          [&](wire::ChannelRequestMsg& msg) {
            return msg.request.visit(
              [&](wire::PtyReqChannelRequestMsg&) {
                // todo: add test cases where these are rejected
                callbacks.sendMessageLocal(wire::ChannelSuccessMsg{
                  .recipient_channel = callbacks.channelId(),
                });
                return absl::OkStatus();
              },
              [&](wire::ExecChannelRequestMsg&) {
                callbacks.sendMessageLocal(wire::ChannelSuccessMsg{
                  .recipient_channel = callbacks.channelId(),
                });
                for (const auto& chunk : sharedOpts->sendBytesOnExec) {
                  callbacks.sendMessageLocal(wire::ChannelDataMsg{
                    .recipient_channel = callbacks.channelId(),
                    .data = chunk,
                  });
                }
                return absl::OkStatus();
              },
              [&](wire::ShellChannelRequestMsg&) {
                callbacks.sendMessageLocal(wire::ChannelSuccessMsg{
                  .recipient_channel = callbacks.channelId(),
                });
                return absl::OkStatus();
              },
              [&](auto&) {
                return absl::InternalError(fmt::format("not implemented: {}", msg.request_type()));
              });
          },
          [&](wire::ChannelDataMsg& msg) {
            callbacks.sendMessageLocal(wire::ChannelDataMsg{
              .recipient_channel = callbacks.channelId(),
              .data = msg.data,
            });
            return absl::OkStatus();
          },
          [&](wire::ChannelEOFMsg&) {
            // in this test the client sends eof to trigger upstream channel close
            if (!*sent_close) {
              *sent_close = true;
              callbacks.sendMessageLocal(wire::ChannelCloseMsg{
                .recipient_channel = callbacks.channelId(),
              });
            }
            return absl::OkStatus();
          },
          [&](wire::ChannelCloseMsg&) {
            if (!*sent_close) {
              *sent_close = true;
              callbacks.sendMessageLocal(wire::ChannelCloseMsg{
                .recipient_channel = callbacks.channelId(),
              });
            }
            return absl::OkStatus();
          },
          [&](auto&) {
            return absl::OkStatus();
          });
      };
    };

    return SshFakeUpstreamHandlerOpts{
      .on_channel_open_request = onChannelOpenRequest,
    };
  }

  AssertionResult CloseChannels(std::list<Tasks::Channel>& channels,
                                std::vector<std::pair<SshConnectionDriver&, UntypedTaskCallbacksHandle&>>& task_handles,
                                CloseMethod close_method) {
    std::vector<std::pair<SshConnectionDriver&, UntypedTaskCallbacksHandle&>> handles2;

    for (auto [channel, kv] : std::views::zip(channels, task_handles)) {
      if (channel.failed) {
        continue;
      }
      auto& driver = kv.first;
      switch (close_method) {
      case ChannelCloseByDownstream:
        handles2.emplace_back(
          driver,
          driver.createTask<Tasks::SendChannelCloseAndWait>()
            .start(channel));
        break;
      case ChannelCloseByUpstream:
        handles2.emplace_back(
          driver,
          driver.createTask<Tasks::SendChannelEOF>()
            .then(driver.createTask<Tasks::WaitForChannelCloseByPeer>())
            .start(channel));
        break;
      case ServerShutdown:
        handles2.emplace_back(
          driver,
          driver.createTask<Tasks::WaitForChannelCloseByPeer>()
            .start(channel));
        test_server_->server().dispatcher().post([server = &test_server_->server()] {
          server->shutdown();
        });
        break;
      }
    }
    return SshConnectionDriver::waitAll(std::move(handles2));
  }

  std::unique_ptr<ChannelFilterConformanceTestConfig> config_;
  Synchronizer thread_synchronizer_;
  std::unique_ptr<ShimChannelFilterFactoryConfig> shim_;
  std::unique_ptr<Registry::InjectFactory<ChannelFilterFactoryConfig>> inject_;

  absl::Mutex event_listeners_mu_;
  std::unordered_set<ChannelFilterConformanceTestEventCallbacks*> event_listeners_ ABSL_GUARDED_BY(event_listeners_mu_);
};

TEST_F(ChannelFilterConformanceTest, BasicStartup) {
  config_->setTestParams({
    .num_downstream_clients = NumClients(0),
    .num_channel_open_requests_per_client = NumChannels(0),
    .close_method = ServerShutdown,
  });
  initialize();
  finalize();
}

class ChannelFilterConformanceTestNormalSession : public testing::WithParamInterface<std::tuple<NumClients, NumChannels, CloseMethod>>,
                                                  public ChannelFilterConformanceTest {
public:
  ChannelFilterConformanceTestNormalSession()
      : ChannelFilterConformanceTest({},
                                     std::get<NumClients>(GetParam()), true) {
    concurrency_ = params_.num_downstream_clients;
    config_->setTestParams(params_);
  }

  void TearDown() override {
    config_->cleanup();
    cleanup();
  }

  TestParams params_{
    .num_downstream_clients = std::get<NumClients>(GetParam()),
    .num_channel_open_requests_per_client = std::get<NumChannels>(GetParam()),
    .close_method = std::get<CloseMethod>(GetParam()),
  };
};

TEST_P(ChannelFilterConformanceTestNormalSession, TestExec) {
  initialize();

  std::vector<std::shared_ptr<SshConnectionDriver>> drivers;
  for (int i = 0; i < params_.num_downstream_clients; i++) {
    ENVOY_LOG_MISC(info, "starting downstream client {}", i + 1);
    auto d = StartDownstream();
    EXPECT_OK(d);
    drivers.push_back(*d);
  }

  auto expectedData = randomBytes(randomInt<size_t>(4096, 16384), 'A', 'z');
  for (auto& driver : drivers) {
    EXPECT_TRUE(listenForSshConnection(
      NewFakeUpstreamHandlerOpts({
        .sendBytesOnExec = randomChunks(expectedData, randomInt<size_t>(100, 200)),
      }),
      0));
    EXPECT_TRUE(WaitForUserAuthWithFilter(driver));
  }

  ASSERT_FALSE(HasFailure());

  std::list<Tasks::Channel> channels;
  std::vector<std::pair<SshConnectionDriver&, UntypedTaskCallbacksHandle&>> handles;

  for (auto& driver : drivers) {
    for (int i = 0; i < params_.num_channel_open_requests_per_client; i++)
      if (i == 0 || (config_->properties() & ChannelFilterConformanceTestConfig::FilterDisallowsMultipleSessions) == 0) {
        auto execRequest = wire::ExecChannelRequestMsg{
          .command = "test"s,
        };
        handles.emplace_back(
          *driver,
          driver->createTask<Tasks::OpenSessionChannel>(i + 1)
            .saveOutput(&channels.emplace_back())
            .then(driver->createTask<Tasks::SendChannelRequestAndWait>(execRequest)
                    .then(driver->createTask<Tasks::ReceiveChannelData>(expectedData)))
            .start());
      } else {
        handles.emplace_back(
          *driver,
          driver->createTask<Tasks::OpenSessionChannel>(i + 1, Tasks::ExpectSuccess(false))
            .start());
      }
  }
  ASSERT_TRUE(SshConnectionDriver::waitAll(std::move(handles)));

  ASSERT_TRUE(CloseChannels(channels, handles, params_.close_method));

  for (auto& driver : drivers) {
    EXPECT_TRUE(driver->disconnect());
  }

  finalize();
}

TEST_P(ChannelFilterConformanceTestNormalSession, TestShell) {
  initialize();

  std::vector<std::shared_ptr<SshConnectionDriver>> drivers;
  for (int i = 0; i < params_.num_downstream_clients; i++) {
    ENVOY_LOG_MISC(info, "starting downstream client {}", i + 1);
    auto d = StartDownstream();
    EXPECT_OK(d);
    drivers.push_back(*d);
  }

  for (auto& driver : drivers) {
    EXPECT_TRUE(listenForSshConnection(NewFakeUpstreamHandlerOpts(), 0));
    EXPECT_TRUE(WaitForUserAuthWithFilter(driver));
  }

  ASSERT_FALSE(HasFailure());

  std::list<Tasks::Channel> channels; // using list here for stable pointers
  std::vector<std::pair<SshConnectionDriver&, UntypedTaskCallbacksHandle&>> handles;

  for (auto& driver : drivers) {
    for (int i = 0; i < params_.num_channel_open_requests_per_client; i++) {
      auto ptyRequest = wire::PtyReqChannelRequestMsg{
        .term_env = "xterm-256color"s,
        .width_columns = 80,
        .height_rows = 24,
      };
      auto shellRequest = wire::ShellChannelRequestMsg{};

      if (i == 0 || (config_->properties() & ChannelFilterConformanceTestConfig::FilterDisallowsMultipleSessions) == 0) {
        handles.emplace_back(
          *driver,
          driver->createTask<Tasks::OpenSessionChannel>(i + 1)
            .saveOutput(&channels.emplace_back())
            .then(driver->createTask<Tasks::SendChannelRequestAndWait>(ptyRequest)
                    .then(driver->createTask<Tasks::SendChannelRequestAndWait>(shellRequest)
                            .then(driver->createTask<Tasks::SendAndReceiveChannelData>(randomBytes(randomInt<size_t>(4096, 16384), 'A', 'z'),
                                                                                       randomInt<size_t>(10, 20)))))
            .start());
      } else {
        handles.emplace_back(
          *driver,
          driver->createTask<Tasks::OpenSessionChannel>(i + 1, Tasks::ExpectSuccess(false))
            .saveOutput(&channels.emplace_back())
            .start());
      }
    }
  }

  ASSERT_TRUE(SshConnectionDriver::waitAll(std::move(handles)));

  ASSERT_TRUE(CloseChannels(channels, handles, params_.close_method));

  for (auto& driver : drivers) {
    EXPECT_TRUE(driver->disconnect());
  }

  finalize();
}

// Things to test
// - create <1-4> clients with <1-4> shell channel(s) each, send channel data <c->s|c<-s|c<->s>, close <from client side|from server side|by shutdown>
// - client attempts <1-4> times to create a session channel but server rejects the channel open
// - client attempts <1-4> times to create a <shell|exec|subsystem> channel but server rejects the channel open
// - client attempts to send a second <shell|exec|subsystem> channel request after the first is accepted, which should be rejected by the upstream
// - client sends several channel requests in sequence before the server responds (this should check that the filter is tracking which request each reply corresponds to)

// Filter test options:
// - whether or not the filter allows multiple sessions

INSTANTIATE_TEST_SUITE_P(ChannelFilterConformanceTestNormalSessionTest, ChannelFilterConformanceTestNormalSession,
                         testing::Combine(
                           testing::Range(NumClients(1), NumClients(5)),
                           testing::Values(NumChannels(1), NumChannels(2), NumChannels(5)),
                           testing::Values(ChannelCloseByDownstream, ChannelCloseByUpstream, ServerShutdown)),
                         [](const testing::TestParamInfo<std::tuple<NumClients, NumChannels, CloseMethod>>& info) {
                           return fmt::format("{}_{}_{}", std::to_underlying(std::get<0>(info.param)),
                                              std::to_underlying(std::get<1>(info.param)),
                                              std::get<2>(info.param));
                         });
} // namespace test
} // namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec
#pragma once

#include "google/protobuf/message.h"
#include "envoy/config/bootstrap/v3/bootstrap.pb.h"
#include "test/extensions/filters/network/ssh/ssh_integration_common.h"
#include "gtest/gtest.h"

namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec {
namespace test {

enum NumClients : int {};
enum NumChannels : int {};
enum CloseMethod {
  ChannelCloseByDownstream,
  ChannelCloseByUpstream,
  ServerShutdown,
  // InterruptByPriorFilter
};

struct TestParams {
  NumClients num_downstream_clients;
  NumChannels num_channel_open_requests_per_client;
  CloseMethod close_method;
};

enum ChannelFilterType {
  ReadFilter = 0,
  WriteFilter = 1,
};

class TestChannelFilter {
public:
  virtual ~TestChannelFilter() = default;
  virtual ChannelFilterType filterType() PURE;
};

class ChannelFilterConformanceTestEventCallbacks {
public:
  virtual ~ChannelFilterConformanceTestEventCallbacks() = default;

  // Called when any channel filter is created. Implementation must be thread-safe and reentrant.
  virtual testing::AssertionResult onChannelFilterCreated(ChannelFilterCallbacks& filter_callbacks, ChannelFilterType filter_type) PURE;
  // Called when any channel filter is destroyed. Always called after onChannelFilterCreated for a
  // given filter instance. Implementation must be thread-safe and reentrant.
  virtual testing::AssertionResult onChannelFilterDestroyed(ChannelFilterCallbacks& filter_callbacks, TestChannelFilter& test_filter) PURE;

  virtual void onMessageForwarded(ChannelFilterCallbacks& filter_callbacks, TestChannelFilter& test_filter, const wire::Message& message) PURE;
};

class ChannelFilterConformanceTestCallbacks {
public:
  virtual ~ChannelFilterConformanceTestCallbacks() = default;

  virtual SshIntegrationTestApi& api() PURE;
  virtual void addEventCallbacks(ChannelFilterConformanceTestEventCallbacks& cbs) PURE;
  virtual void removeEventCallbacks(ChannelFilterConformanceTestEventCallbacks& cbs) PURE;
};

class ChannelFilterConformanceTestConfig {
public:
  virtual ~ChannelFilterConformanceTestConfig() = default;

  virtual void setTestParams(const TestParams& params) {
    test_params_ = params;
  }
  virtual void setTestCallbacks(ChannelFilterConformanceTestCallbacks& callbacks) {
    test_callbacks_ = callbacks;
  }
  Envoy::OptRef<const TestParams> testParams() const {
    if (!test_params_.has_value()) {
      return std::nullopt;
    }
    return *test_params_;
  }
  ChannelFilterConformanceTestCallbacks& testCallbacks() const {
    return *test_callbacks_;
  }

  virtual std::string extensionId() const PURE;
  virtual std::string extensionPath() const PURE;
  virtual std::string channelFilterName() const PURE;
  virtual std::string workspaceName() const PURE;

  virtual void addExtraClusters(envoy::config::bootstrap::v3::Bootstrap& bootstrap, ConfigHelperShim& config_helper, const std::string& localhost, uint32_t concurrency) PURE;
  virtual void addExtraUpstreams(AddExtraFakeUpstreamApi& api) PURE;
  virtual void initialize() PURE; // runs after SshIntegrationTest::initialize()
  virtual void finalize() PURE;   // called before the end of each test case, before TearDown/cleanup
  virtual void cleanup() PURE;    // runs before SshIntegrationTest::cleanup(), during TearDown

  virtual std::unique_ptr<google::protobuf::Message> newExtensionConfig() PURE;
  virtual std::unique_ptr<google::protobuf::Message> newChannelFilterFactoryConfig() PURE;
  virtual std::unique_ptr<google::protobuf::Message> newChannelFilterConfig() PURE;

  enum TestProperties : uint32_t {
    RequiresTestParams = 1 << 0,
    FilterDisallowsMultipleSessions = 1 << 1,
  };

  virtual TestProperties properties() const PURE;

private:
  std::optional<TestParams> test_params_;
  Envoy::OptRef<ChannelFilterConformanceTestCallbacks> test_callbacks_;
};
constexpr ChannelFilterConformanceTestConfig::TestProperties
operator|(ChannelFilterConformanceTestConfig::TestProperties lhs, ChannelFilterConformanceTestConfig::TestProperties rhs) {
  return static_cast<ChannelFilterConformanceTestConfig::TestProperties>(std::to_underlying(lhs) | std::to_underlying(rhs));
}

constexpr ChannelFilterConformanceTestConfig::TestProperties
operator&(ChannelFilterConformanceTestConfig::TestProperties lhs, ChannelFilterConformanceTestConfig::TestProperties rhs) {
  return static_cast<ChannelFilterConformanceTestConfig::TestProperties>(std::to_underlying(lhs) & std::to_underlying(rhs));
}

extern std::unique_ptr<ChannelFilterConformanceTestConfig> newChannelFilterConformanceTestConfig();

} // namespace test
} // namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec

DECL_BASIC_ENUM_FORMATTER(Envoy::Extensions::NetworkFilters::GenericProxy::Codec::test::CloseMethod);

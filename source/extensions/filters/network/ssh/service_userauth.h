#pragma once

#include <tuple>

#include "source/extensions/filters/network/ssh/wire/messages.h"
#include "source/extensions/filters/network/ssh/grpc_client_impl.h"
#include "source/extensions/filters/network/ssh/service.h"
#include "source/extensions/filters/network/ssh/transport.h"
#include "source/extensions/filters/network/ssh/openssh.h"

namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec {

// TODO: configurable?
static constexpr int MaxFailedAuthAttempts = 6; // DEFAULT_AUTH_FAIL_MAX (openssh/servconf.h)
static constexpr int MaxAllowedAuthRequests = 40;
// Upstream servers count every rejected key toward MaxAuthTries, and tools such as fail2ban can
// block our address after a few of them.
static constexpr size_t MaxUpstreamAuthAttempts = 3;

// (algorithm, key type, key size in bits)
using key_params_t = std::tuple<std::string, sshkey_types, uint32_t>;

// Ordered by preference. Ed25519 comes before ECDSA because older OpenSSH servers advertise
// algorithms that their PubkeyAcceptedAlgorithms setting rejects, and some accept only Ed25519.
const std::vector<key_params_t> SupportedUpstreamKeyParams = {
  {"ssh-mldsa44-ed25519-cert", KEY_MLDSA44_ED25519, 512},
  {"ssh-ed25519-cert-v01@openssh.com", KEY_ED25519, 256},
  {"ecdsa-sha2-nistp384-cert-v01@openssh.com", KEY_ECDSA, 384},
  {"ecdsa-sha2-nistp256-cert-v01@openssh.com", KEY_ECDSA, 256},
  {"ecdsa-sha2-nistp521-cert-v01@openssh.com", KEY_ECDSA, 521},
  {"rsa-sha2-512-cert-v01@openssh.com", KEY_RSA, 2048},
  {"rsa-sha2-256-cert-v01@openssh.com", KEY_RSA, 2048},
};
const key_params_t DefaultUpstreamKeyParams = SupportedUpstreamKeyParams[0];

class UserAuthService : public virtual Service,
                        public Logger::Loggable<Logger::Id::filter> {
public:
  std::string name() override { return "ssh-userauth"; };
  UserAuthService(TransportCallbacks& callbacks, Api::Api& api)
      : transport_(callbacks), api_(api) {};

protected:
  TransportCallbacks& transport_;
  Api::Api& api_;
  Envoy::OptRef<MessageDispatcher<wire::Message>> msg_dispatcher_;
};

class DownstreamUserAuthService : public UserAuthService,
                                  public StreamMgmtServerMessageHandler {
public:
  DownstreamUserAuthService(TransportCallbacks& callbacks, Api::Api& api)
      : UserAuthService(callbacks, api),
        transport_(dynamic_cast<DownstreamTransportCallbacks&>(callbacks)) {}

  void registerMessageHandlers(SshMessageDispatcher& dispatcher) override;
  absl::Status handleMessage(wire::Message&& msg) override;

  void registerMessageHandlers(StreamMgmtServerMessageDispatcher& dispatcher) override;
  absl::Status handleMessage(Grpc::ResponsePtr<ServerMessage>&& message) override;

  void startAuthTimer(std::chrono::milliseconds duration);

private:
  void onAuthTimeout();
  void setIsWaitingForManagementServer(bool is_pending);

  DownstreamTransportCallbacks& transport_;
  std::optional<std::string> pending_service_auth_;
  int auth_request_count_{};
  int auth_failure_count_{};
  bool none_auth_handled_{};
  bool waiting_for_management_server_{};

  std::chrono::milliseconds auth_time_budget_{};
  MonotonicTime auth_timer_start_;
  Envoy::Event::TimerPtr auth_timer_;
};

class UpstreamUserAuthService final : public UserAuthService,
                                      public UpstreamService {
public:
  UpstreamUserAuthService(TransportCallbacks& callbacks, Api::Api& api);
  void registerMessageHandlers(SshMessageDispatcher& dispatcher) override;
  absl::Status handleMessage(wire::Message&& msg) override;
  absl::Status requestService() override;
  absl::Status onServiceAccepted() override;

private:
  std::vector<key_params_t> getUpstreamKeyParams();
  absl::Status sendUserAuthRequest();

  openssh::SSHKeySharedPtr user_ca_key_;
  std::vector<key_params_t> untried_key_params_;
  std::unique_ptr<wire::UserAuthRequestMsg> pending_req_;
  bool ext_info_received_{};
};

namespace detail {
std::pair<std::string_view, std::string_view> splitUsername(std::string_view in);
} // namespace detail

} // namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec
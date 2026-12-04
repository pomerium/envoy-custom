#pragma once

#include "source/common/types.h"
#include "source/extensions/filters/network/ssh/kex_alg.h"
#include "openssl/curve25519.h"
#include "source/extensions/filters/network/ssh/wire/messages.h"

namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec {

static constexpr auto kexAlgoSntrup761x25519 = "sntrup761x25519-sha512";

struct HybridSntrup761Curve25519Keypair {
  fixed_bytes<1763> sntrup761_priv;
  fixed_bytes<X25519_PRIVATE_KEY_LEN> curve25519_priv;
  fixed_bytes<1158 + X25519_PUBLIC_VALUE_LEN> pub;
};

// Implements https://datatracker.ietf.org/doc/html/rfc9941
class Sntrup761x25519KexAlgorithm : public KexAlgorithm {
public:
  using KexAlgorithm::KexAlgorithm;

  absl::StatusOr<std::optional<KexResultSharedPtr>> handleServerRecv(wire::Message& msg) override;
  absl::StatusOr<std::optional<KexResultSharedPtr>> handleClientRecv(wire::Message& msg) override;
  wire::Message buildClientInit() override;
  const MessageTypeList& clientInitMessageTypes() const override;
  wire::Message buildServerReply(const KexResult& res) override;
  const MessageTypeList& serverReplyMessageTypes() const override;

  constexpr HashFunction hash_algorithm() const override { return SHA512; }
  constexpr SharedSecretEncoding shared_secret_encoding() const override { return SharedSecretEncoding::String; }

private:
  HybridSntrup761Curve25519Keypair client_keypair_{};
};

class Sntrup761x25519KexAlgorithmFactory : public KexAlgorithmFactory {
public:
  std::vector<std::pair<std::string, priority_t>> names() const override {
    return {{kexAlgoSntrup761x25519, 0}};
  }

  std::unique_ptr<KexAlgorithm> create(
    const HandshakeMagics* magics,
    const Algorithms* algs,
    const openssh::SSHKey* signer) const override {
    return std::make_unique<Sntrup761x25519KexAlgorithm>(magics, algs, signer);
  }
};
} // namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec
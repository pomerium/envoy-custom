#pragma once

#include <cstdint>
#include <cstddef>
#include <memory>
#include <string>

#include "source/common/factory.h"
#include "source/common/status.h"
#include "source/extensions/filters/network/ssh/wire/common.h"
#include "source/extensions/filters/network/ssh/wire/encoding.h"
#include "source/extensions/filters/network/ssh/wire/messages.h"
#include "source/extensions/filters/network/ssh/openssh.h"

namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec {

struct HandshakeMagics {
  bytes client_version;
  bytes server_version;
  bytes client_kex_init;
  bytes server_kex_init;

  void encode(Envoy::Buffer::Instance& buffer) const {
    wire::write_opt<wire::LengthPrefixed>(buffer, client_version);
    wire::write_opt<wire::LengthPrefixed>(buffer, server_version);
    wire::write_opt<wire::LengthPrefixed>(buffer, client_kex_init);
    wire::write_opt<wire::LengthPrefixed>(buffer, server_kex_init);
  }
};

enum HashFunction : int {
  SHA256 = SSH_DIGEST_SHA256,
  SHA384 = SSH_DIGEST_SHA384,
  SHA512 = SSH_DIGEST_SHA512,
};

enum class SharedSecretEncoding {
  Bignum = 0,
  String = 1
};

struct KexResult {
  bytes exchange_hash; // 'H'
  bytes shared_secret; // 'K'; no encoding
  bytes host_key_blob;
  bytes signature;
  HashFunction hash{};
  SharedSecretEncoding shared_secret_encoding{};
  bytes session_id;
  bytes server_ephemeral_pub_key;
  Algorithms algorithms;
  bool client_supports_ext_info{};
  bool server_supports_ext_info{};

  auto operator<=>(const KexResult&) const = default;
};

using KexResultSharedPtr = std::shared_ptr<KexResult>;

class KexAlgorithm : public Logger::Loggable<Logger::Id::filter> {
  friend class Kex;

public:
  KexAlgorithm(const HandshakeMagics* magics, const Algorithms* algs,
               const openssh::SSHKey* signer);
  virtual ~KexAlgorithm() = default;

  using MessageTypeList = absl::flat_hash_set<wire::SshMessageType>;
  virtual absl::StatusOr<std::optional<KexResultSharedPtr>> handleServerRecv(wire::Message& msg) PURE;
  virtual absl::StatusOr<std::optional<KexResultSharedPtr>> handleClientRecv(wire::Message& msg) PURE;
  virtual wire::Message buildClientInit() PURE;
  virtual const MessageTypeList& clientInitMessageTypes() const PURE;
  virtual wire::Message buildServerReply(const KexResult&) PURE;
  virtual const MessageTypeList& serverReplyMessageTypes() const PURE;
  constexpr virtual HashFunction hash_algorithm() const PURE;
  constexpr virtual SharedSecretEncoding shared_secret_encoding() const PURE;

protected:
  const HandshakeMagics* magics_;
  const Algorithms* algs_;
  const openssh::SSHKey* signer_;

  bytes computeExchangeHash(wire::Writer auto const& host_key_blob,
                            wire::Writer auto const& client_pub_key,
                            wire::Writer auto const& server_pub_key,
                            wire::Writer auto const& shared_secret) {
    Envoy::Buffer::OwnedImpl exchangeHash;
    magics_->encode(exchangeHash);
    wire::write_opt<wire::LengthPrefixed>(exchangeHash, host_key_blob);
    wire::write_opt<wire::LengthPrefixed>(exchangeHash, client_pub_key);
    wire::write_opt<wire::LengthPrefixed>(exchangeHash, server_pub_key);
    switch (shared_secret_encoding()) {
    case SharedSecretEncoding::Bignum:
      wire::writeBignum(exchangeHash, shared_secret);
      break;
    case SharedSecretEncoding::String:
      wire::write_opt<wire::LengthPrefixed>(exchangeHash, shared_secret);
      break;
    }

    auto exchangeHashBuf = linearizeToSpan(exchangeHash);
    openssh::Hash hash(hash_algorithm());
    hash.write(exchangeHashBuf);
    auto digest = hash.sum();
    exchangeHash.drain(exchangeHash.length());
    return digest;
  }
  absl::StatusOr<KexResultSharedPtr> computeServerResult(wire::Writer auto const& host_key_blob,
                                                         wire::Writer auto const& client_pub_key,
                                                         wire::Writer auto const& server_pub_key,
                                                         wire::Writer auto const& shared_secret) {

    auto result = std::make_shared<KexResult>();
    result->algorithms = *algs_;
    result->host_key_blob = host_key_blob;

    auto digest = computeExchangeHash(host_key_blob, client_pub_key, server_pub_key, shared_secret);
    auto sig = signer_->sign(digest);
    if (!sig.ok()) {
      return statusf("error signing exchange hash: {}", sig.status());
    }

    result->exchange_hash = to_bytes(digest);
    result->shared_secret = to_bytes(shared_secret);
    result->signature = *sig;
    result->hash = hash_algorithm();
    result->shared_secret_encoding = shared_secret_encoding();
    result->server_ephemeral_pub_key = to_bytes(server_pub_key);
    // session id is not set here

    return result;
  }

  absl::StatusOr<KexResultSharedPtr> computeClientResult(wire::Writer auto const& host_key_blob,
                                                         wire::Writer auto const& client_pub_key,
                                                         wire::Writer auto const& server_pub_key,
                                                         wire::Writer auto const& shared_secret,
                                                         const bytes& signature) {

    auto result = std::make_shared<KexResult>();
    result->algorithms = *algs_;
    result->host_key_blob = host_key_blob;

    auto digest = computeExchangeHash(host_key_blob, client_pub_key, server_pub_key, shared_secret);

    auto server_host_pubkey = openssh::SSHKey::fromPublicKeyBlob(host_key_blob);
    if (!server_host_pubkey.ok()) {
      return statusf("error reading host key blob: {}", server_host_pubkey.status());
    }

    auto stat = (*server_host_pubkey)->verify(signature, digest);
    if (!stat.ok()) {
      return statusf("signature failed verification: {}", stat);
    }

    result->exchange_hash = to_bytes(digest);
    result->shared_secret = to_bytes(shared_secret);
    result->signature = signature;
    result->hash = hash_algorithm();
    result->shared_secret_encoding = shared_secret_encoding();
    result->server_ephemeral_pub_key = to_bytes(server_pub_key);
    // session id is not set here

    return result;
  }
};

class KexAlgorithmFactory {
public:
  virtual ~KexAlgorithmFactory() = default;
  virtual std::vector<std::pair<std::string, priority_t>> names() const PURE;
  virtual std::unique_ptr<KexAlgorithm> create(const HandshakeMagics* magics, const Algorithms* algs,
                                               const openssh::SSHKey* signer) const PURE;

  static std::vector<std::pair<std::string, priority_t>>
  makeNamesWithPriority(const std::initializer_list<std::string_view>& names, priority_t priority);
};

using KexAlgorithmFactoryRegistry = PriorityAwareFactoryRegistry<KexAlgorithmFactory,
                                                                 KexAlgorithm,
                                                                 const HandshakeMagics*,
                                                                 const Algorithms*,
                                                                 const openssh::SSHKey*>;
using KexAlgorithmFactoryPtr = std::unique_ptr<KexAlgorithmFactory>;

} // namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec
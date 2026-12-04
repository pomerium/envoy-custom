#include "source/extensions/filters/network/ssh/kex_alg_sntrup761.h"

extern "C" {
#include "openssh/crypto_api.h"
}

namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec {

absl::StatusOr<std::optional<KexResultSharedPtr>> Sntrup761x25519KexAlgorithm::handleServerRecv(wire::Message& msg) {
  return msg.visit(
    [&](opt_ref<wire::KexHybridInitMsg> opt_msg) -> absl::StatusOr<std::optional<KexResultSharedPtr>> {
      if (!opt_msg.has_value()) {
        return absl::InvalidArgumentError("invalid key exchange init");
      }
      auto& msg = opt_msg->get();

      const size_t expectedClientInitSize = crypto_kem_sntrup761_PUBLICKEYBYTES + X25519_PUBLIC_VALUE_LEN;
      if (msg.client_init->size() != expectedClientInitSize) {
        return absl::InvalidArgumentError(
          fmt::format("invalid client init size (expected {}, got {})",
                      expectedClientInitSize, msg.client_init->size()));
      }

      auto clientMlkemPub = std::span{*msg.client_init}.first<crypto_kem_sntrup761_PUBLICKEYBYTES>();
      auto clientX25519Pub = std::span{*msg.client_init}.subspan<crypto_kem_sntrup761_PUBLICKEYBYTES, X25519_PUBLIC_VALUE_LEN>();

      fixed_bytes<crypto_kem_sntrup761_CIPHERTEXTBYTES + X25519_PUBLIC_VALUE_LEN> serverReply{};

      fixed_bytes<crypto_kem_sntrup761_BYTES> kemKey{};
      crypto_kem_sntrup761_enc(std::span{serverReply}.first<crypto_kem_sntrup761_CIPHERTEXTBYTES>().data(),
                               kemKey.data(),
                               clientMlkemPub.data());

      fixed_bytes<X25519_PRIVATE_KEY_LEN> serverX25519Priv{};
      X25519_keypair(std::span{serverReply}.subspan<crypto_kem_sntrup761_CIPHERTEXTBYTES, X25519_PUBLIC_VALUE_LEN>().data(),
                     serverX25519Priv.data());

      openssh::Hash sharedSecretHash(hash_algorithm());
      sharedSecretHash.write(std::exchange(kemKey, {}));

      fixed_bytes<X25519_SHARED_KEY_LEN> x25519SharedSecret{};
      if (X25519(x25519SharedSecret.data(),
                 serverX25519Priv.data(),
                 clientX25519Pub.data()) == 0) {
        return absl::InvalidArgumentError("x25519 error");
      }
      serverX25519Priv.fill(0);
      sharedSecretHash.write(std::exchange(x25519SharedSecret, {}));

      auto blob = signer_->toPublicKeyBlob();
      auto res = computeServerResult(blob, *msg.client_init, std::exchange(serverReply, {}),
                                     sharedSecretHash.sum());
      if (!res.ok()) {
        return statusf("error computing server result: {}", res.status());
      }

      return *res;
    },
    [&msg](auto&) -> absl::StatusOr<std::optional<KexResultSharedPtr>> {
      return absl::InvalidArgumentError(fmt::format("unexpected message received: {}", msg.msg_type()));
    });
}

absl::StatusOr<std::optional<KexResultSharedPtr>> Sntrup761x25519KexAlgorithm::handleClientRecv(wire::Message& msg) {
  return msg.visit(
    [&](opt_ref<wire::KexHybridReplyMsg> opt_msg) -> absl::StatusOr<std::optional<KexResultSharedPtr>> {
      if (!opt_msg.has_value()) {
        return absl::InvalidArgumentError("invalid key exchange reply");
      }
      auto& msg = opt_msg->get();
      const size_t expectedServerReplySize = crypto_kem_sntrup761_CIPHERTEXTBYTES + X25519_PUBLIC_VALUE_LEN;
      if (msg.server_reply->size() != expectedServerReplySize) {
        return absl::InvalidArgumentError(
          fmt::format("invalid server reply size (expected {}, got {})",
                      expectedServerReplySize, msg.server_reply->size()));
      }
      auto ciphertext = std::span{*msg.server_reply}.first<crypto_kem_sntrup761_CIPHERTEXTBYTES>();
      auto serverX25519Pub = std::span{*msg.server_reply}.subspan<crypto_kem_sntrup761_CIPHERTEXTBYTES, X25519_PUBLIC_VALUE_LEN>();

      fixed_bytes<crypto_kem_sntrup761_BYTES> mlkemSharedSecret{};
      static_assert(ciphertext.size() == crypto_kem_sntrup761_CIPHERTEXTBYTES);
      auto r = crypto_kem_sntrup761_dec(mlkemSharedSecret.data(),
                                        ciphertext.data(),
                                        client_keypair_.sntrup761_priv.data());
      ASSERT(r == 0, "MLKEM768_decap failed"); // this only fails if ciphertext has the wrong size
      client_keypair_.sntrup761_priv = {};

      openssh::Hash sharedSecretHash(hash_algorithm());
      sharedSecretHash.write(std::exchange(mlkemSharedSecret, {}));

      fixed_bytes<X25519_SHARED_KEY_LEN> x25519SharedSecret{};
      if (!X25519(x25519SharedSecret.data(),
                  client_keypair_.curve25519_priv.data(),
                  serverX25519Pub.data())) {
        return absl::InvalidArgumentError("x25519 error");
      }
      client_keypair_.curve25519_priv.fill(0);

      sharedSecretHash.write(std::exchange(x25519SharedSecret, {}));

      auto res = computeClientResult(*msg.host_key, client_keypair_.pub, *msg.server_reply,
                                     sharedSecretHash.sum(), *msg.signature);
      if (!res.ok()) {
        return res.status();
      }
      return *res;
    },
    [&msg](auto&) -> absl::StatusOr<std::optional<KexResultSharedPtr>> {
      return absl::InvalidArgumentError(fmt::format("unexpected message received: {}", msg.msg_type()));
    });
}

wire::Message Sntrup761x25519KexAlgorithm::buildClientInit() {
  crypto_kem_sntrup761_keypair(std::span{client_keypair_.pub}.first<crypto_kem_sntrup761_PUBLICKEYBYTES>().data(),
                               client_keypair_.sntrup761_priv.data());
  X25519_keypair(std::span{client_keypair_.pub}.subspan<crypto_kem_sntrup761_PUBLICKEYBYTES, X25519_PUBLIC_VALUE_LEN>().data(),
                 client_keypair_.curve25519_priv.data());

  return wire::KexHybridInitMsg{
    .client_init = to_bytes(client_keypair_.pub),
  };
}

const KexAlgorithm::MessageTypeList& Sntrup761x25519KexAlgorithm::clientInitMessageTypes() const {
  static MessageTypeList list{wire::KexHybridInitMsg::type};
  return list;
}

wire::Message Sntrup761x25519KexAlgorithm::buildServerReply(const KexResult& res) {
  return wire::KexHybridReplyMsg{
    .host_key = res.host_key_blob,
    .server_reply = res.server_ephemeral_pub_key,
    .signature = res.signature,
  };
}

const KexAlgorithm::MessageTypeList& Sntrup761x25519KexAlgorithm::serverReplyMessageTypes() const {
  static MessageTypeList list{wire::KexHybridReplyMsg::type};
  return list;
}

} // namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec
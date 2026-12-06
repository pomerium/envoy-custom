#pragma once

#include "source/common/types.h"
#include "source/extensions/filters/network/ssh/kex_alg.h"
#include <concepts>
#include <type_traits>

namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec {

namespace detail {
template <typename T>
concept KeyType = std::default_initializable<T> && std::move_constructible<T>;

// Matches a type which has a constexpr (but not necessarily static) size() method whose value is
// equal to sizeof(T), for example std::array<T, N> where sizeof(T)==1
template <typename T>
concept StaticKeyType = requires {
  requires KeyType<T>;
  { T{}.size() } -> std::same_as<size_t>;
  { std::integral_constant<size_t, T{}.size()>{} } -> std::same_as<std::integral_constant<size_t, sizeof(T)>>;
};
static_assert(!StaticKeyType<std::array<int, 5>>);
static_assert(StaticKeyType<std::array<uint8_t, 5>>);
static_assert(!StaticKeyType<std::vector<uint8_t>>);

template <StaticKeyType T>
static constexpr size_t static_key_size_v = std::integral_constant<size_t, T{}.size()>::value;

// struct foo {
//   size_t size() const {
//     return 1;
//   }
// };

// struct bar {
//   constexpr size_t size() {
//     return 1;
//   }
// };

// struct baz {
//   constexpr int size() {
//     return 1;
//   }
// };
// static_assert(StaticKeyType<foo>);
// static_assert(StaticKeyType<bar>);
// static_assert(StaticKeyType<baz>);

} // namespace detail

template <typename T>
concept PQAlgTraits = requires {
  { T::pq_shared_secret_len } -> std::same_as<size_t const&>;
  { T::pq_ciphertext_len } -> std::same_as<size_t const&>;
  typename T::pq_secret_key_type;
  typename T::pq_public_key_type;
  requires detail::KeyType<typename T::pq_secret_key_type>;
  requires detail::StaticKeyType<typename T::pq_public_key_type>;
};

template <typename T>
concept TAlgTraits = requires {
  { T::t_shared_secret_len } -> std::same_as<size_t const&>;
  typename T::t_secret_key_type;
  typename T::t_public_key_type;
  requires detail::KeyType<typename T::t_secret_key_type>;
  requires detail::KeyType<typename T::t_public_key_type>;
};

template <typename T>
concept PQAlgorithmImpl = requires(const T& t) {
  requires PQAlgTraits<T>;
  { t.pqInitKeypair(std::declval<typename T::pq_public_key_type&>(),
                    std::declval<typename T::pq_secret_key_type&>()) } -> std::same_as<void>;
  { t.pqEncap(std::declval<fixed_bytes_ref<T::pq_ciphertext_len>>(),
              std::declval<fixed_bytes_ref<T::pq_shared_secret_len>>(),
              std::declval<fixed_bytes_view<detail::static_key_size_v<typename T::pq_public_key_type>>>()) } -> std::same_as<absl::Status>;
  { t.pqDecap(std::declval<fixed_bytes_ref<T::pq_shared_secret_len>>(),
              std::declval<fixed_bytes_view<T::pq_ciphertext_len>>(),
              std::declval<const typename T::pq_secret_key_type&>()) } -> std::same_as<void>;
};

template <typename T>
concept TAlgorithmImpl = requires(const T& t) {
  requires TAlgTraits<T>;
  { t.tInitKeypair(std::declval<typename T::t_public_key_type&>(),
                   std::declval<typename T::t_secret_key_type&>()) } -> std::same_as<void>;
  { t.tKex(std::declval<fixed_bytes_ref<T::t_shared_secret_len>>(),
           std::declval<const typename T::t_secret_key_type&>(),
           std::declval<const typename T::t_public_key_type&>()) } -> std::same_as<absl::Status>;
  { t.tDecodePublicKey(std::declval<typename T::t_public_key_type&>(),
                       std::declval<bytes_view>()) } -> std::same_as<absl::Status>;
  { t.tEncodePublicKey(std::declval<bytes&>(),
                       std::declval<typename T::t_public_key_type&>()) } -> std::same_as<void>;
};

template <typename T>
concept HybridAlgTraits = requires {
  { T::hash_function } -> std::same_as<HashFunction const&>;
  { T::names } -> std::same_as<std::initializer_list<std::string_view> const&>;
};

template <typename H>
concept HybridAlgorithmImpl = requires {
  requires HybridAlgTraits<H>;
  requires PQAlgorithmImpl<H>;
  requires TAlgorithmImpl<H>;
};

template <HybridAlgorithmImpl H>
class HybridKexAlgorithm : public KexAlgorithm,
                           protected H {
public:
  using KexAlgorithm::KexAlgorithm;

  absl::StatusOr<std::optional<KexResultSharedPtr>> handleServerRecv(wire::Message& msg) final {
    return msg.visit(
      [&](opt_ref<wire::KexHybridInitMsg> opt_msg) -> absl::StatusOr<std::optional<KexResultSharedPtr>> {
        if (!opt_msg.has_value()) {
          return absl::InvalidArgumentError("invalid key exchange init");
        }
        auto& msg = opt_msg->get();

        constexpr auto pqPublicKeyLen = detail::static_key_size_v<typename H::pq_public_key_type>;
        if (msg.client_init->size() <= pqPublicKeyLen) {
          return absl::InvalidArgumentError(
            fmt::format("invalid client init size {}", msg.client_init->size()));
        }

        auto clientPqPublic = std::span{*msg.client_init}.first<pqPublicKeyLen>();
        auto clientTPublicData = std::span{*msg.client_init}.subspan<pqPublicKeyLen>();

        typename H::t_public_key_type clientTPublic;
        if (auto stat = this->tDecodePublicKey(clientTPublic, clientTPublicData); !stat.ok()) {
          return statusf("failed to decode public key: {}", stat);
        }

        fixed_bytes<H::pq_ciphertext_len> ciphertext{};
        fixed_bytes<H::pq_shared_secret_len> pqSharedSecret{};
        if (auto stat = this->pqEncap(ciphertext,
                                      pqSharedSecret,
                                      clientPqPublic);
            !stat.ok()) {
          return stat;
        }

        openssh::Hash sharedSecretHash(hash_algorithm());
        sharedSecretHash.write(std::exchange(pqSharedSecret, {}));

        typename H::t_public_key_type serverTPublic;
        this->tInitKeypair(serverTPublic,
                           t_secret_);
        bytes encodedServerTPublic;
        this->tEncodePublicKey(encodedServerTPublic, serverTPublic);

        fixed_bytes<H::t_shared_secret_len> tSharedSecret;
        if (auto stat = this->tKex(tSharedSecret, t_secret_, clientTPublic); !stat.ok()) {
          return stat;
        }
        t_secret_ = {};

        sharedSecretHash.write(std::exchange(tSharedSecret, {}));

        bytes serverReply;
        serverReply.reserve(ciphertext.size() + encodedServerTPublic.size());
        serverReply.append_range(ciphertext);
        serverReply.append_range(encodedServerTPublic);
        auto blob = signer_->toPublicKeyBlob();
        auto res = computeServerResult(blob, *msg.client_init, serverReply,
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

  absl::StatusOr<std::optional<KexResultSharedPtr>> handleClientRecv(wire::Message& msg) final {
    ASSERT(cached_client_init_.has_value());
    return msg.visit(
      [&](opt_ref<wire::KexHybridReplyMsg> opt_msg) -> absl::StatusOr<std::optional<KexResultSharedPtr>> {
        if (!opt_msg.has_value()) {
          return absl::InvalidArgumentError("invalid key exchange reply");
        }
        auto& msg = opt_msg->get();

        if (msg.server_reply->size() <= H::pq_ciphertext_len) {
          return absl::InvalidArgumentError(
            fmt::format("invalid server reply size {}", msg.server_reply->size()));
        }

        auto ciphertext = std::span{*msg.server_reply}.first<H::pq_ciphertext_len>();
        auto serverTPubData = std::span{*msg.server_reply}.subspan<H::pq_ciphertext_len>();

        typename H::t_public_key_type serverTPub;
        if (auto stat = this->tDecodePublicKey(serverTPub, serverTPubData); !stat.ok()) {
          return statusf("failed to decode public key: {}", stat);
        }

        fixed_bytes<H::pq_shared_secret_len> pqSharedSecret;
        this->pqDecap(pqSharedSecret,
                      ciphertext,
                      pq_secret_);

        openssh::Hash sharedSecretHash(hash_algorithm());
        sharedSecretHash.write(std::exchange(pqSharedSecret, {}));

        fixed_bytes<H::t_shared_secret_len> tSharedSecret{};
        if (auto stat = this->tKex(tSharedSecret,
                                   t_secret_,
                                   serverTPub);
            !stat.ok()) {
          return stat;
        }

        sharedSecretHash.write(std::exchange(tSharedSecret, {}));

        // note: buildClientInit() is guaranteed to be called before handleClientRecv()
        auto res = computeClientResult(*msg.host_key, *cached_client_init_, *msg.server_reply,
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

  wire::Message buildClientInit() final {
    this->pqInitKeypair(pq_public_,
                        pq_secret_);
    this->tInitKeypair(t_public_,
                       t_secret_);

    bytes encodedTPublic;
    this->tEncodePublicKey(encodedTPublic, t_public_);
    bytes clientInit;
    clientInit.reserve(pq_public_.size() + encodedTPublic.size());
    clientInit.append_range(pq_public_);
    clientInit.append_range(encodedTPublic);

    ASSERT(!cached_client_init_.has_value());
    cached_client_init_.emplace(clientInit);

    return wire::KexHybridInitMsg{
      .client_init = std::move(clientInit),
    };
  }

  const MessageTypeList& clientInitMessageTypes() const final {
    static MessageTypeList list{wire::KexHybridInitMsg::type};
    return list;
  }

  wire::Message buildServerReply(const KexResult& res) final {
    return wire::KexHybridReplyMsg{
      .host_key = res.host_key_blob,
      .server_reply = res.server_ephemeral_pub_key,
      .signature = res.signature,
    };
  }

  const MessageTypeList& serverReplyMessageTypes() const final {
    static MessageTypeList list{wire::KexHybridReplyMsg::type};
    return list;
  }

  constexpr HashFunction hash_algorithm() const final {
    return H::hash_function;
  }

  constexpr SharedSecretEncoding shared_secret_encoding() const final {
    // the hybrid algorithms so far all use string encoding
    return SharedSecretEncoding::String;
  }

private:
  std::optional<const bytes> cached_client_init_;
  H::pq_secret_key_type pq_secret_{};
  H::t_secret_key_type t_secret_{};
  H::pq_public_key_type pq_public_{};
  H::t_public_key_type t_public_{};
};

} // namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec
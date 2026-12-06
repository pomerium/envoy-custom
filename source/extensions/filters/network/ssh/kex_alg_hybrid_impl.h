#pragma once

#include "source/common/types.h"
#include "source/extensions/filters/network/ssh/kex_alg.h"
#include "source/extensions/filters/network/ssh/kex_alg_hybrid.h"

#include "openssl/curve25519.h"
#include "openssl/ec_key.h"
#include "openssl/mlkem.h"

#include <concepts>

namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec {

namespace KexAlg {

struct X25519 {
  static constexpr size_t t_shared_secret_len = X25519_SHARED_KEY_LEN;
  using t_secret_key_type = fixed_bytes<X25519_PRIVATE_KEY_LEN>;
  using t_public_key_type = fixed_bytes<X25519_PUBLIC_VALUE_LEN>;

  void tInitKeypair(t_public_key_type& out_public_key,
                    t_secret_key_type& out_secret_key) const;

  absl::Status tKex(fixed_bytes_ref<t_shared_secret_len> out_t_shared_secret,
                    const t_secret_key_type& secret_key,
                    const t_public_key_type& peer_public_key) const;

  absl::Status tDecodePublicKey(t_public_key_type& out, bytes_view encoded) const;
  void tEncodePublicKey(bytes& out, const t_public_key_type& public_key) const;
};
static_assert(TAlgorithmImpl<X25519>);

struct BaseEcdhTraits {
  using t_secret_key_type = bssl::UniquePtr<EVP_PKEY>;
  using t_public_key_type = bytes;
};

struct EcdhP256Traits : BaseEcdhTraits {
  static constexpr size_t t_shared_secret_len = 32;
  static const EVP_PKEY_ALG* alg();
};

struct EcdhP384Traits : BaseEcdhTraits {
  static constexpr size_t t_shared_secret_len = 48;
  static const EVP_PKEY_ALG* alg();
};

template <typename T>
concept EcdhTAlgTraits = requires(T t) {
  requires TAlgTraits<T>;
  { T::alg() } -> std::same_as<const EVP_PKEY_ALG*>;
};

template <EcdhTAlgTraits Traits>
struct Ecdh : Traits {
  void tInitKeypair(Traits::t_public_key_type& out_public_key,
                    Traits::t_secret_key_type& out_secret_key) const {
    out_secret_key.reset(::EVP_PKEY_generate_from_alg(Traits::alg()));

    auto* ecKey = ::EVP_PKEY_get1_EC_KEY(out_secret_key.get());
    auto* group = ::EC_KEY_get0_group(ecKey);
    auto* publicKey = ::EC_KEY_get0_public_key(ecKey);
    auto len = ::EC_POINT_point2oct(group, publicKey, POINT_CONVERSION_UNCOMPRESSED, nullptr, 0, nullptr);
    ASSERT(len > 0);
    out_public_key.resize(len);
    auto n = ::EC_POINT_point2oct(group, publicKey, POINT_CONVERSION_UNCOMPRESSED,
                                  out_public_key.data(), out_public_key.size(), nullptr);
    ASSERT(n == len);
  }

  absl::Status tKex(fixed_bytes_ref<Traits::t_shared_secret_len> out_t_shared_secret,
                    const Traits::t_secret_key_type& secret_key,
                    const Traits::t_public_key_type& peer_public_key) const {
    auto* ecSecretKey = ::EVP_PKEY_get1_EC_KEY(secret_key.get());
    auto* group = ::EC_KEY_get0_group(ecSecretKey);

    auto point = bssl::UniquePtr<EC_POINT>(::EC_POINT_new(group));
    if (auto r = ::EC_POINT_oct2point(group, point.get(), peer_public_key.data(), peer_public_key.size(), nullptr); r != 1) {
      return absl::InvalidArgumentError("malformed public key");
    }
    auto ecKey = bssl::UniquePtr<EC_KEY>(::EC_KEY_new());
    ::EC_KEY_set_group(ecKey.get(), group);
    ::EC_KEY_set_public_key(ecKey.get(), point.get());
    auto peerPublicKey = bssl::UniquePtr<EVP_PKEY>(::EVP_PKEY_new());
    ::EVP_PKEY_assign_EC_KEY(peerPublicKey.get(), ecKey.release());
    if (peerPublicKey == nullptr) {
      return absl::InvalidArgumentError("malformed public key");
    }

    auto deriveCtx = bssl::UniquePtr<EVP_PKEY_CTX>(::EVP_PKEY_CTX_new(secret_key.get(), nullptr));
    ::EVP_PKEY_derive_init(deriveCtx.get());
    ::EVP_PKEY_derive_set_peer(deriveCtx.get(), peerPublicKey.get());
    auto len = out_t_shared_secret.size();
    if (auto r = ::EVP_PKEY_derive(deriveCtx.get(), out_t_shared_secret.data(), &len); r != 1 || len != out_t_shared_secret.size()) {
      return absl::InvalidArgumentError("key exchange failed");
    }
    return absl::OkStatus();
  }

  absl::Status tDecodePublicKey(Traits::t_public_key_type& out, bytes_view encoded) const {
    ASSERT(!encoded.empty()); // should be rejected earlier
    if (encoded.size() > 133) {
      return absl::InvalidArgumentError("elliptic curve point is too large");
    }
    if (encoded[0] != POINT_CONVERSION_UNCOMPRESSED) {
      return absl::InvalidArgumentError("invalid public key format");
    }
    out.assign_range(encoded);
    return absl::OkStatus();
  }

  void tEncodePublicKey(bytes& out, const Traits::t_public_key_type& public_key) const {
    out.assign_range(public_key);
  }
};
extern template struct Ecdh<EcdhP256Traits>;
extern template struct Ecdh<EcdhP384Traits>;
static_assert(TAlgorithmImpl<Ecdh<EcdhP256Traits>>);
static_assert(TAlgorithmImpl<Ecdh<EcdhP384Traits>>);

struct Mlkem768 {
  static constexpr size_t pq_shared_secret_len = MLKEM_SHARED_SECRET_BYTES;
  static constexpr size_t pq_ciphertext_len = MLKEM768_CIPHERTEXT_BYTES;
  using pq_public_key_type = fixed_bytes<MLKEM768_PUBLIC_KEY_BYTES>;
  using pq_secret_key_type = MLKEM768_private_key;

  void pqInitKeypair(pq_public_key_type& out_public_key,
                     pq_secret_key_type& out_secret_key) const;

  absl::Status pqEncap(fixed_bytes_ref<pq_ciphertext_len> out_ciphertext,
                       fixed_bytes_ref<pq_shared_secret_len> out_pq_shared_secret,
                       fixed_bytes_view<sizeof(pq_public_key_type)> client_pq_public_key) const;

  void pqDecap(fixed_bytes_ref<pq_shared_secret_len> out_pq_shared_secret,
               fixed_bytes_view<pq_ciphertext_len> ciphertext,
               const pq_secret_key_type& pq_secret_key) const;
};
static_assert(PQAlgorithmImpl<Mlkem768>);

struct Mlkem1024 {
  static constexpr size_t pq_shared_secret_len = MLKEM_SHARED_SECRET_BYTES;
  static constexpr size_t pq_ciphertext_len = MLKEM1024_CIPHERTEXT_BYTES;
  using pq_public_key_type = fixed_bytes<MLKEM1024_PUBLIC_KEY_BYTES>;
  using pq_secret_key_type = MLKEM1024_private_key;

  void pqInitKeypair(pq_public_key_type& out_public_key,
                     pq_secret_key_type& out_secret_key) const;

  absl::Status pqEncap(fixed_bytes_ref<pq_ciphertext_len> out_ciphertext,
                       fixed_bytes_ref<pq_shared_secret_len> out_pq_shared_secret,
                       fixed_bytes_view<sizeof(pq_public_key_type)> client_pq_public_key) const;

  void pqDecap(fixed_bytes_ref<pq_shared_secret_len> out_pq_shared_secret,
               fixed_bytes_view<pq_ciphertext_len> ciphertext,
               const pq_secret_key_type& pq_secret_key) const;
};

struct Sntrup761 {
  static constexpr size_t pq_shared_secret_len = 32;
  static constexpr size_t pq_ciphertext_len = 1039;
  using pq_public_key_type = fixed_bytes<1158>;
  using pq_secret_key_type = fixed_bytes<1763>;

  void pqInitKeypair(pq_public_key_type& out_public_key,
                     pq_secret_key_type& out_secret_key) const;

  absl::Status pqEncap(fixed_bytes_ref<pq_ciphertext_len> out_ciphertext,
                       fixed_bytes_ref<pq_shared_secret_len> out_pq_shared_secret,
                       fixed_bytes_view<sizeof(pq_public_key_type)> client_pq_public_key) const;

  void pqDecap(fixed_bytes_ref<pq_shared_secret_len> out_pq_shared_secret,
               fixed_bytes_view<pq_ciphertext_len> ciphertext,
               const pq_secret_key_type& pq_secret_key) const;
};

struct Mlkem768x25519sha256 : Mlkem768, X25519 {
  static constexpr HashFunction hash_function = SHA256;
  static constexpr auto names = {"mlkem768x25519-sha256"sv};
};
static_assert(HybridAlgorithmImpl<Mlkem768x25519sha256>);

struct Mlkem768nistp256sha256 : Mlkem768, Ecdh<EcdhP256Traits> {
  static constexpr auto hash_function = HashFunction::SHA256;
  static constexpr auto names = {"mlkem768nistp256-sha256"sv};
};
static_assert(HybridAlgorithmImpl<Mlkem768nistp256sha256>);

struct Mlkem1024nistp384sha284 : Mlkem1024, Ecdh<EcdhP384Traits> {
  static constexpr auto hash_function = HashFunction::SHA384;
  static constexpr auto names = {"mlkem1024nistp384-sha384"sv};
};
static_assert(HybridAlgorithmImpl<Mlkem1024nistp384sha284>);

struct Sntrup761x25519sha512 : Sntrup761, X25519 {
  static constexpr auto hash_function = HashFunction::SHA512;
  static constexpr auto names = {"sntrup761x25519-sha512"sv, "sntrup761x25519-sha512@openssh.com"sv};
};
static_assert(HybridAlgorithmImpl<Sntrup761x25519sha512>);
} // namespace KexAlg

template <HybridAlgorithmImpl T, priority_t P>
class HybridKexAlgorithmFactory : public KexAlgorithmFactory {
public:
  std::vector<std::pair<std::string, priority_t>> names() const override {
    return makeNamesWithPriority(T::names, P);
  }

  std::unique_ptr<KexAlgorithm> create(
    const HandshakeMagics* magics,
    const Algorithms* algs,
    const openssh::SSHKey* signer) const override {
    return std::make_unique<HybridKexAlgorithm<T>>(magics, algs, signer);
  }
};

extern template class HybridKexAlgorithm<KexAlg::Mlkem768x25519sha256>;
extern template class HybridKexAlgorithm<KexAlg::Mlkem768nistp256sha256>;
extern template class HybridKexAlgorithm<KexAlg::Sntrup761x25519sha512>;
extern template class HybridKexAlgorithm<KexAlg::Mlkem1024nistp384sha284>;

using Mlkem768x25519KexAlgorithmFactory = HybridKexAlgorithmFactory<KexAlg::Mlkem768x25519sha256, 0>;
using Mlkem768nistp256KexAlgorithmFactory = HybridKexAlgorithmFactory<KexAlg::Mlkem768nistp256sha256, 1>;
using Sntrup761x25519KexAlgorithmFactory = HybridKexAlgorithmFactory<KexAlg::Sntrup761x25519sha512, 3>;
using Mlkem1024nistp384KexAlgorithmFactory = HybridKexAlgorithmFactory<KexAlg::Mlkem1024nistp384sha284, 2>;

} // namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec
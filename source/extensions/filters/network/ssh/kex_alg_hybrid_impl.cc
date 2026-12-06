#include "source/extensions/filters/network/ssh/kex_alg_hybrid_impl.h"

#include "openssl/span.h"
#include "openssl/bytestring.h"

extern "C" {
#include "openssh/crypto_api.h"
}

namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec {

namespace KexAlg {

// X25519

void X25519::tInitKeypair(t_public_key_type& out_public_key,
                          t_secret_key_type& out_secret_key) const {
  X25519_keypair(out_public_key.data(), out_secret_key.data());
}

absl::Status X25519::tKex(fixed_bytes_ref<t_shared_secret_len> out_t_shared_secret,
                          const t_secret_key_type& secret_key,
                          const t_public_key_type& peer_public_key) const {
  if (::X25519(out_t_shared_secret.data(),
               secret_key.data(),
               peer_public_key.data()) == 0) {
    return absl::InvalidArgumentError("x25519 error");
  }
  return absl::OkStatus();
}

absl::Status X25519::tDecodePublicKey(t_public_key_type& out, bytes_view encoded) const {
  if (encoded.size() != out.size()) {
    return absl::InvalidArgumentError("invalid public key size");
  }
  std::copy(encoded.begin(), encoded.end(), out.begin());
  return absl::OkStatus();
}

void X25519::tEncodePublicKey(bytes& out, const t_public_key_type& public_key) const {
  out.assign_range(public_key);
}

// Ecdh

const EVP_PKEY_ALG* EcdhP256Traits::alg() {
  return ::EVP_pkey_ec_p256();
}

const EVP_PKEY_ALG* EcdhP384Traits::alg() {
  return ::EVP_pkey_ec_p384();
}

template struct Ecdh<EcdhP256Traits>;
template struct Ecdh<EcdhP384Traits>;

// Mlkem768

void Mlkem768::pqInitKeypair(pq_public_key_type& out_public_key,
                             pq_secret_key_type& out_secret_key) const {
  ::MLKEM768_generate_key(out_public_key.data(),
                          nullptr,
                          &out_secret_key);
}

absl::Status Mlkem768::pqEncap(fixed_bytes_ref<pq_ciphertext_len> out_ciphertext,
                               fixed_bytes_ref<pq_shared_secret_len> out_pq_shared_secret,
                               fixed_bytes_view<sizeof(pq_public_key_type)> client_pq_public_key) const {
  MLKEM768_public_key clientMlkemPublicKey{};

  if (auto cbs = CBS{bssl::Span{client_pq_public_key}};
      !static_cast<bool>(::MLKEM768_parse_public_key(&clientMlkemPublicKey, &cbs))) {
    return absl::InvalidArgumentError("invalid peer public key");
  }

  ::MLKEM768_encap(out_ciphertext.data(),
                   out_pq_shared_secret.data(),
                   &clientMlkemPublicKey);
  clientMlkemPublicKey = {};
  return absl::OkStatus();
}

void Mlkem768::pqDecap(fixed_bytes_ref<pq_shared_secret_len> out_pq_shared_secret,
                       fixed_bytes_view<pq_ciphertext_len> ciphertext,
                       const pq_secret_key_type& pq_secret_key) const {
  auto r = ::MLKEM768_decap(out_pq_shared_secret.data(),
                            ciphertext.data(), ciphertext.size(),
                            &pq_secret_key);
  ASSERT(r == 1, "MLKEM768_decap failed"); // this only fails if ciphertext has the wrong size
}

// Mlkem1024

void Mlkem1024::pqInitKeypair(pq_public_key_type& out_public_key,
                              pq_secret_key_type& out_secret_key) const {
  ::MLKEM1024_generate_key(out_public_key.data(),
                           nullptr,
                           &out_secret_key);
}

absl::Status Mlkem1024::pqEncap(fixed_bytes_ref<pq_ciphertext_len> out_ciphertext,
                                fixed_bytes_ref<pq_shared_secret_len> out_pq_shared_secret,
                                fixed_bytes_view<sizeof(pq_public_key_type)> client_pq_public_key) const {
  MLKEM1024_public_key clientMlkemPublicKey{};

  if (auto cbs = CBS{bssl::Span{client_pq_public_key}};
      !static_cast<bool>(::MLKEM1024_parse_public_key(&clientMlkemPublicKey, &cbs))) {
    return absl::InvalidArgumentError("invalid peer public key");
  }

  ::MLKEM1024_encap(out_ciphertext.data(),
                    out_pq_shared_secret.data(),
                    &clientMlkemPublicKey);
  clientMlkemPublicKey = {};
  return absl::OkStatus();
}

void Mlkem1024::pqDecap(fixed_bytes_ref<pq_shared_secret_len> out_pq_shared_secret,
                        fixed_bytes_view<pq_ciphertext_len> ciphertext,
                        const pq_secret_key_type& pq_secret_key) const {
  auto r = ::MLKEM1024_decap(out_pq_shared_secret.data(),
                             ciphertext.data(), ciphertext.size(),
                             &pq_secret_key);
  ASSERT(r == 1, "MLKEM1024_decap failed"); // this only fails if ciphertext has the wrong size
}

// Sntrup761

static_assert(Sntrup761::pq_shared_secret_len == crypto_kem_sntrup761_BYTES);
static_assert(Sntrup761::pq_ciphertext_len == crypto_kem_sntrup761_CIPHERTEXTBYTES);
static_assert(sizeof(Sntrup761::pq_public_key_type) == crypto_kem_sntrup761_PUBLICKEYBYTES);
static_assert(sizeof(Sntrup761::pq_secret_key_type) == crypto_kem_sntrup761_SECRETKEYBYTES);

void Sntrup761::pqInitKeypair(pq_public_key_type& out_public_key,
                              pq_secret_key_type& out_secret_key) const {
  ::crypto_kem_sntrup761_keypair(out_public_key.data(),
                                 out_secret_key.data());
}

absl::Status Sntrup761::pqEncap(fixed_bytes_ref<pq_ciphertext_len> out_ciphertext,
                                fixed_bytes_ref<pq_shared_secret_len> out_pq_shared_secret,
                                fixed_bytes_view<sizeof(pq_public_key_type)> client_pq_public_key) const {
  ::crypto_kem_sntrup761_enc(out_ciphertext.data(),
                             out_pq_shared_secret.data(),
                             client_pq_public_key.data());
  return absl::OkStatus();
}

void Sntrup761::pqDecap(fixed_bytes_ref<pq_shared_secret_len> out_pq_shared_secret,
                        fixed_bytes_view<pq_ciphertext_len> ciphertext,
                        const pq_secret_key_type& pq_secret_key) const {
  ::crypto_kem_sntrup761_dec(out_pq_shared_secret.data(),
                             ciphertext.data(),
                             pq_secret_key.data());
}

} // namespace KexAlg

template class HybridKexAlgorithm<KexAlg::Mlkem768x25519sha256>;
template class HybridKexAlgorithm<KexAlg::Mlkem768nistp256sha256>;
template class HybridKexAlgorithm<KexAlg::Sntrup761x25519sha512>;
template class HybridKexAlgorithm<KexAlg::Mlkem1024nistp384sha284>;

} // namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec
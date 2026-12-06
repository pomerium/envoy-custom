#include "source/extensions/filters/network/ssh/kex_alg.h"

namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec {

KexAlgorithm::KexAlgorithm(const HandshakeMagics* magics, const Algorithms* algs,
                           const openssh::SSHKey* signer)
    : magics_(magics), algs_(algs), signer_(signer) {
  ASSERT(magics_ != nullptr);
  ASSERT(algs_ != nullptr);
  ASSERT(signer_ != nullptr);
}

std::vector<std::pair<std::string, priority_t>>
KexAlgorithmFactory::makeNamesWithPriority(const std::initializer_list<std::string_view>& names, priority_t priority) {
  std::vector<std::pair<std::string, priority_t>> out;
  for (const auto name : names) {
    out.emplace_back(name, priority);
  }
  return out;
}

} // namespace Envoy::Extensions::NetworkFilters::GenericProxy::Codec
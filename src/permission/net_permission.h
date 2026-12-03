#ifndef SRC_PERMISSION_NET_PERMISSION_H_
#define SRC_PERMISSION_NET_PERMISSION_H_

#if defined(NODE_WANT_INTERNALS) && NODE_WANT_INTERNALS

#include "node_mutex.h"
#include "node_sockaddr.h"
#include "permission/permission_base.h"

#include <atomic>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace node {

class Environment;

namespace permission {

// An IP address, and optionally a port. As a rule of --allow-net, it grants
// access to that address on that port, or on every port when there is none.
struct NetRule {
  SocketAddress address;
  std::optional<uint16_t> port;
};

// Splits the values of --allow-net (which may be given more than once, and
// may each hold a comma-separated list) into individual rules.
std::vector<std::string> ParseNetAllowList(std::span<const std::string> values);

// Parses `<ipv4>`, `<ipv4>:<port>`, `<ipv6>`, `[<ipv6>]` or `[<ipv6>]:<port>`.
bool ParseNetRule(std::string_view text, NetRule* rule);

// Whether `rule` is `*` or something ParseNetRule() accepts.
bool IsValidNetAllowRule(std::string_view rule);

// Whether `rule` grants access to `target`. An IPv4 address and its
// IPv4-mapped IPv6 form are the same address. A target without a port stands
// for every port of its address, which only a rule without a port grants.
bool NetRuleMatches(const NetRule& rule, const NetRule& target);

class NetPermission final : public PermissionBase {
 public:
  void Apply(Environment* env,
             std::span<const std::string> allow,
             PermissionScope scope) override;
  void Drop(Environment* env,
            PermissionScope scope,
            std::string_view param) override;
  bool is_granted(Environment* env,
                  PermissionScope perm,
                  std::string_view param) const override;

 private:
  // Whether all network access is granted.
  std::atomic<bool> granted_all_{false};
  // Guards the members below.
  mutable RwLock lock_;
  std::vector<NetRule> rules_;
};

}  // namespace permission

}  // namespace node

#endif  // defined(NODE_WANT_INTERNALS) && NODE_WANT_INTERNALS
#endif  // SRC_PERMISSION_NET_PERMISSION_H_

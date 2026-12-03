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

// An IP address or a host name, and optionally a port. As a rule of
// --allow-net, it grants access to that host on that port, or on every port
// when there is none.
struct NetRule {
  // The host name, as NormalizeNetHostName() returns it. Empty when the rule
  // is for an IP address.
  std::string host;
  // The IP address. Only set when `host` is empty.
  SocketAddress address;
  std::optional<uint16_t> port;

  bool is_host() const { return !host.empty(); }
};

// Converts a host name to the form rules are compared in: in ASCII (Punycode
// for internationalized names), in lower case, and without the trailing dot
// of a fully qualified name. Returns false when `name` is not a host name. A
// name whose last label is a number is not one: it is an IP address, or an
// invalid one.
bool NormalizeNetHostName(std::string_view name, std::string* normalized);

// Splits the values of --allow-net (which may be given more than once, and
// may each hold a comma-separated list) into individual rules.
std::vector<std::string> ParseNetAllowList(std::span<const std::string> values);

// Parses `<ipv4>`, `<ipv4>:<port>`, `<ipv6>`, `[<ipv6>]`, `[<ipv6>]:<port>`,
// `<host name>` or `<host name>:<port>`.
bool ParseNetRule(std::string_view text, NetRule* rule);

// Whether `rule` is `*` or something ParseNetRule() accepts.
bool IsValidNetAllowRule(std::string_view rule);

// Whether `rule` grants access to `target`. An IPv4 address and its
// IPv4-mapped IPv6 form are the same address. A target without a port stands
// for every port of its host, which only a rule without a port grants. A rule
// for a host name does not grant access to an IP address here: see
// NetPermission::AddResolvedAddresses().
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

  // Whether `name`, a host name or an IP address, can be resolved: whether a
  // rule grants access to it, on any port.
  bool is_lookup_granted(std::string_view name) const;

  // Records the addresses that `hostname` was resolved to. The rules for
  // that host name grant access to these addresses from then on.
  void AddResolvedAddresses(std::string_view hostname,
                            std::span<const SocketAddress> addresses);

  // The most addresses kept for a rule. The oldest are forgotten first.
  static constexpr size_t kMaxResolvedAddresses = 256;

 private:
  struct Entry {
    NetRule rule;
    // The addresses a host name rule was resolved to.
    std::vector<SocketAddress> resolved;

    bool HasResolved(const SocketAddress& address) const;
  };

  // Whether all network access is granted.
  std::atomic<bool> granted_all_{false};
  // Guards the members below.
  mutable RwLock lock_;
  std::vector<Entry> rules_;
};

}  // namespace permission

}  // namespace node

#endif  // defined(NODE_WANT_INTERNALS) && NODE_WANT_INTERNALS
#endif  // SRC_PERMISSION_NET_PERMISSION_H_

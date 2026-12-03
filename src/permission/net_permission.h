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

// An IP address, a range of IP addresses or a host name, and optionally a
// port. As a rule of --allow-net, it grants access to those hosts on that
// port, or on every port when there is none.
struct NetRule {
  // The host name, as NormalizeNetHostName() returns it. Empty when the rule
  // is for IP addresses.
  std::string host;
  // The IP address, or an address of the range. Only set when `host` is
  // empty.
  SocketAddress address;
  // The number of leading bits of `address` that the addresses of the range
  // share, in CIDR notation. Without it, the rule is for `address` alone.
  std::optional<uint8_t> prefix;
  std::optional<uint16_t> port;

  bool is_host() const { return !host.empty(); }
  // The length of the prefix, which is the whole address when there is no
  // range.
  int prefix_length() const;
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
// `<host name>` or `<host name>:<port>`. An IP address can be followed by
// `/<prefix length>` to form a range: `<ipv4>/<n>`, `<ipv4>/<n>:<port>`,
// `<ipv6>/<n>`, `[<ipv6>]/<n>` or `[<ipv6>]/<n>:<port>`.
bool ParseNetRule(std::string_view text, NetRule* rule);

// Whether `rule` is `*` or something ParseNetRule() accepts.
bool IsValidNetAllowRule(std::string_view rule);

// Whether `rule` grants access to `target`. An IPv4 address and its
// IPv4-mapped IPv6 form are the same address. A target without a port stands
// for every port of its host, which only a rule without a port grants. A
// target that is a range stands for every address of the range, which only a
// rule for a range that contains it grants. A rule for a host name does not
// grant access to an IP address here: see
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

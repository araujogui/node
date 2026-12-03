#include "permission/net_permission.h"

#include "ada.h"
#include "node_sockaddr-inl.h"

#include <algorithm>
#include <charconv>

namespace node {

namespace permission {

namespace {

bool ParsePort(std::string_view text, uint16_t* port) {
  if (text.empty() || text.size() > 5) return false;
  const char* end = text.data() + text.size();
  // std::from_chars() does not accept a sign or leading whitespace.
  const auto result = std::from_chars(text.data(), end, *port);
  return result.ec == std::errc() && result.ptr == end;
}

}  // namespace

std::vector<std::string> ParseNetAllowList(
    std::span<const std::string> values) {
  std::vector<std::string> rules;
  for (const std::string& value : values) {
    size_t begin = 0;
    while (begin <= value.size()) {
      size_t end = value.find(',', begin);
      if (end == std::string::npos) end = value.size();
      if (end > begin) rules.emplace_back(value.substr(begin, end - begin));
      begin = end + 1;
    }
  }
  return rules;
}

bool NormalizeNetHostName(std::string_view name, std::string* normalized) {
  const bool is_ascii = std::ranges::all_of(
      name, [](char c) { return static_cast<unsigned char>(c) < 0x80; });
  std::string host = is_ascii ? std::string(name) : ada::idna::to_ascii(name);
  if (host.ends_with('.')) host.pop_back();
  // The longest host name, in its textual form.
  if (host.empty() || host.size() > 253) return false;

  size_t label_start = 0;
  for (size_t i = 0; i <= host.size(); i++) {
    if (i < host.size() && host[i] != '.') {
      char& c = host[i];
      if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
      const bool valid = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                         c == '-' || c == '_';
      if (!valid) return false;
      continue;
    }
    const size_t label_size = i - label_start;
    if (label_size == 0 || label_size > 63) return false;
    if (i == host.size()) {
      // Resolvers take a name that ends in a number for an IPv4 address, in
      // decimal or in hexadecimal, including when it is not a valid one.
      std::string_view label(host.data() + label_start, label_size);
      if (label.starts_with("0x")) {
        label.remove_prefix(2);
        if (std::ranges::all_of(label, [](char c) {
              return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            })) {
          return false;
        }
      } else if (std::ranges::all_of(
                     label, [](char c) { return c >= '0' && c <= '9'; })) {
        return false;
      }
    }
    label_start = i + 1;
  }

  *normalized = std::move(host);
  return true;
}

bool ParseNetRule(std::string_view text, NetRule* rule) {
  std::string_view host = text;
  std::string_view port;
  bool has_port = false;
  bool is_ipv6 = false;

  if (text.starts_with('[')) {
    const size_t close = text.find(']');
    if (close == std::string_view::npos) return false;
    host = text.substr(1, close - 1);
    const std::string_view rest = text.substr(close + 1);
    if (!rest.empty()) {
      if (rest[0] != ':') return false;
      port = rest.substr(1);
      has_port = true;
    }
    is_ipv6 = true;
  } else if (std::count(text.begin(), text.end(), ':') > 1) {
    // An IPv6 address without brackets cannot be followed by a port.
    is_ipv6 = true;
  } else if (const size_t colon = text.find(':');
             colon != std::string_view::npos) {
    host = text.substr(0, colon);
    port = text.substr(colon + 1);
    has_port = true;
  }

  uint16_t port_number = 0;
  if (has_port && !ParsePort(port, &port_number)) return false;
  if (host.empty()) return false;

  const std::string address(host);
  rule->host.clear();
  if (is_ipv6) {
    if (!SocketAddress::New(AF_INET6, address.c_str(), 0, &rule->address)) {
      return false;
    }
  } else if (!SocketAddress::New(AF_INET, address.c_str(), 0, &rule->address) &&
             !NormalizeNetHostName(host, &rule->host)) {
    return false;
  }
  rule->port = has_port ? std::optional<uint16_t>(port_number) : std::nullopt;
  return true;
}

bool IsValidNetAllowRule(std::string_view rule) {
  NetRule parsed;
  return rule == "*" || ParseNetRule(rule, &parsed);
}

bool NetRuleMatches(const NetRule& rule, const NetRule& target) {
  if (rule.port.has_value() && rule.port != target.port) return false;
  if (rule.is_host() != target.is_host()) return false;
  if (rule.is_host()) return rule.host == target.host;
  return rule.address.is_match(target.address);
}

bool NetPermission::Entry::HasResolved(const SocketAddress& address) const {
  return std::ranges::any_of(resolved, [&](const SocketAddress& candidate) {
    return candidate.is_match(address);
  });
}

void NetPermission::Apply(Environment* env,
                          std::span<const std::string> allow,
                          PermissionScope scope) {
  RwLock::ScopedWriteLock lock(lock_);
  for (const std::string& text : allow) {
    if (text == "*") {
      granted_all_.store(true, std::memory_order_release);
      continue;
    }
    NetRule rule;
    if (ParseNetRule(text, &rule)) rules_.push_back({std::move(rule), {}});
  }
}

void NetPermission::Drop(Environment* env,
                         PermissionScope scope,
                         std::string_view param) {
  RwLock::ScopedWriteLock lock(lock_);
  if (param.empty()) {
    granted_all_.store(false, std::memory_order_release);
    rules_.clear();
    return;
  }
  // Only a rule that was granted can be dropped. Access to everything was
  // not granted through a rule, and can only be dropped as a whole.
  NetRule dropped;
  if (!ParseNetRule(param, &dropped)) return;
  std::erase_if(rules_, [&](const Entry& entry) {
    const NetRule& rule = entry.rule;
    if (rule.port != dropped.port || rule.is_host() != dropped.is_host()) {
      return false;
    }
    if (rule.is_host()) return rule.host == dropped.host;
    return rule.address.family() == dropped.address.family() &&
           rule.address.is_match(dropped.address);
  });
}

bool NetPermission::is_granted(Environment* env,
                               PermissionScope perm,
                               std::string_view param) const {
  if (granted_all_.load(std::memory_order_acquire)) return true;
  if (param.empty()) return false;
  NetRule target;
  if (!ParseNetRule(param, &target)) return false;
  RwLock::ScopedReadLock lock(lock_);
  return std::ranges::any_of(rules_, [&](const Entry& entry) {
    if (NetRuleMatches(entry.rule, target)) return true;
    // A rule for a host name grants access to the addresses the name was
    // resolved to.
    return entry.rule.is_host() && !target.is_host() &&
           (!entry.rule.port.has_value() || entry.rule.port == target.port) &&
           entry.HasResolved(target.address);
  });
}

bool NetPermission::is_lookup_granted(std::string_view name) const {
  if (granted_all_.load(std::memory_order_acquire)) return true;
  NetRule target;
  // A port is not part of a name.
  if (name.empty() || !ParseNetRule(name, &target) || target.port.has_value()) {
    return false;
  }
  RwLock::ScopedReadLock lock(lock_);
  return std::ranges::any_of(rules_, [&](const Entry& entry) {
    const NetRule& rule = entry.rule;
    if (target.is_host()) return rule.host == target.host;
    return rule.is_host() ? entry.HasResolved(target.address)
                          : rule.address.is_match(target.address);
  });
}

void NetPermission::AddResolvedAddresses(
    std::string_view hostname, std::span<const SocketAddress> addresses) {
  std::string host;
  if (addresses.empty() || !NormalizeNetHostName(hostname, &host)) return;
  RwLock::ScopedWriteLock lock(lock_);
  for (Entry& entry : rules_) {
    if (entry.rule.host != host) continue;
    for (const SocketAddress& address : addresses) {
      if (entry.HasResolved(address)) continue;
      if (entry.resolved.size() == kMaxResolvedAddresses) {
        entry.resolved.erase(entry.resolved.begin());
      }
      entry.resolved.push_back(address);
    }
  }
}

}  // namespace permission
}  // namespace node

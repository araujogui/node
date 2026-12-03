#include "permission/net_permission.h"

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

bool ParseNetRule(std::string_view text, NetRule* rule) {
  std::string_view host = text;
  std::string_view port;
  bool has_port = false;
  int family = AF_INET;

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
    family = AF_INET6;
  } else if (std::count(text.begin(), text.end(), ':') > 1) {
    // An IPv6 address without brackets cannot be followed by a port.
    family = AF_INET6;
  } else if (const size_t colon = text.find(':');
             colon != std::string_view::npos) {
    host = text.substr(0, colon);
    port = text.substr(colon + 1);
    has_port = true;
  }

  uint16_t port_number = 0;
  if (has_port && !ParsePort(port, &port_number)) return false;

  const std::string address(host);
  if (address.empty() ||
      !SocketAddress::New(family, address.c_str(), 0, &rule->address)) {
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
  return rule.address.is_match(target.address);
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
    if (ParseNetRule(text, &rule)) rules_.push_back(std::move(rule));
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
  std::erase_if(rules_, [&](const NetRule& rule) {
    return rule.port == dropped.port &&
           rule.address.family() == dropped.address.family() &&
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
  return std::ranges::any_of(rules_, [&](const NetRule& rule) {
    return NetRuleMatches(rule, target);
  });
}

}  // namespace permission
}  // namespace node

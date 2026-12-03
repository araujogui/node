#include "gtest/gtest.h"
#include "node.h"
#include "node_sockaddr-inl.h"
#include "node_test_fixture.h"
#include "permission/net_permission.h"

#include <string>
#include <string_view>
#include <vector>

using node::SocketAddress;
using node::permission::IsValidNetAllowRule;
using node::permission::NetPermission;
using node::permission::NetRule;
using node::permission::NetRuleMatches;
using node::permission::NormalizeNetHostName;
using node::permission::ParseNetAllowList;
using node::permission::ParseNetRule;
using node::permission::PermissionScope;

namespace {

bool Matches(std::string_view rule, std::string_view target) {
  NetRule parsed_rule;
  NetRule parsed_target;
  EXPECT_TRUE(ParseNetRule(rule, &parsed_rule)) << rule;
  EXPECT_TRUE(ParseNetRule(target, &parsed_target)) << target;
  return NetRuleMatches(parsed_rule, parsed_target);
}

}  // namespace

TEST(NetPermissionTest, ParseNetAllowList) {
  const std::vector<std::string> values = {
      "127.0.0.1,::1", "[::1]:80", "", ",10.0.0.1:443,,*,"};
  EXPECT_EQ(ParseNetAllowList(values),
            (std::vector<std::string>{
                "127.0.0.1", "::1", "[::1]:80", "10.0.0.1:443", "*"}));
}

TEST(NetPermissionTest, ParseNetRule) {
  NetRule rule;

  ASSERT_TRUE(ParseNetRule("127.0.0.1", &rule));
  EXPECT_EQ(rule.address.family(), AF_INET);
  EXPECT_EQ(rule.address.address(), "127.0.0.1");
  EXPECT_FALSE(rule.port.has_value());

  ASSERT_TRUE(ParseNetRule("127.0.0.1:8080", &rule));
  EXPECT_EQ(rule.address.address(), "127.0.0.1");
  EXPECT_EQ(rule.port, 8080);

  ASSERT_TRUE(ParseNetRule("127.0.0.1:0", &rule));
  EXPECT_EQ(rule.port, 0);

  ASSERT_TRUE(ParseNetRule("::1", &rule));
  EXPECT_EQ(rule.address.family(), AF_INET6);
  EXPECT_EQ(rule.address.address(), "::1");
  EXPECT_FALSE(rule.port.has_value());

  ASSERT_TRUE(ParseNetRule("[::1]", &rule));
  EXPECT_EQ(rule.address.address(), "::1");
  EXPECT_FALSE(rule.port.has_value());

  ASSERT_TRUE(ParseNetRule("[2001:db8::1]:65535", &rule));
  EXPECT_FALSE(rule.is_host());
  EXPECT_EQ(rule.address.address(), "2001:db8::1");
  EXPECT_EQ(rule.port, 65535);

  ASSERT_TRUE(ParseNetRule("Example.COM", &rule));
  EXPECT_TRUE(rule.is_host());
  EXPECT_EQ(rule.host, "example.com");
  EXPECT_FALSE(rule.port.has_value());

  ASSERT_TRUE(ParseNetRule("localhost:8080", &rule));
  EXPECT_EQ(rule.host, "localhost");
  EXPECT_EQ(rule.port, 8080);

  // A rule for an IP address does not keep the host name of the rule that
  // was parsed into the same object before it.
  ASSERT_TRUE(ParseNetRule("127.0.0.1", &rule));
  EXPECT_FALSE(rule.is_host());
}

TEST(NetPermissionTest, NormalizeNetHostName) {
  std::string host;

  ASSERT_TRUE(NormalizeNetHostName("example.com", &host));
  EXPECT_EQ(host, "example.com");
  ASSERT_TRUE(NormalizeNetHostName("WWW.Example.COM.", &host));
  EXPECT_EQ(host, "www.example.com");
  ASSERT_TRUE(NormalizeNetHostName("localhost", &host));
  EXPECT_EQ(host, "localhost");
  ASSERT_TRUE(NormalizeNetHostName("_dmarc.my-host.example", &host));
  EXPECT_EQ(host, "_dmarc.my-host.example");
  ASSERT_TRUE(NormalizeNetHostName("b\xc3\xbc"
                                   "cher.example",
                                   &host));
  EXPECT_EQ(host, "xn--bcher-kva.example");
  ASSERT_TRUE(NormalizeNetHostName("xn--bcher-kva.example", &host));
  EXPECT_EQ(host, "xn--bcher-kva.example");
  ASSERT_TRUE(NormalizeNetHostName("1.example", &host));
  EXPECT_EQ(host, "1.example");
  ASSERT_TRUE(NormalizeNetHostName("0xg", &host));
  EXPECT_EQ(host, "0xg");
  ASSERT_TRUE(NormalizeNetHostName(std::string(63, 'a') + ".example", &host));

  EXPECT_FALSE(NormalizeNetHostName("", &host));
  EXPECT_FALSE(NormalizeNetHostName(".", &host));
  EXPECT_FALSE(NormalizeNetHostName("example..com", &host));
  EXPECT_FALSE(NormalizeNetHostName(".example.com", &host));
  EXPECT_FALSE(NormalizeNetHostName("example.com..", &host));
  EXPECT_FALSE(NormalizeNetHostName("exam ple.com", &host));
  EXPECT_FALSE(NormalizeNetHostName("example.com/path", &host));
  EXPECT_FALSE(NormalizeNetHostName("user@example.com", &host));
  EXPECT_FALSE(NormalizeNetHostName("*.example.com", &host));
  EXPECT_FALSE(NormalizeNetHostName("example.com:80", &host));
  EXPECT_FALSE(NormalizeNetHostName(std::string(64, 'a') + ".example", &host));
  EXPECT_FALSE(NormalizeNetHostName(std::string(254, 'a'), &host));
  // Names that end in a number are IPv4 addresses, valid or not.
  EXPECT_FALSE(NormalizeNetHostName("127.0.0.1", &host));
  EXPECT_FALSE(NormalizeNetHostName("127.1", &host));
  EXPECT_FALSE(NormalizeNetHostName("256.0.0.1", &host));
  EXPECT_FALSE(NormalizeNetHostName("2130706433", &host));
  EXPECT_FALSE(NormalizeNetHostName("0x7f000001", &host));
  EXPECT_FALSE(NormalizeNetHostName("0X7F.1", &host));
  EXPECT_FALSE(NormalizeNetHostName("example.123", &host));
  EXPECT_FALSE(NormalizeNetHostName("example.0x", &host));
}

TEST(NetPermissionTest, IsValidNetAllowRule) {
  EXPECT_TRUE(IsValidNetAllowRule("*"));
  EXPECT_TRUE(IsValidNetAllowRule("0.0.0.0"));
  EXPECT_TRUE(IsValidNetAllowRule("::"));
  EXPECT_TRUE(IsValidNetAllowRule("[::]:0"));
  EXPECT_TRUE(IsValidNetAllowRule("192.168.1.10:443"));
  EXPECT_TRUE(IsValidNetAllowRule("example.com"));
  EXPECT_TRUE(IsValidNetAllowRule("example.com:443"));
  EXPECT_TRUE(IsValidNetAllowRule("localhost"));
  EXPECT_TRUE(IsValidNetAllowRule("localhost:0"));

  EXPECT_FALSE(IsValidNetAllowRule(""));
  EXPECT_FALSE(IsValidNetAllowRule("**"));
  EXPECT_FALSE(IsValidNetAllowRule("*:80"));
  EXPECT_FALSE(IsValidNetAllowRule("*.example.com"));
  EXPECT_FALSE(IsValidNetAllowRule("example.com:"));
  EXPECT_FALSE(IsValidNetAllowRule("example.com:https"));
  EXPECT_FALSE(IsValidNetAllowRule("example.com/path"));
  EXPECT_FALSE(IsValidNetAllowRule("[example.com]:443"));
  EXPECT_FALSE(IsValidNetAllowRule("[localhost]"));
  EXPECT_FALSE(IsValidNetAllowRule("127.0.0.1:"));
  EXPECT_FALSE(IsValidNetAllowRule("127.0.0.1:http"));
  EXPECT_FALSE(IsValidNetAllowRule("127.0.0.1:-1"));
  EXPECT_FALSE(IsValidNetAllowRule("127.0.0.1:+80"));
  EXPECT_FALSE(IsValidNetAllowRule("127.0.0.1: 80"));
  EXPECT_FALSE(IsValidNetAllowRule("127.0.0.1:65536"));
  EXPECT_FALSE(IsValidNetAllowRule("127.0.0.1:080808"));
  EXPECT_FALSE(IsValidNetAllowRule("127.0.0.1/8"));
  EXPECT_FALSE(IsValidNetAllowRule("127.1"));
  EXPECT_FALSE(IsValidNetAllowRule("256.0.0.1"));
  EXPECT_FALSE(IsValidNetAllowRule(":80"));
  EXPECT_FALSE(IsValidNetAllowRule("[]:80"));
  EXPECT_FALSE(IsValidNetAllowRule("[::1"));
  EXPECT_FALSE(IsValidNetAllowRule("[::1]80"));
  EXPECT_FALSE(IsValidNetAllowRule("[127.0.0.1]:80"));
  EXPECT_FALSE(IsValidNetAllowRule("::1:80:zz"));
  EXPECT_FALSE(IsValidNetAllowRule("http://127.0.0.1"));
}

TEST(NetPermissionTest, NetRuleMatches) {
  // Without a port, a rule grants every port.
  EXPECT_TRUE(Matches("127.0.0.1", "127.0.0.1:80"));
  EXPECT_TRUE(Matches("127.0.0.1", "127.0.0.1:0"));
  EXPECT_TRUE(Matches("127.0.0.1", "127.0.0.1"));
  EXPECT_FALSE(Matches("127.0.0.1", "127.0.0.2:80"));
  EXPECT_FALSE(Matches("0.0.0.0", "127.0.0.1:80"));

  // With a port, a rule grants that port only.
  EXPECT_TRUE(Matches("127.0.0.1:80", "127.0.0.1:80"));
  EXPECT_FALSE(Matches("127.0.0.1:80", "127.0.0.1:81"));
  EXPECT_FALSE(Matches("127.0.0.1:80", "127.0.0.1:0"));
  EXPECT_FALSE(Matches("127.0.0.1:80", "127.0.0.1"));
  EXPECT_TRUE(Matches("127.0.0.1:0", "127.0.0.1:0"));
  EXPECT_FALSE(Matches("127.0.0.1:0", "127.0.0.1:80"));

  EXPECT_TRUE(Matches("::1", "[::1]:80"));
  EXPECT_TRUE(Matches("[::1]:80", "[0:0:0:0:0:0:0:1]:80"));
  EXPECT_FALSE(Matches("[::1]:80", "[::1]:81"));
  EXPECT_FALSE(Matches("::1", "[::2]:80"));
  EXPECT_FALSE(Matches("::", "[::1]:80"));

  // An IPv4 address and its IPv4-mapped IPv6 form are the same address.
  EXPECT_TRUE(Matches("127.0.0.1", "[::ffff:127.0.0.1]:80"));
  EXPECT_TRUE(Matches("[::ffff:127.0.0.1]:80", "127.0.0.1:80"));
  EXPECT_FALSE(Matches("127.0.0.1", "[::1]:80"));
  EXPECT_FALSE(Matches("::1", "127.0.0.1:80"));

  // Host names
  EXPECT_TRUE(Matches("example.com", "example.com"));
  EXPECT_TRUE(Matches("example.com", "example.com:443"));
  EXPECT_TRUE(Matches("example.com", "EXAMPLE.com.:443"));
  EXPECT_TRUE(Matches("example.com:443", "example.com:443"));
  EXPECT_FALSE(Matches("example.com:443", "example.com:80"));
  EXPECT_FALSE(Matches("example.com:443", "example.com"));
  EXPECT_FALSE(Matches("example.com", "www.example.com:443"));
  EXPECT_FALSE(Matches("www.example.com", "example.com:443"));
  EXPECT_FALSE(Matches("example.com", "example.org:443"));

  // A host name and an IP address never match each other.
  EXPECT_FALSE(Matches("localhost", "127.0.0.1:80"));
  EXPECT_FALSE(Matches("127.0.0.1", "localhost:80"));
}

TEST(NetPermissionTest, ResolvedAddresses) {
  NetPermission permission;
  const std::vector<std::string> rules = {"example.com:443", "10.0.0.1:80"};
  permission.Apply(nullptr, rules, PermissionScope::kNet);
  const auto granted = [&](std::string_view resource) {
    return permission.is_granted(nullptr, PermissionScope::kNet, resource);
  };

  // Names and addresses that a rule is for can be resolved, whatever the
  // port of the rule.
  EXPECT_TRUE(permission.is_lookup_granted("example.com"));
  EXPECT_TRUE(permission.is_lookup_granted("EXAMPLE.com."));
  EXPECT_TRUE(permission.is_lookup_granted("10.0.0.1"));
  EXPECT_FALSE(permission.is_lookup_granted("www.example.com"));
  EXPECT_FALSE(permission.is_lookup_granted("example.org"));
  EXPECT_FALSE(permission.is_lookup_granted("10.0.0.2"));
  EXPECT_FALSE(permission.is_lookup_granted("192.0.2.1"));
  EXPECT_FALSE(permission.is_lookup_granted("example.com:443"));
  EXPECT_FALSE(permission.is_lookup_granted(""));
  EXPECT_FALSE(permission.is_lookup_granted("not a name"));

  EXPECT_TRUE(granted("example.com:443"));
  EXPECT_FALSE(granted("192.0.2.1:443"));

  SocketAddress resolved;
  ASSERT_TRUE(SocketAddress::New("192.0.2.1", 0, &resolved));
  const std::vector<SocketAddress> addresses = {resolved};

  // The addresses of a name that no rule is for are not recorded.
  permission.AddResolvedAddresses("example.org", addresses);
  EXPECT_FALSE(granted("192.0.2.1:443"));

  // The addresses a name was resolved to are granted on the port of the rule.
  permission.AddResolvedAddresses("Example.COM.", addresses);
  EXPECT_TRUE(granted("192.0.2.1:443"));
  EXPECT_TRUE(granted("[::ffff:192.0.2.1]:443"));
  EXPECT_FALSE(granted("192.0.2.1:80"));
  EXPECT_FALSE(granted("192.0.2.1"));
  EXPECT_FALSE(granted("192.0.2.2:443"));
  EXPECT_TRUE(permission.is_lookup_granted("192.0.2.1"));

  // Only the most recent addresses are kept.
  std::vector<SocketAddress> many;
  for (size_t i = 0; i < NetPermission::kMaxResolvedAddresses; i++) {
    SocketAddress address;
    const std::string ip =
        "198.51." + std::to_string(i / 256) + "." + std::to_string(i % 256);
    ASSERT_TRUE(SocketAddress::New(ip.c_str(), 0, &address));
    many.push_back(address);
  }
  permission.AddResolvedAddresses("example.com", many);
  EXPECT_FALSE(granted("192.0.2.1:443"));
  EXPECT_TRUE(granted("198.51.0.0:443"));
  EXPECT_TRUE(granted("198.51.0.255:443"));

  // Dropping the rule drops the addresses.
  permission.Drop(nullptr, PermissionScope::kNet, "example.com:443");
  EXPECT_FALSE(granted("example.com:443"));
  EXPECT_FALSE(granted("198.51.0.0:443"));
  EXPECT_FALSE(permission.is_lookup_granted("example.com"));
  EXPECT_TRUE(granted("10.0.0.1:80"));
}

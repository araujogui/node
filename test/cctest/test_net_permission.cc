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

  ASSERT_TRUE(ParseNetRule("10.0.0.0/8", &rule));
  EXPECT_EQ(rule.address.address(), "10.0.0.0");
  EXPECT_EQ(rule.prefix, 8);
  EXPECT_EQ(rule.prefix_length(), 8);
  EXPECT_FALSE(rule.port.has_value());

  ASSERT_TRUE(ParseNetRule("192.168.1.0/24:443", &rule));
  EXPECT_EQ(rule.address.address(), "192.168.1.0");
  EXPECT_EQ(rule.prefix, 24);
  EXPECT_EQ(rule.port, 443);

  ASSERT_TRUE(ParseNetRule("fd00::/8", &rule));
  EXPECT_EQ(rule.address.family(), AF_INET6);
  EXPECT_EQ(rule.prefix, 8);
  EXPECT_FALSE(rule.port.has_value());

  ASSERT_TRUE(ParseNetRule("[2001:db8::]/32:53", &rule));
  EXPECT_EQ(rule.address.address(), "2001:db8::");
  EXPECT_EQ(rule.prefix, 32);
  EXPECT_EQ(rule.port, 53);

  // A rule for an IP address does not keep the host name or the range of
  // the rule that was parsed into the same object before it.
  ASSERT_TRUE(ParseNetRule("localhost", &rule));
  ASSERT_TRUE(ParseNetRule("127.0.0.1", &rule));
  EXPECT_FALSE(rule.is_host());
  EXPECT_FALSE(rule.prefix.has_value());
  EXPECT_EQ(rule.prefix_length(), 32);
  ASSERT_TRUE(ParseNetRule("::1", &rule));
  EXPECT_EQ(rule.prefix_length(), 128);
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
  EXPECT_TRUE(IsValidNetAllowRule("10.0.0.0/8"));
  EXPECT_TRUE(IsValidNetAllowRule("0.0.0.0/0"));
  EXPECT_TRUE(IsValidNetAllowRule("10.1.2.3/32:443"));
  EXPECT_TRUE(IsValidNetAllowRule("fd00::/8"));
  EXPECT_TRUE(IsValidNetAllowRule("::/0"));
  EXPECT_TRUE(IsValidNetAllowRule("[fd00::]/8"));
  EXPECT_TRUE(IsValidNetAllowRule("[fd00::]/128:443"));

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
  EXPECT_FALSE(IsValidNetAllowRule("127.0.0.1/"));
  EXPECT_FALSE(IsValidNetAllowRule("127.0.0.1/33"));
  EXPECT_FALSE(IsValidNetAllowRule("127.0.0.1/-1"));
  EXPECT_FALSE(IsValidNetAllowRule("127.0.0.1/+8"));
  EXPECT_FALSE(IsValidNetAllowRule("127.0.0.1/8/8"));
  EXPECT_FALSE(IsValidNetAllowRule("127.0.0.1/8x"));
  EXPECT_FALSE(IsValidNetAllowRule("127.0.0.1/255.0.0.0"));
  EXPECT_FALSE(IsValidNetAllowRule("127.0.0.1:80/8"));
  EXPECT_FALSE(IsValidNetAllowRule("::1/129"));
  EXPECT_FALSE(IsValidNetAllowRule("[::1/64]"));
  EXPECT_FALSE(IsValidNetAllowRule("[::1]/64x"));
  EXPECT_FALSE(IsValidNetAllowRule("[::1]/"));
  EXPECT_FALSE(IsValidNetAllowRule("example.com/24"));
  EXPECT_FALSE(IsValidNetAllowRule("localhost/8:80"));
  EXPECT_FALSE(IsValidNetAllowRule("/8"));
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
  EXPECT_FALSE(Matches("0.0.0.0/0", "localhost:80"));
}

TEST(NetPermissionTest, NetRuleMatchesRange) {
  EXPECT_TRUE(Matches("10.0.0.0/8", "10.0.0.0:80"));
  EXPECT_TRUE(Matches("10.0.0.0/8", "10.255.255.255:80"));
  EXPECT_TRUE(Matches("10.0.0.0/8", "10.1.2.3"));
  EXPECT_FALSE(Matches("10.0.0.0/8", "11.0.0.0:80"));
  EXPECT_FALSE(Matches("10.0.0.0/8", "9.255.255.255:80"));

  // The range is the same whichever of its addresses it is written with.
  EXPECT_TRUE(Matches("10.1.2.3/8", "10.200.0.1:80"));

  EXPECT_TRUE(Matches("192.168.1.0/24:443", "192.168.1.200:443"));
  EXPECT_FALSE(Matches("192.168.1.0/24:443", "192.168.1.200:80"));
  EXPECT_FALSE(Matches("192.168.1.0/24:443", "192.168.1.200"));
  EXPECT_FALSE(Matches("192.168.1.0/24:443", "192.168.2.1:443"));

  EXPECT_TRUE(Matches("192.168.1.128/25", "192.168.1.129:1"));
  EXPECT_FALSE(Matches("192.168.1.128/25", "192.168.1.127:1"));
  EXPECT_TRUE(Matches("10.1.2.3/32", "10.1.2.3:1"));
  EXPECT_FALSE(Matches("10.1.2.3/32", "10.1.2.4:1"));
  EXPECT_TRUE(Matches("10.1.2.2/31", "10.1.2.3:1"));
  EXPECT_FALSE(Matches("10.1.2.2/31", "10.1.2.4:1"));

  EXPECT_TRUE(Matches("0.0.0.0/0", "203.0.113.9:1"));
  EXPECT_TRUE(Matches("0.0.0.0/0", "[::ffff:203.0.113.9]:1"));
  EXPECT_FALSE(Matches("0.0.0.0/0", "[2001:db8::1]:1"));
  EXPECT_FALSE(Matches("0.0.0.0/0", "[::1]:1"));

  EXPECT_TRUE(Matches("fd00::/8", "[fd12:3456::1]:53"));
  EXPECT_FALSE(Matches("fd00::/8", "[fe80::1]:53"));
  EXPECT_TRUE(Matches("[2001:db8::]/32:53", "[2001:db8:ffff::1]:53"));
  EXPECT_FALSE(Matches("[2001:db8::]/32:53", "[2001:db8:ffff::1]:54"));
  EXPECT_FALSE(Matches("[2001:db8::]/32:53", "[2001:db9::1]:53"));
  EXPECT_TRUE(Matches("2001:db8::/127", "[2001:db8::1]:1"));
  EXPECT_FALSE(Matches("2001:db8::/127", "[2001:db8::2]:1"));
  EXPECT_TRUE(Matches("::1/128", "[::1]:1"));
  EXPECT_FALSE(Matches("::1/128", "[::2]:1"));

  // An IPv4 address and its IPv4-mapped IPv6 form are the same address.
  EXPECT_TRUE(Matches("10.0.0.0/8", "[::ffff:10.1.2.3]:80"));
  EXPECT_FALSE(Matches("10.0.0.0/8", "[::ffff:11.1.2.3]:80"));
  EXPECT_FALSE(Matches("10.0.0.0/8", "[2001:db8::1]:80"));
  EXPECT_TRUE(Matches("::ffff:10.0.0.0/104", "10.1.2.3:80"));
  EXPECT_FALSE(Matches("::ffff:10.0.0.0/104", "11.1.2.3:80"));
  // Every IPv4 address has an IPv6 form.
  EXPECT_TRUE(Matches("::/0", "[2001:db8::1]:80"));
  EXPECT_TRUE(Matches("::/0", "10.1.2.3:80"));

  // A target that is a range is granted by a range that contains it.
  EXPECT_TRUE(Matches("10.0.0.0/8", "10.0.0.0/8"));
  EXPECT_TRUE(Matches("10.0.0.0/8", "10.9.0.0/16"));
  EXPECT_TRUE(Matches("10.0.0.0/8", "10.9.8.7/32"));
  EXPECT_FALSE(Matches("10.0.0.0/8", "10.0.0.0/7"));
  EXPECT_FALSE(Matches("10.0.0.0/8", "0.0.0.0/0"));
  EXPECT_FALSE(Matches("10.0.0.0/8", "11.0.0.0/16"));
  EXPECT_TRUE(Matches("10.0.0.0/8", "10.9.0.0/16:80"));
  EXPECT_FALSE(Matches("10.0.0.0/8:80", "10.9.0.0/16"));
  EXPECT_TRUE(Matches("10.1.2.3", "10.1.2.3/32"));
  EXPECT_FALSE(Matches("10.1.2.3", "10.1.2.0/24"));
  EXPECT_TRUE(Matches("fd00::/8", "fd12::/16"));
  EXPECT_FALSE(Matches("fd00::/8", "fc00::/7"));
  EXPECT_FALSE(Matches("::/0", "10.0.0.0/8"));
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

  // Addresses can be resolved when a range contains them.
  const std::vector<std::string> ranges = {"172.16.0.0/12:443"};
  permission.Apply(nullptr, ranges, PermissionScope::kNet);
  EXPECT_TRUE(permission.is_lookup_granted("172.20.1.1"));
  EXPECT_FALSE(permission.is_lookup_granted("172.32.1.1"));

  // A range is dropped as it was granted.
  permission.Drop(nullptr, PermissionScope::kNet, "172.16.0.0/12");
  permission.Drop(nullptr, PermissionScope::kNet, "172.16.0.0/13:443");
  permission.Drop(nullptr, PermissionScope::kNet, "172.20.1.1:443");
  EXPECT_TRUE(granted("172.20.1.1:443"));
  permission.Drop(nullptr, PermissionScope::kNet, "172.31.255.255/12:443");
  EXPECT_FALSE(granted("172.20.1.1:443"));

  // Dropping the rule drops the addresses.
  permission.Drop(nullptr, PermissionScope::kNet, "example.com:443");
  EXPECT_FALSE(granted("example.com:443"));
  EXPECT_FALSE(granted("198.51.0.0:443"));
  EXPECT_FALSE(permission.is_lookup_granted("example.com"));
  EXPECT_TRUE(granted("10.0.0.1:80"));
}

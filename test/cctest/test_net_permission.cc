#include "gtest/gtest.h"
#include "node.h"
#include "node_sockaddr-inl.h"
#include "node_test_fixture.h"
#include "permission/net_permission.h"

#include <string>
#include <string_view>
#include <vector>

using node::permission::IsValidNetAllowRule;
using node::permission::NetRule;
using node::permission::NetRuleMatches;
using node::permission::ParseNetAllowList;
using node::permission::ParseNetRule;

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
  EXPECT_EQ(rule.address.address(), "2001:db8::1");
  EXPECT_EQ(rule.port, 65535);
}

TEST(NetPermissionTest, IsValidNetAllowRule) {
  EXPECT_TRUE(IsValidNetAllowRule("*"));
  EXPECT_TRUE(IsValidNetAllowRule("0.0.0.0"));
  EXPECT_TRUE(IsValidNetAllowRule("::"));
  EXPECT_TRUE(IsValidNetAllowRule("[::]:0"));
  EXPECT_TRUE(IsValidNetAllowRule("192.168.1.10:443"));

  EXPECT_FALSE(IsValidNetAllowRule(""));
  EXPECT_FALSE(IsValidNetAllowRule("**"));
  EXPECT_FALSE(IsValidNetAllowRule("*:80"));
  EXPECT_FALSE(IsValidNetAllowRule("example.com"));
  EXPECT_FALSE(IsValidNetAllowRule("example.com:443"));
  EXPECT_FALSE(IsValidNetAllowRule("localhost"));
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
}

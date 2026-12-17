const std = @import("std");
const http = std.http;

const dispatch_config = @import("config.zig");
pub const Action = dispatch_config.Action;
pub const MethodMatcher = dispatch_config.MethodMatcher;
pub const Rule = dispatch_config.Rule;

pub const Evaluation = union(enum) {
    matched: Rule,
    default_deny,

    pub fn action(self: Evaluation) Action {
        return switch (self) {
            .matched => |rule| rule.action,
            .default_deny => .deny,
        };
    }
};

/// Evaluates `rules` in order for a given `http.Method` and request target
/// (stripping any `?query` or `#fragment`). Fails closed with `.deny` when no rule matches.
pub fn evaluate(rules: []const Rule, method: http.Method, target: []const u8) Action {
    return evaluateDetailed(rules, method, target).action();
}

/// Evaluates `rules` in order and returns `.{ .matched = rule }` for the first
/// matching rule, or `.default_deny` if none matched.
pub fn evaluateDetailed(rules: []const Rule, method: http.Method, target: []const u8) Evaluation {
    const path = stripQuery(target);

    for (rules) |rule| {
        if (matchMethod(rule.method, method) and matchPath(rule.path, path)) {
            return .{ .matched = rule };
        }
    }

    return .default_deny;
}

/// Strips any `?query` or `#fragment` suffix from an HTTP request target.
pub fn stripQuery(target: []const u8) []const u8 {
    if (std.mem.findAny(u8, target, "?#")) |idx| {
        return target[0..idx];
    }
    return target;
}

/// Matches a typed `MethodMatcher` against `method`.
pub fn matchMethod(matcher: MethodMatcher, method: http.Method) bool {
    return switch (matcher) {
        .any => true,
        .exact => |m| m == method,
    };
}

/// Matches a rule path glob pattern (supporting `*` wildcards) against `path`.
pub fn matchPath(pattern: []const u8, path: []const u8) bool {
    var p_idx: usize = 0;
    var s_idx: usize = 0;
    var star_idx: ?usize = null;
    var match_idx: usize = 0;

    while (s_idx < path.len) {
        if (p_idx < pattern.len and pattern[p_idx] == '*') {
            star_idx = p_idx;
            match_idx = s_idx;
            p_idx += 1;
        } else if (p_idx < pattern.len and pattern[p_idx] == path[s_idx]) {
            p_idx += 1;
            s_idx += 1;
        } else if (star_idx) |star| {
            p_idx = star + 1;
            match_idx += 1;
            s_idx = match_idx;
        } else {
            return false;
        }
    }

    while (p_idx < pattern.len and pattern[p_idx] == '*') {
        p_idx += 1;
    }

    return p_idx == pattern.len;
}

test "evaluate matches stripe, hubspot, and s3 rules from koop.json" {
    const gpa = std.testing.allocator;
    const json =
        \\{
        \\  "services": [
        \\    {
        \\      "name": "stripe",
        \\      "upstream": "https://api.stripe.com",
        \\      "auth": {
        \\        "type": "static_header",
        \\        "header": "Authorization",
        \\        "prefix": "Bearer ",
        \\        "secret_env": "REAL_STRIPE_KEY"
        \\      },
        \\      "rules": [
        \\        { "method": "GET", "path": "/v1/*", "action": "allow" },
        \\        { "method": "POST", "path": "/v1/refunds", "action": "approve" },
        \\        { "method": "DELETE", "path": "/*", "action": "deny" }
        \\      ]
        \\    },
        \\    {
        \\      "name": "hubspot",
        \\      "upstream": "https://api.hubapi.com",
        \\      "auth": {
        \\        "type": "oauth2_refresh",
        \\        "token_url": "https://api.hubapi.com/oauth/v1/token",
        \\        "client_id_env": "HUBSPOT_CLIENT_ID",
        \\        "client_secret_env": "HUBSPOT_CLIENT_SECRET",
        \\        "refresh_token_env": "HUBSPOT_REFRESH_TOKEN"
        \\      },
        \\      "rules": [
        \\        { "method": "GET", "path": "/crm/v3/*", "action": "allow" },
        \\        { "method": "PATCH", "path": "/crm/v3/objects/deals/*", "action": "approve" }
        \\      ]
        \\    }
        \\  ]
        \\}
    ;

    const parsed = try dispatch_config.parseFromSlice(gpa, json);
    defer parsed.deinit();

    const stripe_rules = parsed.value.services[0].rules;
    try std.testing.expectEqual(Action.allow, evaluate(stripe_rules, .GET, "/v1/charges"));
    try std.testing.expectEqual(Action.allow, evaluate(stripe_rules, .GET, "/v1/charges?limit=10"));
    try std.testing.expectEqual(Action.approve, evaluate(stripe_rules, .POST, "/v1/refunds"));
    try std.testing.expectEqual(Action.approve, evaluate(stripe_rules, .POST, "/v1/refunds?charge=ch_1"));
    try std.testing.expectEqual(Action.deny, evaluate(stripe_rules, .DELETE, "/v1/customers/cus_1"));
    // Fail-closed default when no rule matches:
    try std.testing.expectEqual(Action.deny, evaluate(stripe_rules, .POST, "/v1/charges"));
    try std.testing.expectEqual(Action.deny, evaluate(stripe_rules, .GET, "/v2/charges"));

    const hubspot_rules = parsed.value.services[1].rules;
    try std.testing.expectEqual(Action.allow, evaluate(hubspot_rules, .GET, "/crm/v3/objects/contacts"));
    try std.testing.expectEqual(Action.approve, evaluate(hubspot_rules, .PATCH, "/crm/v3/objects/deals/123"));
    try std.testing.expectEqual(Action.deny, evaluate(hubspot_rules, .POST, "/crm/v3/objects/deals/123"));
}

test "evaluateDetailed returns matched rule or default_deny and preserves precedence" {
    const rules = [_]Rule{
        .{ .method = .{ .exact = .POST }, .path = "/v1/refunds", .action = .approve },
        .{ .method = .any, .path = "/v1/*", .action = .allow },
    };

    const res1 = evaluateDetailed(&rules, .POST, "/v1/refunds");
    try std.testing.expectEqual(Action.approve, res1.action());
    try std.testing.expectEqualStrings("/v1/refunds", res1.matched.path);

    const res2 = evaluateDetailed(&rules, .PUT, "/v1/customers");
    try std.testing.expectEqual(Action.allow, res2.action());
    try std.testing.expectEqual(MethodMatcher.any, res2.matched.method);

    const res3 = evaluateDetailed(&rules, .GET, "/other");
    try std.testing.expectEqual(Action.deny, res3.action());
    try std.testing.expectEqual(Evaluation.default_deny, res3);
}

test "matchPath handles middle wildcards and exact paths" {
    try std.testing.expect(matchPath("/v1/*/refunds", "/v1/ch_123/refunds"));
    try std.testing.expect(!matchPath("/v1/*/refunds", "/v1/ch_123/capture"));
    try std.testing.expect(matchPath("/v1/refunds", "/v1/refunds"));
    try std.testing.expect(!matchPath("/v1/refunds", "/v1/refunds/extra"));
    try std.testing.expect(matchPath("/*", "/"));
}

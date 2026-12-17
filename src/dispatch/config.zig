const std = @import("std");
const Io = std.Io;
const breaker_mod = @import("../breaker.zig");

pub const BreakerConfig = breaker_mod.Config;
pub const max_config_bytes: usize = 1024 * 1024;

pub const Action = enum {
    allow,
    approve,
    deny,
};

pub const MethodMatcher = union(enum) {
    any,
    exact: std.http.Method,

    pub fn parseSlice(s: []const u8) error{InvalidEnumTag}!MethodMatcher {
        if (std.mem.eql(u8, s, "*")) return .any;
        if (s.len == 0 or s.len > 16) return error.InvalidEnumTag;

        var upper_buf: [16]u8 = undefined;
        const upper = std.ascii.upperString(&upper_buf, s);
        const method = std.meta.stringToEnum(std.http.Method, upper) orelse return error.InvalidEnumTag;
        return .{ .exact = method };
    }

    pub fn jsonParse(
        allocator: std.mem.Allocator,
        source: anytype,
        options: std.json.ParseOptions,
    ) std.json.ParseError(@TypeOf(source.*))!MethodMatcher {
        const token = try source.nextAllocMax(allocator, .alloc_if_needed, options.max_value_len.?);
        defer switch (token) {
            .allocated_string => |buf| allocator.free(buf),
            else => {},
        };
        const slice = switch (token) {
            inline .string, .allocated_string => |s| s,
            else => return error.UnexpectedToken,
        };
        return parseSlice(slice);
    }

    pub fn jsonParseFromValue(
        allocator: std.mem.Allocator,
        source: std.json.Value,
        options: std.json.ParseOptions,
    ) std.json.ParseFromValueError!MethodMatcher {
        _ = allocator;
        _ = options;
        return switch (source) {
            .string => |s| parseSlice(s),
            else => error.UnexpectedToken,
        };
    }
};

pub const Rule = struct {
    method: MethodMatcher,
    path: []const u8,
    action: Action,
};

pub const AuthType = enum {
    static_header,
    oauth2_refresh,
    aws_sigv4,
};

pub const Auth = union(AuthType) {
    static_header: StaticHeader,
    oauth2_refresh: OAuth2Refresh,
    aws_sigv4: AwsSigV4,

    pub const StaticHeader = struct {
        header: []const u8,
        prefix: []const u8 = "",
        secret_env: []const u8,
    };

    pub const OAuth2Refresh = struct {
        token_url: []const u8,
        client_id_env: []const u8,
        client_secret_env: []const u8,
        refresh_token_env: []const u8,
        state_file: ?[]const u8 = null,
    };

    pub const AwsSigV4 = struct {
        region: []const u8,
        service: []const u8,
        access_key_env: []const u8,
        secret_key_env: []const u8,
    };

    pub fn jsonParse(
        allocator: std.mem.Allocator,
        source: anytype,
        options: std.json.ParseOptions,
    ) std.json.ParseError(@TypeOf(source.*))!Auth {
        const value = try std.json.Value.jsonParse(allocator, source, options);
        return jsonParseFromValue(allocator, value, options);
    }

    pub fn jsonParseFromValue(
        allocator: std.mem.Allocator,
        source: std.json.Value,
        options: std.json.ParseOptions,
    ) std.json.ParseFromValueError!Auth {
        const obj = switch (source) {
            .object => |map| map,
            else => return error.UnexpectedToken,
        };

        const type_val = obj.get("type") orelse return error.MissingField;
        const type_str = switch (type_val) {
            .string => |s| s,
            else => return error.UnexpectedToken,
        };
        const auth_type = std.meta.stringToEnum(AuthType, type_str) orelse return error.InvalidEnumTag;

        var filtered = try obj.clone(allocator);
        defer filtered.deinit(allocator);
        _ = filtered.swapRemove("type");

        const filtered_val: std.json.Value = .{ .object = filtered };
        return switch (auth_type) {
            .static_header => .{
                .static_header = try std.json.parseFromValueLeaky(StaticHeader, allocator, filtered_val, options),
            },
            .oauth2_refresh => .{
                .oauth2_refresh = try std.json.parseFromValueLeaky(OAuth2Refresh, allocator, filtered_val, options),
            },
            .aws_sigv4 => .{
                .aws_sigv4 = try std.json.parseFromValueLeaky(AwsSigV4, allocator, filtered_val, options),
            },
        };
    }
};

pub const Service = struct {
    name: []const u8,
    upstream: []const u8,
    auth: Auth,
    rules: []const Rule = &.{},
    breaker: ?BreakerConfig = null,
};

pub const ApprovalConfig = struct {
    slack_webhook_env: []const u8,
    timeout_sec: u32,
};

pub const Config = struct {
    listen_host: []const u8 = "127.0.0.1",
    listen_port: u16 = 8080,
    approval_timeout_sec: u32 = 300,
    slack_webhook_env: ?[]const u8 = null,
    admin_token_env: ?[]const u8 = null,
    slack_signing_secret_env: ?[]const u8 = null,
    callback_base_url: ?[]const u8 = null,
    audit_log: ?[]const u8 = null,
    breaker: ?BreakerConfig = null,
    services: []const Service = &.{},

    pub fn approvalConfig(self: Config) ?ApprovalConfig {
        const webhook = self.slack_webhook_env orelse return null;
        return .{
            .slack_webhook_env = webhook,
            .timeout_sec = self.approval_timeout_sec,
        };
    }
};

pub const ConfigSource = union(enum) {
    default_home,
    path: []const u8,
};

pub const ValidateError = error{
    EmptyServiceName,
    ReservedServiceName,
    DuplicateServiceName,
    InvalidUpstreamUri,
    InvalidTokenUri,
    InvalidAuthHeader,
    InvalidCallbackBaseUrl,
    InvalidBreakerConfig,
};

fn validateBreakerConfig(bc: BreakerConfig) ValidateError!void {
    if (bc.window_sec == 0) return error.InvalidBreakerConfig;
    if (bc.max_duplicates == 0 and bc.max_requests == 0) return error.InvalidBreakerConfig;
    if (bc.max_duplicates > breaker_mod.max_ring_capacity or bc.max_requests > breaker_mod.max_ring_capacity) {
        return error.InvalidBreakerConfig;
    }
}

pub fn validateHttpUri(raw: []const u8) bool {
    const uri = std.Uri.parse(raw) catch return false;
    if (!std.ascii.eqlIgnoreCase(uri.scheme, "http") and !std.ascii.eqlIgnoreCase(uri.scheme, "https")) {
        return false;
    }
    const host = uri.host orelse return false;
    return !host.isEmpty();
}

/// Validates static configuration invariants across services, upstream URIs,
/// OAuth2 token URLs, auth headers, optional callback URLs, and breaker limits.
pub fn validate(cfg: Config) ValidateError!void {
    if (cfg.callback_base_url) |url| {
        if (!validateHttpUri(url)) return error.InvalidCallbackBaseUrl;
    }
    if (cfg.breaker) |bc| {
        try validateBreakerConfig(bc);
    }

    for (cfg.services, 0..) |svc, idx| {
        if (svc.name.len == 0) return error.EmptyServiceName;
        if (std.mem.eql(u8, svc.name, "healthz") or std.mem.eql(u8, svc.name, "_koop")) {
            return error.ReservedServiceName;
        }

        for (cfg.services[0..idx]) |prev| {
            if (std.mem.eql(u8, prev.name, svc.name)) return error.DuplicateServiceName;
        }

        if (!validateHttpUri(svc.upstream)) return error.InvalidUpstreamUri;
        if (svc.breaker) |bc| {
            try validateBreakerConfig(bc);
        }

        switch (svc.auth) {
            .static_header => |sh| {
                if (sh.header.len == 0 or std.mem.findAny(u8, sh.header, ":\r\n") != null) {
                    return error.InvalidAuthHeader;
                }
            },
            .oauth2_refresh => |oa| {
                if (!validateHttpUri(oa.token_url)) return error.InvalidTokenUri;
            },
            .aws_sigv4 => {},
        }
    }
}

/// Loads `Config` from either `~/.koop/koop.json` (`.default_home`) or an
/// explicit file `.path`.
pub fn loadSource(
    allocator: std.mem.Allocator,
    io: Io,
    environ: std.process.Environ,
    source: ConfigSource,
) !std.json.Parsed(Config) {
    return switch (source) {
        .default_home => load(allocator, io, environ),
        .path => |p| loadFromPath(allocator, io, p),
    };
}

/// Resolves `~/.koop/koop.json` using `HOME` from `environ` and parses it into `Config`.
/// Caller owns the returned `std.json.Parsed(Config)` and must call `.deinit()`.
pub fn load(
    allocator: std.mem.Allocator,
    io: Io,
    environ: std.process.Environ,
) !std.json.Parsed(Config) {
    const home = try environ.getAlloc(allocator, "HOME");
    defer allocator.free(home);

    const path = try std.fs.path.join(allocator, &.{ home, ".koop", "koop.json" });
    defer allocator.free(path);

    return loadFromPath(allocator, io, path);
}

/// Reads a `koop.json` file from `path` and parses it into `Config`.
/// Caller owns the returned `std.json.Parsed(Config)` and must call `.deinit()`.
pub fn loadFromPath(
    allocator: std.mem.Allocator,
    io: Io,
    path: []const u8,
) !std.json.Parsed(Config) {
    const json_bytes = try Io.Dir.cwd().readFileAlloc(
        io,
        path,
        allocator,
        .limited(max_config_bytes),
    );
    defer allocator.free(json_bytes);

    return parseFromSlice(allocator, json_bytes);
}

/// Parses and validates a JSON slice into `Config`. All strings are copied into
/// the returned `Parsed(Config)` arena so `json_bytes` does not need to outlive it.
pub fn parseFromSlice(
    allocator: std.mem.Allocator,
    json_bytes: []const u8,
) !std.json.Parsed(Config) {
    const parsed = try std.json.parseFromSlice(Config, allocator, json_bytes, .{
        .allocate = .alloc_always,
    });
    errdefer parsed.deinit();

    try validate(parsed.value);
    return parsed;
}

const sample_json =
    \\{
    \\  "listen_host": "127.0.0.1",
    \\  "listen_port": 8080,
    \\  "approval_timeout_sec": 300,
    \\  "slack_webhook_env": "KOOP_SLACK_WEBHOOK",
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
    \\    },
    \\    {
    \\      "name": "aws_s3",
    \\      "upstream": "https://s3.us-east-1.amazonaws.com",
    \\      "auth": {
    \\        "type": "aws_sigv4",
    \\        "region": "us-east-1",
    \\        "service": "s3",
    \\        "access_key_env": "REAL_AWS_ACCESS_KEY_ID",
    \\        "secret_key_env": "REAL_AWS_SECRET_ACCESS_KEY"
    \\      },
    \\      "rules": [
    \\        { "method": "GET", "path": "/*", "action": "allow" },
    \\        { "method": "DELETE", "path": "/*", "action": "deny" }
    \\      ]
    \\    }
    \\  ]
    \\}
;

test "parseFromSlice parses full koop.json schema" {
    const gpa = std.testing.allocator;
    const parsed = try parseFromSlice(gpa, sample_json);
    defer parsed.deinit();

    const cfg = parsed.value;
    try std.testing.expectEqualStrings("127.0.0.1", cfg.listen_host);
    try std.testing.expectEqual(@as(u16, 8080), cfg.listen_port);
    try std.testing.expectEqual(@as(u32, 300), cfg.approval_timeout_sec);
    try std.testing.expectEqualStrings("KOOP_SLACK_WEBHOOK", cfg.slack_webhook_env.?);
    try std.testing.expectEqualStrings("KOOP_SLACK_WEBHOOK", cfg.approvalConfig().?.slack_webhook_env);
    try std.testing.expectEqual(@as(u32, 300), cfg.approvalConfig().?.timeout_sec);
    try std.testing.expectEqual(@as(usize, 3), cfg.services.len);

    // stripe
    const stripe = cfg.services[0];
    try std.testing.expectEqualStrings("stripe", stripe.name);
    try std.testing.expectEqualStrings("https://api.stripe.com", stripe.upstream);
    try std.testing.expectEqual(AuthType.static_header, std.meta.activeTag(stripe.auth));
    try std.testing.expectEqualStrings("Authorization", stripe.auth.static_header.header);
    try std.testing.expectEqualStrings("Bearer ", stripe.auth.static_header.prefix);
    try std.testing.expectEqualStrings("REAL_STRIPE_KEY", stripe.auth.static_header.secret_env);
    try std.testing.expectEqual(@as(usize, 3), stripe.rules.len);
    try std.testing.expectEqual(Action.approve, stripe.rules[1].action);

    // hubspot
    const hubspot = cfg.services[1];
    try std.testing.expectEqual(AuthType.oauth2_refresh, std.meta.activeTag(hubspot.auth));
    try std.testing.expectEqualStrings("https://api.hubapi.com/oauth/v1/token", hubspot.auth.oauth2_refresh.token_url);
    try std.testing.expectEqualStrings("HUBSPOT_REFRESH_TOKEN", hubspot.auth.oauth2_refresh.refresh_token_env);
    try std.testing.expectEqual(@as(usize, 2), hubspot.rules.len);
    try std.testing.expectEqual(MethodMatcher{ .exact = .PATCH }, hubspot.rules[1].method);

    // aws_s3
    const s3 = cfg.services[2];
    try std.testing.expectEqual(AuthType.aws_sigv4, std.meta.activeTag(s3.auth));
    try std.testing.expectEqualStrings("us-east-1", s3.auth.aws_sigv4.region);
    try std.testing.expectEqualStrings("s3", s3.auth.aws_sigv4.service);
    try std.testing.expectEqual(Action.deny, s3.rules[1].action);
}

test "load and loadSource read ~/.koop/koop.json from HOME" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, ".koop");
    try tmp.dir.writeFile(io, .{
        .sub_path = ".koop/koop.json",
        .data = sample_json,
    });

    const home_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer gpa.free(home_path);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("HOME", home_path);

    const environ: std.process.Environ = .{ .block = try env_map.createPosixBlock(gpa, .{}) };
    defer environ.block.deinit(gpa);

    const parsed = try loadSource(gpa, io, environ, .default_home);
    defer parsed.deinit();

    try std.testing.expectEqual(@as(usize, 3), parsed.value.services.len);
    try std.testing.expectEqualStrings("stripe", parsed.value.services[0].name);
}

test "parseFromSlice rejects unknown auth type, bad method, bad upstream, duplicate/reserved name, and empty header" {
    const gpa = std.testing.allocator;

    try std.testing.expectError(error.InvalidEnumTag, parseFromSlice(gpa,
        \\{ "services": [{ "name": "bad", "upstream": "https://example.com", "auth": { "type": "unknown_auth" } }] }
    ));

    try std.testing.expectError(error.InvalidEnumTag, parseFromSlice(gpa,
        \\{
        \\  "services": [{
        \\    "name": "s",
        \\    "upstream": "https://example.com",
        \\    "auth": { "type": "static_header", "header": "Authorization", "secret_env": "K" },
        \\    "rules": [{ "method": "DELET", "path": "/*", "action": "deny" }]
        \\  }]
        \\}
    ));

    try std.testing.expectError(error.InvalidUpstreamUri, parseFromSlice(gpa,
        \\{
        \\  "services": [{
        \\    "name": "s",
        \\    "upstream": "ftp://example.com",
        \\    "auth": { "type": "static_header", "header": "Authorization", "secret_env": "K" }
        \\  }]
        \\}
    ));

    try std.testing.expectError(error.ReservedServiceName, parseFromSlice(gpa,
        \\{
        \\  "services": [{
        \\    "name": "healthz",
        \\    "upstream": "https://example.com",
        \\    "auth": { "type": "static_header", "header": "Authorization", "secret_env": "K" }
        \\  }]
        \\}
    ));

    try std.testing.expectError(error.ReservedServiceName, parseFromSlice(gpa,
        \\{
        \\  "services": [{
        \\    "name": "_koop",
        \\    "upstream": "https://example.com",
        \\    "auth": { "type": "static_header", "header": "Authorization", "secret_env": "K" }
        \\  }]
        \\}
    ));

    try std.testing.expectError(error.InvalidCallbackBaseUrl, parseFromSlice(gpa,
        \\{
        \\  "callback_base_url": "ftp://localhost:8080"
        \\}
    ));

    const parsed_approval = try parseFromSlice(gpa,
        \\{
        \\  "admin_token_env": "MY_ADMIN",
        \\  "slack_signing_secret_env": "MY_SLACK_SIG",
        \\  "callback_base_url": "https://proxy.example.com",
        \\  "audit_log": "~/.koop/audit.jsonl",
        \\  "breaker": { "window_sec": 30, "max_duplicates": 3, "max_requests": 50 },
        \\  "services": [{
        \\    "name": "s",
        \\    "upstream": "https://example.com",
        \\    "auth": { "type": "static_header", "header": "Authorization", "secret_env": "K" },
        \\    "breaker": { "window_sec": 60, "max_duplicates": 2, "max_requests": 10 }
        \\  }]
        \\}
    );
    defer parsed_approval.deinit();
    try std.testing.expectEqualStrings("MY_ADMIN", parsed_approval.value.admin_token_env.?);
    try std.testing.expectEqualStrings("MY_SLACK_SIG", parsed_approval.value.slack_signing_secret_env.?);
    try std.testing.expectEqualStrings("https://proxy.example.com", parsed_approval.value.callback_base_url.?);
    try std.testing.expectEqualStrings("~/.koop/audit.jsonl", parsed_approval.value.audit_log.?);
    try std.testing.expectEqual(@as(u32, 30), parsed_approval.value.breaker.?.window_sec);
    try std.testing.expectEqual(@as(u32, 3), parsed_approval.value.breaker.?.max_duplicates);
    try std.testing.expectEqual(@as(u32, 50), parsed_approval.value.breaker.?.max_requests);
    try std.testing.expectEqual(@as(u32, 2), parsed_approval.value.services[0].breaker.?.max_duplicates);

    try std.testing.expectError(error.InvalidBreakerConfig, parseFromSlice(gpa,
        \\{ "breaker": { "window_sec": 0, "max_duplicates": 5, "max_requests": 10 } }
    ));
    try std.testing.expectError(error.InvalidBreakerConfig, parseFromSlice(gpa,
        \\{ "breaker": { "window_sec": 60, "max_duplicates": 0, "max_requests": 0 } }
    ));

    try std.testing.expectError(error.DuplicateServiceName, parseFromSlice(gpa,
        \\{
        \\  "services": [
        \\    { "name": "dup", "upstream": "https://a.example.com", "auth": { "type": "static_header", "header": "Authorization", "secret_env": "K" } },
        \\    { "name": "dup", "upstream": "https://b.example.com", "auth": { "type": "static_header", "header": "Authorization", "secret_env": "K" } }
        \\  ]
        \\}
    ));

    try std.testing.expectError(error.InvalidAuthHeader, parseFromSlice(gpa,
        \\{
        \\  "services": [{
        \\    "name": "s",
        \\    "upstream": "https://example.com",
        \\    "auth": { "type": "static_header", "header": "", "secret_env": "K" }
        \\  }]
        \\}
    ));

    try std.testing.expectError(error.InvalidTokenUri, parseFromSlice(gpa,
        \\{
        \\  "services": [{
        \\    "name": "s",
        \\    "upstream": "https://example.com",
        \\    "auth": {
        \\      "type": "oauth2_refresh",
        \\      "token_url": "ftp://example.com/token",
        \\      "client_id_env": "CID",
        \\      "client_secret_env": "CSEC",
        \\      "refresh_token_env": "RTOK"
        \\    }
        \\  }]
        \\}
    ));

    const parsed_state = try parseFromSlice(gpa,
        \\{
        \\  "services": [{
        \\    "name": "hs",
        \\    "upstream": "https://api.hubapi.com",
        \\    "auth": {
        \\      "type": "oauth2_refresh",
        \\      "token_url": "https://api.hubapi.com/oauth/v1/token",
        \\      "client_id_env": "CID",
        \\      "client_secret_env": "CSEC",
        \\      "refresh_token_env": "RTOK",
        \\      "state_file": "~/.koop/hubspot.json"
        \\    }
        \\  }]
        \\}
    );
    defer parsed_state.deinit();
    try std.testing.expectEqualStrings("~/.koop/hubspot.json", parsed_state.value.services[0].auth.oauth2_refresh.state_file.?);
}

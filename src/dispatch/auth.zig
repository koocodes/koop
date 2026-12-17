const builtin = @import("builtin");
const std = @import("std");
const Io = std.Io;

const breaker_mod = @import("../breaker.zig");
const dispatch_config = @import("config.zig");
pub const AuthType = dispatch_config.AuthType;

pub const refresh_skew_sec: i64 = 60;
const default_expires_in_sec: i64 = 3600;
const max_token_response_bytes: usize = 64 * 1024;
const max_state_file_bytes: usize = 16 * 1024;

const state_file_permissions: Io.File.Permissions = if (@hasDecl(Io.File.Permissions, "fromMode"))
    Io.File.Permissions.fromMode(0o600)
else
    .default_file;

pub const ResolveError = std.mem.Allocator.Error ||
    std.process.Environ.CreateMapError ||
    error{
        EnvironmentVariableMissing,
        EmptyEnvironmentVariable,
        InvalidAuthHeader,
        InvalidStateFile,
        StateFileReadFailed,
    };

pub const ActionError = error{
    AuthBufferTooSmall,
    TokenRefreshFailed,
    StatePersistFailed,
} || Io.Cancelable;

pub const HeaderCredential = union(enum) {
    authorization: []const u8,
    custom: std.http.Header,

    pub fn headerName(self: HeaderCredential) []const u8 {
        return switch (self) {
            .authorization => "authorization",
            .custom => |h| h.name,
        };
    }
};

pub const AuthAction = union(enum) {
    inject: HeaderCredential,
    aws_sigv4: ResolvedAuth.AwsSigV4,
};

pub const TokenState = union(enum) {
    empty,
    cached: struct {
        access_token: []u8,
        expires_at_sec: i64,
    },

    pub fn deinit(self: *TokenState, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .empty => {},
            .cached => |c| {
                zeroAndFree(allocator, c.access_token);
                self.* = .empty;
            },
        }
    }
};

pub const ResolvedAuth = union(AuthType) {
    static_header: StaticHeader,
    oauth2_refresh: OAuth2Refresh,
    aws_sigv4: AwsSigV4,

    pub const StaticHeader = struct {
        header: []const u8,
        header_value: []u8,
    };

    pub const OAuth2Refresh = struct {
        token_url: []const u8,
        client_id: []u8,
        client_secret: []u8,
        refresh_token: []u8,
        state_file_path: ?[]u8 = null,
        lock: Io.RwLock = .init,
        token: TokenState = .empty,
    };

    pub const AwsSigV4 = struct {
        region: []const u8,
        service: []const u8,
        access_key: []u8,
        secret_key: []u8,
    };

    /// Resolves `auth` from `environ` (and any persisted `state_file` via `io`)
    /// into owned buffers allocated via `allocator`.
    pub fn resolve(
        allocator: std.mem.Allocator,
        io: Io,
        environ: std.process.Environ,
        auth: dispatch_config.Auth,
    ) ResolveError!ResolvedAuth {
        var env_map = try environ.createMap(allocator);
        defer env_map.deinit();

        return resolveFromMap(allocator, io, &env_map, auth);
    }

    /// Resolves `auth` from a pre-built `std.process.Environ.Map` into owned buffers.
    pub fn resolveFromMap(
        allocator: std.mem.Allocator,
        io: Io,
        env_map: *const std.process.Environ.Map,
        auth: dispatch_config.Auth,
    ) ResolveError!ResolvedAuth {
        return switch (auth) {
            .static_header => |sh| blk: {
                if (sh.header.len == 0 or std.mem.findAny(u8, sh.header, ":\r\n") != null) {
                    return error.InvalidAuthHeader;
                }
                const secret = try requireEnvFromMap(env_map, sh.secret_env);
                const header_value = try std.mem.concat(allocator, u8, &.{ sh.prefix, secret });
                break :blk .{ .static_header = .{
                    .header = sh.header,
                    .header_value = header_value,
                } };
            },
            .oauth2_refresh => |oa| blk: {
                const client_id = try dupeRequiredEnv(allocator, env_map, oa.client_id_env);
                errdefer zeroAndFree(allocator, client_id);

                const client_secret = try dupeRequiredEnv(allocator, env_map, oa.client_secret_env);
                errdefer zeroAndFree(allocator, client_secret);

                const state_file_path: ?[]u8 = if (oa.state_file) |sf|
                    try expandStateFilePath(allocator, env_map, sf)
                else
                    null;
                errdefer if (state_file_path) |p| allocator.free(p);

                const persisted_rt = if (state_file_path) |p|
                    try loadPersistedRefreshToken(allocator, io, p)
                else
                    null;
                const refresh_token = persisted_rt orelse
                    try dupeRequiredEnv(allocator, env_map, oa.refresh_token_env);
                errdefer zeroAndFree(allocator, refresh_token);

                break :blk .{ .oauth2_refresh = .{
                    .token_url = oa.token_url,
                    .client_id = client_id,
                    .client_secret = client_secret,
                    .refresh_token = refresh_token,
                    .state_file_path = state_file_path,
                } };
            },
            .aws_sigv4 => |aws| blk: {
                const access_key = try dupeRequiredEnv(allocator, env_map, aws.access_key_env);
                errdefer zeroAndFree(allocator, access_key);

                const secret_key = try dupeRequiredEnv(allocator, env_map, aws.secret_key_env);
                errdefer zeroAndFree(allocator, secret_key);

                break :blk .{ .aws_sigv4 = .{
                    .region = aws.region,
                    .service = aws.service,
                    .access_key = access_key,
                    .secret_key = secret_key,
                } };
            },
        };
    }

    /// Resolves the credential action for an upstream request.
    /// For `static_header`, returns a borrowed slice; for `oauth2_refresh`, uses
    /// double-checked `Io.RwLock` locking with 60s proactive skew and copies
    /// `"Bearer <access_token>"` into caller-supplied `auth_buf`.
    pub fn resolveAction(
        self: *ResolvedAuth,
        http_client: *std.http.Client,
        auth_buf: []u8,
    ) ActionError!AuthAction {
        return switch (self.*) {
            .static_header => |sh| if (std.ascii.eqlIgnoreCase(sh.header, "authorization"))
                .{ .inject = .{ .authorization = sh.header_value } }
            else
                .{ .inject = .{ .custom = .{ .name = sh.header, .value = sh.header_value } } },
            .oauth2_refresh => |*oa| {
                const io = http_client.io;
                {
                    const now_sec = Io.Clock.real.now(io).toSeconds();
                    try oa.lock.lockShared(io);
                    defer oa.lock.unlockShared(io);

                    if (tokenValid(oa.token, now_sec)) {
                        const header_val = std.fmt.bufPrint(auth_buf, "Bearer {s}", .{
                            oa.token.cached.access_token,
                        }) catch return error.AuthBufferTooSmall;
                        return .{ .inject = .{ .authorization = header_val } };
                    }
                }

                try oa.lock.lock(io);
                defer oa.lock.unlock(io);

                const recheck_now = Io.Clock.real.now(io).toSeconds();
                if (!tokenValid(oa.token, recheck_now)) {
                    try refreshOAuth2TokenLocked(oa, http_client, recheck_now);
                }

                const header_val = std.fmt.bufPrint(auth_buf, "Bearer {s}", .{
                    oa.token.cached.access_token,
                }) catch return error.AuthBufferTooSmall;
                return .{ .inject = .{ .authorization = header_val } };
            },
            .aws_sigv4 => |aws| .{ .aws_sigv4 = aws },
        };
    }

    /// Zeros secret bytes and frees owned allocations.
    pub fn deinit(self: *ResolvedAuth, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .static_header => |sh| zeroAndFree(allocator, sh.header_value),
            .oauth2_refresh => |*oa| {
                oa.token.deinit(allocator);
                zeroAndFree(allocator, oa.client_id);
                zeroAndFree(allocator, oa.client_secret);
                zeroAndFree(allocator, oa.refresh_token);
                if (oa.state_file_path) |p| allocator.free(p);
            },
            .aws_sigv4 => |aws| {
                zeroAndFree(allocator, aws.access_key);
                zeroAndFree(allocator, aws.secret_key);
            },
        }
    }

    /// Formats `ResolvedAuth` without exposing secret values.
    pub fn format(self: ResolvedAuth, writer: *Io.Writer) Io.Writer.Error!void {
        return switch (self) {
            .static_header => |sh| writer.print(
                "static_header(header={s}, value=[REDACTED])",
                .{sh.header},
            ),
            .oauth2_refresh => |oa| writer.print(
                "oauth2_refresh(token_url={s}, credentials=[REDACTED])",
                .{oa.token_url},
            ),
            .aws_sigv4 => |aws| writer.print(
                "aws_sigv4(region={s}, service={s}, credentials=[REDACTED])",
                .{ aws.region, aws.service },
            ),
        };
    }
};

pub const ResolvedService = struct {
    service: dispatch_config.Service,
    upstream_base: []const u8,
    auth: ResolvedAuth,
    breaker: ?breaker_mod.Breaker = null,
};

/// Resolves auth credentials and circuit breakers for all `services` once from
/// `environ` (and `io`). On error, already-resolved entries are zeroed and freed cleanly.
pub fn resolveServices(
    allocator: std.mem.Allocator,
    io: Io,
    environ: std.process.Environ,
    services: []const dispatch_config.Service,
    default_breaker: ?dispatch_config.BreakerConfig,
) ResolveError![]ResolvedService {
    var list = try std.ArrayList(ResolvedService).initCapacity(allocator, services.len);
    errdefer {
        for (list.items) |*entry| {
            entry.auth.deinit(allocator);
            if (entry.breaker) |*b| b.deinit(allocator);
        }
        list.deinit(allocator);
    }

    var env_map = try environ.createMap(allocator);
    defer env_map.deinit();

    for (services) |svc| {
        var resolved_auth = try ResolvedAuth.resolveFromMap(allocator, io, &env_map, svc.auth);
        errdefer resolved_auth.deinit(allocator);

        const resolved_breaker = if (svc.breaker orelse default_breaker) |bc|
            try breaker_mod.Breaker.init(allocator, bc)
        else
            null;

        list.appendAssumeCapacity(.{
            .service = svc,
            .upstream_base = std.mem.trimEnd(u8, svc.upstream, "/"),
            .auth = resolved_auth,
            .breaker = resolved_breaker,
        });
    }

    return try list.toOwnedSlice(allocator);
}

pub fn deinitServices(allocator: std.mem.Allocator, services: []ResolvedService) void {
    for (services) |*entry| {
        entry.auth.deinit(allocator);
        if (entry.breaker) |*b| b.deinit(allocator);
    }
    allocator.free(services);
}

fn tokenValid(token: TokenState, now_sec: i64) bool {
    return switch (token) {
        .empty => false,
        .cached => |c| now_sec < c.expires_at_sec - refresh_skew_sec,
    };
}

fn refreshOAuth2TokenLocked(
    oa: *ResolvedAuth.OAuth2Refresh,
    http_client: *std.http.Client,
    now_sec: i64,
) ActionError!void {
    const allocator = http_client.allocator;

    var body_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &body_buf);

    var body_writer = Io.Writer.fixed(&body_buf);
    body_writer.writeAll("grant_type=refresh_token&client_id=") catch return error.TokenRefreshFailed;
    writeFormEncoded(&body_writer, oa.client_id) catch return error.TokenRefreshFailed;
    body_writer.writeAll("&client_secret=") catch return error.TokenRefreshFailed;
    writeFormEncoded(&body_writer, oa.client_secret) catch return error.TokenRefreshFailed;
    body_writer.writeAll("&refresh_token=") catch return error.TokenRefreshFailed;
    writeFormEncoded(&body_writer, oa.refresh_token) catch return error.TokenRefreshFailed;
    const body_slice = body_buf[0..body_writer.buffered().len];

    const uri = std.Uri.parse(oa.token_url) catch return error.TokenRefreshFailed;

    var req = http_client.request(.POST, uri, .{
        .redirect_behavior = .not_allowed,
        .headers = .{
            .authorization = .omit,
            .accept_encoding = .omit,
            .content_type = .{ .override = "application/x-www-form-urlencoded" },
        },
        .extra_headers = &.{
            .{ .name = "accept", .value = "application/json" },
        },
    }) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return error.TokenRefreshFailed,
    };
    defer req.deinit();

    req.sendBodyComplete(body_slice) catch return error.TokenRefreshFailed;

    var redirect_buf: [4096]u8 = undefined;
    var resp = req.receiveHead(&redirect_buf) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return error.TokenRefreshFailed,
    };

    if (resp.head.status != .ok) return error.TokenRefreshFailed;

    var transfer_buf: [4096]u8 = undefined;
    const resp_reader = resp.reader(&transfer_buf);
    const resp_bytes = resp_reader.allocRemaining(allocator, .limited(max_token_response_bytes)) catch {
        return error.TokenRefreshFailed;
    };
    defer zeroAndFree(allocator, resp_bytes);

    const TokenResponse = struct {
        access_token: []const u8,
        expires_in: ?i64 = null,
        refresh_token: ?[]const u8 = null,
    };

    const parsed = std.json.parseFromSlice(TokenResponse, allocator, resp_bytes, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch return error.TokenRefreshFailed;
    defer parsed.deinit();

    if (parsed.value.access_token.len == 0) return error.TokenRefreshFailed;

    const expires_in: i64 = if (parsed.value.expires_in) |ei|
        if (ei > 0) ei else default_expires_in_sec
    else
        default_expires_in_sec;
    const expires_at_sec = now_sec +| expires_in;

    const new_access_token = allocator.dupe(u8, parsed.value.access_token) catch return error.TokenRefreshFailed;
    errdefer zeroAndFree(allocator, new_access_token);

    const rotated_rt: ?[]const u8 = if (parsed.value.refresh_token) |rt|
        if (rt.len > 0 and !std.mem.eql(u8, rt, oa.refresh_token)) rt else null
    else
        null;

    if (rotated_rt) |rt| {
        const new_refresh_token = allocator.dupe(u8, rt) catch return error.TokenRefreshFailed;
        oa.token.deinit(allocator);
        oa.token = .{ .cached = .{
            .access_token = new_access_token,
            .expires_at_sec = expires_at_sec,
        } };
        zeroAndFree(allocator, oa.refresh_token);
        oa.refresh_token = new_refresh_token;

        if (oa.state_file_path) |state_path| {
            persistRefreshTokenAtomic(http_client.io, state_path, oa.refresh_token) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => return error.StatePersistFailed,
            };
        }
    } else {
        oa.token.deinit(allocator);
        oa.token = .{ .cached = .{
            .access_token = new_access_token,
            .expires_at_sec = expires_at_sec,
        } };
    }
}

fn persistRefreshTokenAtomic(io: Io, state_path: []const u8, refresh_token: []const u8) !void {
    var atomic = try Io.Dir.cwd().createFileAtomic(io, state_path, .{
        .permissions = state_file_permissions,
        .make_path = true,
        .replace = true,
    });
    defer atomic.deinit(io);

    atomic.file.setPermissions(io, state_file_permissions) catch {};

    var write_buf: [1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &write_buf);

    var fw = atomic.file.writer(io, &write_buf);
    try fw.interface.print("{f}\n", .{std.json.fmt(.{ .refresh_token = refresh_token }, .{})});
    try fw.interface.flush();
    try atomic.file.sync(io);
    try atomic.replace(io);
}

fn expandStateFilePath(
    allocator: std.mem.Allocator,
    env_map: *const std.process.Environ.Map,
    raw_path: []const u8,
) ResolveError![]u8 {
    if (std.mem.startsWith(u8, raw_path, "~/")) {
        const home = try requireEnvFromMap(env_map, "HOME");
        return std.fs.path.join(allocator, &.{ home, raw_path[2..] });
    }
    return allocator.dupe(u8, raw_path);
}

fn loadPersistedRefreshToken(
    allocator: std.mem.Allocator,
    io: Io,
    state_path: []const u8,
) ResolveError!?[]u8 {
    const raw_bytes = Io.Dir.cwd().readFileAlloc(
        io,
        state_path,
        allocator,
        .limited(max_state_file_bytes),
    ) catch |err| switch (err) {
        error.FileNotFound => return null,
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.StateFileReadFailed,
    };
    defer zeroAndFree(allocator, raw_bytes);

    const StateFile = struct {
        refresh_token: []const u8,
    };

    const parsed = std.json.parseFromSlice(StateFile, allocator, raw_bytes, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidStateFile,
    };
    defer parsed.deinit();

    if (parsed.value.refresh_token.len == 0) return error.InvalidStateFile;
    return try allocator.dupe(u8, parsed.value.refresh_token);
}

fn writeFormEncoded(writer: *Io.Writer, value: []const u8) Io.Writer.Error!void {
    for (value) |b| {
        const unreserved = switch (b) {
            'A'...'Z', 'a'...'z', '0'...'9', '-', '_', '.', '~' => true,
            else => false,
        };
        if (unreserved) {
            try writer.writeByte(b);
        } else {
            try writer.print("%{X:0>2}", .{b});
        }
    }
}

fn dupeRequiredEnv(
    allocator: std.mem.Allocator,
    env_map: *const std.process.Environ.Map,
    name: []const u8,
) ResolveError![]u8 {
    const val = try requireEnvFromMap(env_map, name);
    return allocator.dupe(u8, val);
}

fn requireEnvFromMap(
    env_map: *const std.process.Environ.Map,
    name: []const u8,
) error{ EnvironmentVariableMissing, EmptyEnvironmentVariable }![]const u8 {
    const val = env_map.get(name) orelse return error.EnvironmentVariableMissing;
    if (val.len == 0) return error.EmptyEnvironmentVariable;
    return val;
}

fn zeroAndFree(allocator: std.mem.Allocator, buf: []u8) void {
    std.crypto.secureZero(u8, buf);
    allocator.free(buf);
}

test "resolveServices resolves all auth variants, resolveAction, and redacts format" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const json =
        \\{
        \\  "services": [
        \\    {
        \\      "name": "stripe",
        \\      "upstream": "https://api.stripe.com/",
        \\      "auth": {
        \\        "type": "static_header",
        \\        "header": "Authorization",
        \\        "prefix": "Bearer ",
        \\        "secret_env": "REAL_STRIPE_KEY"
        \\      }
        \\    },
        \\    {
        \\      "name": "custom_api",
        \\      "upstream": "https://api.example.com",
        \\      "auth": {
        \\        "type": "static_header",
        \\        "header": "X-Api-Key",
        \\        "secret_env": "CUSTOM_KEY"
        \\      }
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
        \\      }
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
        \\      }
        \\    }
        \\  ]
        \\}
    ;

    const parsed = try dispatch_config.parseFromSlice(gpa, json);
    defer parsed.deinit();

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("REAL_STRIPE_KEY", "sk_live_secret");
    try env_map.put("CUSTOM_KEY", "k_custom_1");
    try env_map.put("HUBSPOT_CLIENT_ID", "hs_cid");
    try env_map.put("HUBSPOT_CLIENT_SECRET", "hs_csecret");
    try env_map.put("HUBSPOT_REFRESH_TOKEN", "hs_rtoken");
    try env_map.put("REAL_AWS_ACCESS_KEY_ID", "AKIAEXAMPLE");
    try env_map.put("REAL_AWS_SECRET_ACCESS_KEY", "aws_secret_example");

    const environ: std.process.Environ = .{ .block = try env_map.createPosixBlock(gpa, .{}) };
    defer environ.block.deinit(gpa);

    const resolved = try resolveServices(gpa, io, environ, parsed.value.services, parsed.value.breaker);
    defer deinitServices(gpa, resolved);

    var http_client: std.http.Client = .{ .allocator = gpa, .io = io };
    defer http_client.deinit();

    var auth_buf: [256]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 4), resolved.len);
    try std.testing.expectEqualStrings("https://api.stripe.com", resolved[0].upstream_base);
    try std.testing.expectEqualStrings("Authorization", resolved[0].auth.static_header.header);
    try std.testing.expectEqualStrings("Bearer sk_live_secret", resolved[0].auth.static_header.header_value);
    const stripe_action = try resolved[0].auth.resolveAction(&http_client, &auth_buf);
    try std.testing.expectEqualStrings("Bearer sk_live_secret", stripe_action.inject.authorization);
    try std.testing.expectEqualStrings("authorization", stripe_action.inject.headerName());

    const custom_action = try resolved[1].auth.resolveAction(&http_client, &auth_buf);
    try std.testing.expectEqualStrings("X-Api-Key", custom_action.inject.custom.name);
    try std.testing.expectEqualStrings("k_custom_1", custom_action.inject.custom.value);

    const aws_action = try resolved[3].auth.resolveAction(&http_client, &auth_buf);
    try std.testing.expectEqualStrings("us-east-1", aws_action.aws_sigv4.region);
    try std.testing.expectEqualStrings("s3", aws_action.aws_sigv4.service);
    try std.testing.expectEqualStrings("AKIAEXAMPLE", aws_action.aws_sigv4.access_key);
    try std.testing.expectEqualStrings("aws_secret_example", aws_action.aws_sigv4.secret_key);
    try std.testing.expectEqualStrings("hs_cid", resolved[2].auth.oauth2_refresh.client_id);
    try std.testing.expectEqualStrings("AKIAEXAMPLE", resolved[3].auth.aws_sigv4.access_key);

    var fmt_buf: [256]u8 = undefined;
    var fmt_writer = Io.Writer.fixed(&fmt_buf);
    try fmt_writer.print("{f}", .{resolved[0].auth});
    try std.testing.expectEqualStrings(
        "static_header(header=Authorization, value=[REDACTED])",
        fmt_writer.buffered(),
    );
}

test "resolveServices fails cleanly without leaks on missing, empty, or invalid auth header" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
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
        \\      }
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
        \\      }
        \\    }
        \\  ]
        \\}
    ;

    const parsed = try dispatch_config.parseFromSlice(gpa, json);
    defer parsed.deinit();

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("REAL_STRIPE_KEY", "sk_live_secret");
    try env_map.put("REAL_AWS_ACCESS_KEY_ID", "");

    const environ: std.process.Environ = .{ .block = try env_map.createPosixBlock(gpa, .{}) };
    defer environ.block.deinit(gpa);

    try std.testing.expectError(
        error.EmptyEnvironmentVariable,
        resolveServices(gpa, io, environ, parsed.value.services, null),
    );

    try std.testing.expectError(
        error.InvalidAuthHeader,
        ResolvedAuth.resolve(gpa, io, environ, .{ .static_header = .{
            .header = "",
            .secret_env = "REAL_STRIPE_KEY",
        } }),
    );
}

test "OAuth2Refresh caches token, checks 60s skew, persists rotated refresh_token (0600), and reloads" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const state_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/oauth_state.json", .{tmp.sub_path});
    defer gpa.free(state_path);

    const listen_addr = try Io.net.IpAddress.parse("127.0.0.1", 0);
    var token_server = try listen_addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer token_server.deinit(io);
    const token_port = token_server.socket.address.getPort();

    const MockTokenServer = struct {
        post_count: std.atomic.Value(usize) = .init(0),
        last_body_len: std.atomic.Value(usize) = .init(0),
        last_body_buf: [512]u8 = undefined,

        fn run(self: *@This(), s_io: Io, srv: *Io.net.Server) void {
            for (0..2) |idx| {
                const stream = srv.accept(s_io) catch return;
                defer stream.close(s_io);

                var in_buf: [4096]u8 = undefined;
                var out_buf: [4096]u8 = undefined;
                var r = stream.reader(s_io, &in_buf);
                var w = stream.writer(s_io, &out_buf);
                var http_srv = std.http.Server.init(&r.interface, &w.interface);

                var req = http_srv.receiveHead() catch return;
                var tmp_buf: [512]u8 = undefined;
                const body_reader = req.readerExpectContinue(&tmp_buf) catch return;
                var body_writer = Io.Writer.fixed(&self.last_body_buf);
                const len = body_reader.streamRemaining(&body_writer) catch return;
                self.last_body_len.store(len, .release);

                _ = self.post_count.fetchAdd(1, .acq_rel);

                const resp_json = if (idx == 0)
                    \\{"access_token":"tok_1","expires_in":30,"refresh_token":"rt_rotated_2"}
                else
                    \\{"access_token":"tok_2","expires_in":3600,"refresh_token":"rt_rotated_3"}
                ;
                req.respond(resp_json, .{
                    .keep_alive = false,
                    .extra_headers = &.{
                        .{ .name = "content-type", .value = "application/json" },
                    },
                }) catch return;
            }
        }
    };

    var mock: MockTokenServer = .{};
    var group: Io.Group = .init;
    defer group.await(io) catch {};
    try group.concurrent(io, MockTokenServer.run, .{ &mock, io, &token_server });

    const token_url = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}/oauth/token", .{token_port});
    defer gpa.free(token_url);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("CID", "cid+1");
    try env_map.put("CSEC", "sec&2");
    try env_map.put("RTOK", "rt_initial_1");

    const environ: std.process.Environ = .{ .block = try env_map.createPosixBlock(gpa, .{}) };
    defer environ.block.deinit(gpa);

    const cfg_auth: dispatch_config.Auth = .{ .oauth2_refresh = .{
        .token_url = token_url,
        .client_id_env = "CID",
        .client_secret_env = "CSEC",
        .refresh_token_env = "RTOK",
        .state_file = state_path,
    } };

    var auth = try ResolvedAuth.resolve(gpa, io, environ, cfg_auth);
    defer auth.deinit(gpa);

    var http_client: std.http.Client = .{ .allocator = gpa, .io = io };
    defer http_client.deinit();

    // 1. AuthBufferTooSmall check on fast/slow path
    var tiny_buf: [4]u8 = undefined;
    try std.testing.expectError(error.AuthBufferTooSmall, auth.resolveAction(&http_client, &tiny_buf));
    try std.testing.expectEqual(@as(usize, 1), mock.post_count.load(.acquire));

    const first_body = mock.last_body_buf[0..mock.last_body_len.load(.acquire)];
    try std.testing.expectEqualStrings(
        "grant_type=refresh_token&client_id=cid%2B1&client_secret=sec%262&refresh_token=rt_initial_1",
        first_body,
    );

    // 2. First call returned expires_in=30 (within 60s skew), so next call refreshes proactively
    var auth_buf: [256]u8 = undefined;
    const action2 = try auth.resolveAction(&http_client, &auth_buf);
    try std.testing.expectEqualStrings("Bearer tok_2", action2.inject.authorization);
    try std.testing.expectEqual(@as(usize, 2), mock.post_count.load(.acquire));

    const second_body = mock.last_body_buf[0..mock.last_body_len.load(.acquire)];
    try std.testing.expectEqualStrings(
        "grant_type=refresh_token&client_id=cid%2B1&client_secret=sec%262&refresh_token=rt_rotated_2",
        second_body,
    );

    // 3. Cached call with expires_in=3600 hits fast path without another token POST
    const action3 = try auth.resolveAction(&http_client, &auth_buf);
    try std.testing.expectEqualStrings("Bearer tok_2", action3.inject.authorization);
    try std.testing.expectEqual(@as(usize, 2), mock.post_count.load(.acquire));

    // 4. Verify atomic state file permissions (0600 on POSIX) and restart reload
    if (builtin.os.tag != .windows) {
        const stat = try Io.Dir.cwd().statFile(io, state_path, .{});
        try std.testing.expectEqual(@as(std.posix.mode_t, 0o600), stat.permissions.toMode() & 0o777);
    }

    var reloaded = try ResolvedAuth.resolve(gpa, io, environ, cfg_auth);
    defer reloaded.deinit(gpa);
    try std.testing.expectEqualStrings("rt_rotated_3", reloaded.oauth2_refresh.refresh_token);
}

test "OAuth2Refresh performs singleflight refresh across 8 concurrent workers" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const listen_addr = try Io.net.IpAddress.parse("127.0.0.1", 0);
    var token_server = try listen_addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer token_server.deinit(io);
    const token_port = token_server.socket.address.getPort();

    const MockSingleflight = struct {
        post_count: std.atomic.Value(usize) = .init(0),

        fn run(self: *@This(), s_io: Io, srv: *Io.net.Server) void {
            const stream = srv.accept(s_io) catch return;
            defer stream.close(s_io);

            var in_buf: [4096]u8 = undefined;
            var out_buf: [4096]u8 = undefined;
            var r = stream.reader(s_io, &in_buf);
            var w = stream.writer(s_io, &out_buf);
            var http_srv = std.http.Server.init(&r.interface, &w.interface);

            var req = http_srv.receiveHead() catch return;
            var tmp_buf: [512]u8 = undefined;
            const body_reader = req.readerExpectContinue(&tmp_buf) catch return;
            _ = body_reader.discardRemaining() catch return;

            _ = self.post_count.fetchAdd(1, .acq_rel);
            req.respond(
                \\{"access_token":"shared_tok_99","expires_in":3600}
            ,
                .{
                    .keep_alive = false,
                    .extra_headers = &.{
                        .{ .name = "content-type", .value = "application/json" },
                    },
                },
            ) catch return;
        }
    };

    var mock: MockSingleflight = .{};
    var srv_group: Io.Group = .init;
    defer srv_group.await(io) catch {};
    try srv_group.concurrent(io, MockSingleflight.run, .{ &mock, io, &token_server });

    const token_url = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}/oauth/token", .{token_port});
    defer gpa.free(token_url);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("CID", "cid");
    try env_map.put("CSEC", "csec");
    try env_map.put("RTOK", "rt_init");

    const environ: std.process.Environ = .{ .block = try env_map.createPosixBlock(gpa, .{}) };
    defer environ.block.deinit(gpa);

    var auth = try ResolvedAuth.resolve(gpa, io, environ, .{ .oauth2_refresh = .{
        .token_url = token_url,
        .client_id_env = "CID",
        .client_secret_env = "CSEC",
        .refresh_token_env = "RTOK",
    } });
    defer auth.deinit(gpa);

    var http_client: std.http.Client = .{ .allocator = gpa, .io = io };
    defer http_client.deinit();

    const Worker = struct {
        fn run(a: *ResolvedAuth, c: *std.http.Client, out: *[32]u8, out_len: *usize) Io.Cancelable!void {
            var buf: [256]u8 = undefined;
            const act = a.resolveAction(c, &buf) catch return;
            const val = act.inject.authorization;
            @memcpy(out[0..val.len], val);
            out_len.* = val.len;
        }
    };

    var results: [8][32]u8 = undefined;
    var result_lens: [8]usize = @splat(0);
    {
        var workers: Io.Group = .init;
        defer workers.await(io) catch {};
        for (0..8) |idx| {
            try workers.concurrent(io, Worker.run, .{ &auth, &http_client, &results[idx], &result_lens[idx] });
        }
    }

    try std.testing.expectEqual(@as(usize, 1), mock.post_count.load(.acquire));
    for (0..8) |idx| {
        try std.testing.expectEqualStrings("Bearer shared_tok_99", results[idx][0..result_lens[idx]]);
    }
}

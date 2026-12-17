const std = @import("std");
const Io = std.Io;
const http = std.http;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

pub const max_body_preview_bytes: usize = 512;
pub const max_slack_timestamp_skew_sec: i64 = 300;
pub const default_admin_token_env = "KOOP_ADMIN_TOKEN";
pub const default_slack_signing_secret_env = "KOOP_SLACK_SIGNING_SECRET";

pub const Decision = enum {
    pending,
    approved,
    denied,
    timed_out,
};

pub const Action = enum {
    approve,
    deny,
};

pub const ResolveResult = enum {
    resolved,
    not_found,
};

pub const PendingApproval = struct {
    id: [32]u8,
    decision: Decision = .pending,
    event: Io.Event = .unset,
};

pub const ApprovalRequest = struct {
    method: http.Method,
    service_name: []const u8,
    upstream_path: []const u8,
    query: []const u8 = "",
    body_preview: []const u8 = "",
};

/// Returns at most the first `max_body_preview_bytes` of `body`, or an empty slice.
pub fn makeBodyPreview(body: ?[]const u8) []const u8 {
    const b = body orelse return "";
    if (b.len == 0) return "";
    return b[0..@min(b.len, max_body_preview_bytes)];
}

/// Thread-safe registry of in-flight HITL approval waiters.
///
/// Each waiting worker allocates `PendingApproval` on its own stack, registers `&pending`
/// under `mutex`, blocks on `pending.event`, and removes `pending.id` under `mutex`
/// before returning so the stack pointer can never dangle.
pub const ApprovalStore = struct {
    mutex: Io.Mutex = .init,
    pending: std.StringHashMapUnmanaged(*PendingApproval) = .empty,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) ApprovalStore {
        return .{ .allocator = allocator };
    }

    pub fn ensureCapacity(self: *ApprovalStore, capacity: u32) std.mem.Allocator.Error!void {
        try self.pending.ensureTotalCapacity(self.allocator, capacity);
    }

    pub fn deinit(self: *ApprovalStore) void {
        self.pending.deinit(self.allocator);
    }

    pub fn generateId(io: Io) [32]u8 {
        var raw: [16]u8 = undefined;
        io.random(&raw);
        return std.fmt.bytesToHex(raw, .lower);
    }

    /// Registers a stack-allocated `PendingApproval`, invokes `notify_fn` outside the
    /// lock, and blocks until an external resolver decides or `timeout` expires.
    pub fn waitForApproval(
        self: *ApprovalStore,
        io: Io,
        timeout: Io.Duration,
        notify_ctx: anytype,
        comptime notify_fn: fn (@TypeOf(notify_ctx), []const u8) void,
    ) (std.mem.Allocator.Error || Io.Cancelable)!Decision {
        var pending: PendingApproval = .{ .id = generateId(io) };
        var registered = false;

        {
            try self.mutex.lock(io);
            errdefer self.mutex.unlock(io);
            try self.pending.put(self.allocator, pending.id[0..], &pending);
            registered = true;
            self.mutex.unlock(io);
        }

        defer if (registered) {
            self.mutex.lockUncancelable(io);
            _ = self.pending.remove(pending.id[0..]);
            self.mutex.unlock(io);
        };

        notify_fn(notify_ctx, pending.id[0..]);

        const deadline: Io.Timeout = .{
            .deadline = .fromNow(io, .{ .raw = timeout, .clock = .awake }),
        };

        pending.event.waitTimeout(io, deadline) catch |err| switch (err) {
            error.Timeout => {},
            error.Canceled => |e| return e,
        };

        // Always synchronize with any concurrent resolve() before leaving this stack frame.
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        _ = self.pending.remove(pending.id[0..]);
        registered = false;

        if (pending.decision != .pending) return pending.decision;
        pending.decision = .timed_out;
        return .timed_out;
    }

    /// Applies `action` to the pending approval matching `id` and wakes its waiting worker.
    pub fn resolve(self: *ApprovalStore, io: Io, id: []const u8, action: Action) ResolveResult {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        const kv = self.pending.fetchRemove(id) orelse return .not_found;
        kv.value.decision = switch (action) {
            .approve => .approved,
            .deny => .denied,
        };
        // Set event under mutex so the waiter's stack frame stays alive throughout futexWake.
        kv.value.event.set(io);
        return .resolved;
    }

    /// Cancels all in-flight approval waiters during server shutdown.
    pub fn cancelAll(self: *ApprovalStore, io: Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        var it = self.pending.valueIterator();
        while (it.next()) |entry_ptr| {
            const entry = entry_ptr.*;
            entry.decision = .timed_out;
            entry.event.set(io);
        }
        self.pending.clearRetainingCapacity();
    }
};

/// Credentials used to authenticate `/_koop/approvals/*` callbacks so a local agent
/// cannot self-approve requests.
pub const CallbackAuth = struct {
    admin_token: ?[]u8 = null,
    slack_signing_secret: ?[]u8 = null,

    pub fn resolveFromMap(
        allocator: std.mem.Allocator,
        env_map: *const std.process.Environ.Map,
        admin_token_env: []const u8,
        slack_signing_secret_env: []const u8,
    ) std.mem.Allocator.Error!CallbackAuth {
        var out: CallbackAuth = .{};
        errdefer out.deinit(allocator);

        if (admin_token_env.len > 0) {
            if (env_map.get(admin_token_env)) |val| {
                if (val.len > 0) out.admin_token = try allocator.dupe(u8, val);
            }
        }
        if (slack_signing_secret_env.len > 0) {
            if (env_map.get(slack_signing_secret_env)) |val| {
                if (val.len > 0) out.slack_signing_secret = try allocator.dupe(u8, val);
            }
        }
        return out;
    }

    pub fn deinit(self: *CallbackAuth, allocator: std.mem.Allocator) void {
        if (self.admin_token) |tok| {
            std.crypto.secureZero(u8, tok);
            allocator.free(tok);
            self.admin_token = null;
        }
        if (self.slack_signing_secret) |sec| {
            std.crypto.secureZero(u8, sec);
            allocator.free(sec);
            self.slack_signing_secret = null;
        }
    }

    pub fn verifyAdminBearer(self: *const CallbackAuth, authorization_header: ?[]const u8) bool {
        const expected = self.admin_token orelse return false;
        if (expected.len == 0) return false;

        const header = authorization_header orelse return false;
        const prefix = "bearer ";
        if (header.len <= prefix.len or !std.ascii.startsWithIgnoreCase(header, prefix)) return false;

        const provided = std.mem.trim(u8, header[prefix.len..], " \t");
        if (provided.len != expected.len) return false;
        return std.crypto.timing_safe.compare(u8, expected, provided, .big) == .eq;
    }

    pub fn verifySlackSignature(
        self: *const CallbackAuth,
        timestamp_str: ?[]const u8,
        signature_header: ?[]const u8,
        raw_body: []const u8,
        now_sec: i64,
    ) bool {
        const secret = self.slack_signing_secret orelse return false;
        if (secret.len == 0) return false;

        const ts = timestamp_str orelse return false;
        const sig = signature_header orelse return false;

        const timestamp = std.fmt.parseInt(i64, ts, 10) catch return false;
        const diff = @as(i128, now_sec) - @as(i128, timestamp);
        if (diff > max_slack_timestamp_skew_sec or diff < -max_slack_timestamp_skew_sec) {
            return false;
        }

        const prefix = "v0=";
        if (!std.mem.startsWith(u8, sig, prefix) or sig.len != prefix.len + HmacSha256.mac_length * 2) {
            return false;
        }

        var provided_mac: [HmacSha256.mac_length]u8 = undefined;
        _ = std.fmt.hexToBytes(&provided_mac, sig[prefix.len..]) catch return false;

        var hmac = HmacSha256.init(secret);
        hmac.update("v0:");
        hmac.update(ts);
        hmac.update(":");
        hmac.update(raw_body);
        var expected_mac: [HmacSha256.mac_length]u8 = undefined;
        hmac.final(&expected_mac);
        defer std.crypto.secureZero(u8, &expected_mac);

        return std.crypto.timing_safe.eql([HmacSha256.mac_length]u8, expected_mac, provided_mac);
    }
};

pub fn formatLocalPrompt(
    writer: *Io.Writer,
    callback_base_url: []const u8,
    id: []const u8,
    req: ApprovalRequest,
) Io.Writer.Error!void {
    const base = std.mem.trimEnd(u8, callback_base_url, "/");
    try writer.print("[APPROVAL REQUIRED] {s} {s} {s}{s}", .{
        @tagName(req.method),
        req.service_name,
        req.upstream_path,
        req.query,
    });
    if (req.body_preview.len > 0) {
        try writer.print(" body={s}", .{req.body_preview});
    }
    try writer.print(
        "\n  Approve: curl -X POST -H \"Authorization: Bearer $KOOP_ADMIN_TOKEN\" {s}/_koop/approvals/{s}/approve\n" ++
            "  Deny:    curl -X POST -H \"Authorization: Bearer $KOOP_ADMIN_TOKEN\" {s}/_koop/approvals/{s}/deny\n",
        .{ base, id, base, id },
    );
}

pub fn printLocalPrompt(
    callback_base_url: []const u8,
    id: []const u8,
    req: ApprovalRequest,
) void {
    var buf: [4096]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    formatLocalPrompt(&w, callback_base_url, id, req) catch return;
    std.debug.print("{s}", .{w.buffered()});
}

pub fn buildSlackPayload(
    allocator: std.mem.Allocator,
    id: []const u8,
    req: ApprovalRequest,
) std.mem.Allocator.Error![]u8 {
    const text = try std.fmt.allocPrint(allocator, "Approval required: {s} {s} {s}{s}", .{
        @tagName(req.method),
        req.service_name,
        req.upstream_path,
        req.query,
    });
    defer allocator.free(text);

    const section_text = if (req.body_preview.len > 0)
        try std.fmt.allocPrint(
            allocator,
            "*Method:* `{s}`  *Service:* `{s}`\n*Path:* `{s}{s}`\n*ID:* `{s}`\n*Body Preview:*\n```{s}```",
            .{ @tagName(req.method), req.service_name, req.upstream_path, req.query, id, req.body_preview },
        )
    else
        try std.fmt.allocPrint(
            allocator,
            "*Method:* `{s}`  *Service:* `{s}`\n*Path:* `{s}{s}`\n*ID:* `{s}`",
            .{ @tagName(req.method), req.service_name, req.upstream_path, req.query, id },
        );
    defer allocator.free(section_text);

    const payload = .{
        .text = text,
        .blocks = .{
            .{
                .type = "header",
                .text = .{ .type = "plain_text", .text = "Koop Approval Required" },
            },
            .{
                .type = "section",
                .text = .{ .type = "mrkdwn", .text = section_text },
            },
            .{
                .type = "actions",
                .elements = .{
                    .{
                        .type = "button",
                        .text = .{ .type = "plain_text", .text = "Approve" },
                        .style = "primary",
                        .action_id = "koop_approve",
                        .value = id,
                    },
                    .{
                        .type = "button",
                        .text = .{ .type = "plain_text", .text = "Deny" },
                        .style = "danger",
                        .action_id = "koop_deny",
                        .value = id,
                    },
                },
            },
        },
    };

    return std.json.Stringify.valueAlloc(allocator, payload, .{});
}

pub const SlackInteraction = struct {
    id_buf: [64]u8 = undefined,
    id_len: usize = 0,
    action: Action,

    pub fn id(self: *const SlackInteraction) []const u8 {
        return self.id_buf[0..self.id_len];
    }
};

pub const SlackParseError = error{
    MissingPayloadField,
    InvalidPercentEncoding,
    InvalidSlackJson,
    MissingSlackAction,
    UnknownSlackAction,
    InvalidApprovalId,
} || std.mem.Allocator.Error;

/// Decodes a Slack Interactivity `application/x-www-form-urlencoded` body
/// (`payload=<url-encoded JSON>`) and extracts the first Block Kit button action.
pub fn parseSlackInteractionPayload(
    allocator: std.mem.Allocator,
    raw_body: []const u8,
) SlackParseError!SlackInteraction {
    var encoded_payload: ?[]const u8 = null;
    var pair_it = std.mem.splitScalar(u8, raw_body, '&');
    while (pair_it.next()) |pair| {
        if (std.mem.startsWith(u8, pair, "payload=")) {
            encoded_payload = pair["payload=".len..];
            break;
        }
    }
    const enc = encoded_payload orelse return error.MissingPayloadField;

    const json_buf = try allocator.alloc(u8, enc.len);
    defer allocator.free(json_buf);

    var json_len: usize = 0;
    var i: usize = 0;
    while (i < enc.len) {
        const ch = enc[i];
        if (ch == '+') {
            json_buf[json_len] = ' ';
            json_len += 1;
            i += 1;
        } else if (ch == '%') {
            if (i + 2 >= enc.len) return error.InvalidPercentEncoding;
            const hi = std.fmt.charToDigit(enc[i + 1], 16) catch return error.InvalidPercentEncoding;
            const lo = std.fmt.charToDigit(enc[i + 2], 16) catch return error.InvalidPercentEncoding;
            json_buf[json_len] = (hi << 4) | lo;
            json_len += 1;
            i += 3;
        } else {
            json_buf[json_len] = ch;
            json_len += 1;
            i += 1;
        }
    }

    const SlackAction = struct {
        action_id: []const u8,
        value: []const u8 = "",
    };
    const SlackPayload = struct {
        actions: []const SlackAction = &.{},
    };

    const parsed = std.json.parseFromSlice(SlackPayload, allocator, json_buf[0..json_len], .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidSlackJson,
    };
    defer parsed.deinit();

    if (parsed.value.actions.len == 0) return error.MissingSlackAction;
    const first = parsed.value.actions[0];

    const action: Action = if (std.mem.eql(u8, first.action_id, "koop_approve"))
        .approve
    else if (std.mem.eql(u8, first.action_id, "koop_deny"))
        .deny
    else
        return error.UnknownSlackAction;

    if (first.value.len == 0 or first.value.len > 64) return error.InvalidApprovalId;

    var out: SlackInteraction = .{ .action = action };
    @memcpy(out.id_buf[0..first.value.len], first.value);
    out.id_len = first.value.len;
    return out;
}

pub fn sendSlackWebhook(
    http_client: *http.Client,
    webhook_url: []const u8,
    id: []const u8,
    req_info: ApprovalRequest,
) !void {
    const payload = try buildSlackPayload(http_client.allocator, id, req_info);
    defer http_client.allocator.free(payload);

    const uri = try std.Uri.parse(webhook_url);
    var req = try http_client.request(.POST, uri, .{
        .redirect_behavior = .unhandled,
        .headers = .{
            .authorization = .omit,
            .accept_encoding = .omit,
            .content_type = .{ .override = "application/json" },
        },
    });
    defer req.deinit();

    try req.sendBodyComplete(payload);

    var redirect_buf: [4096]u8 = undefined;
    var resp = try req.receiveHead(&redirect_buf);

    var drain_buf: [1024]u8 = undefined;
    const resp_reader = resp.reader(&drain_buf);
    _ = resp_reader.discardRemaining() catch {};

    if (resp.head.status.class() != .success) {
        return error.WebhookNonSuccess;
    }
}

test "ApprovalStore concurrent approve and deny wake waiters and clean up map" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var store = ApprovalStore.init(gpa);
    try store.ensureCapacity(8);
    defer store.deinit();

    const TestCtx = struct {
        store: *ApprovalStore,
        io: Io,
        action: Action,
        group: Io.Group = .init,
        resolved: ResolveResult = .not_found,
        second_resolved: ResolveResult = .resolved,

        fn resolverTask(ctx: *@This(), id_copy: [32]u8) void {
            ctx.resolved = ctx.store.resolve(ctx.io, &id_copy, ctx.action);
            ctx.second_resolved = ctx.store.resolve(ctx.io, &id_copy, ctx.action);
        }

        fn notify(ctx: *@This(), id: []const u8) void {
            var id_copy: [32]u8 = undefined;
            @memcpy(&id_copy, id);
            ctx.group.concurrent(ctx.io, resolverTask, .{ ctx, id_copy }) catch {};
        }
    };

    // Approve path
    {
        var ctx: TestCtx = .{ .store = &store, .io = io, .action = .approve };
        defer ctx.group.await(io) catch {};
        const decision = try store.waitForApproval(io, .fromSeconds(5), &ctx, TestCtx.notify);
        ctx.group.await(io) catch {};
        try std.testing.expectEqual(Decision.approved, decision);
        try std.testing.expectEqual(ResolveResult.resolved, ctx.resolved);
        try std.testing.expectEqual(ResolveResult.not_found, ctx.second_resolved);
        try std.testing.expectEqual(@as(usize, 0), store.pending.count());
    }

    // Deny path
    {
        var ctx: TestCtx = .{ .store = &store, .io = io, .action = .deny };
        defer ctx.group.await(io) catch {};
        const decision = try store.waitForApproval(io, .fromSeconds(5), &ctx, TestCtx.notify);
        ctx.group.await(io) catch {};
        try std.testing.expectEqual(Decision.denied, decision);
        try std.testing.expectEqual(ResolveResult.resolved, ctx.resolved);
        try std.testing.expectEqual(ResolveResult.not_found, ctx.second_resolved);
        try std.testing.expectEqual(@as(usize, 0), store.pending.count());
    }
}

test "ApprovalStore immediate resolve before waitTimeout and timeout expiry" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var store = ApprovalStore.init(gpa);
    defer store.deinit();

    const SyncCtx = struct {
        store: *ApprovalStore,
        io: Io,
        seen_id: [32]u8 = undefined,
        resolve_immediately: bool,

        fn notify(ctx: *@This(), id: []const u8) void {
            @memcpy(&ctx.seen_id, id);
            if (ctx.resolve_immediately) {
                _ = ctx.store.resolve(ctx.io, id, .approve);
            }
        }
    };

    // Resolve synchronously inside notify before waitTimeout starts.
    {
        var ctx: SyncCtx = .{ .store = &store, .io = io, .resolve_immediately = true };
        const decision = try store.waitForApproval(io, .fromSeconds(5), &ctx, SyncCtx.notify);
        try std.testing.expectEqual(Decision.approved, decision);
        try std.testing.expectEqual(@as(usize, 0), store.pending.count());
    }

    // Timeout expiry removes entry and returns .timed_out.
    {
        var ctx: SyncCtx = .{ .store = &store, .io = io, .resolve_immediately = false };
        const decision = try store.waitForApproval(io, .fromMilliseconds(25), &ctx, SyncCtx.notify);
        try std.testing.expectEqual(Decision.timed_out, decision);
        try std.testing.expectEqual(@as(usize, 0), store.pending.count());
        try std.testing.expectEqual(ResolveResult.not_found, store.resolve(io, &ctx.seen_id, .approve));
    }
}

test "CallbackAuth verifies admin bearer tokens and official Slack signature vector" {
    const gpa = std.testing.allocator;

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("KOOP_ADMIN_TOKEN", "secret_admin_tok");
    // Official Slack docs test secret
    try env_map.put("KOOP_SLACK_SIGNING_SECRET", "8f742231b10e8888abcd99yyyzzz85a5");

    var auth = try CallbackAuth.resolveFromMap(gpa, &env_map, default_admin_token_env, default_slack_signing_secret_env);
    defer auth.deinit(gpa);

    try std.testing.expect(auth.verifyAdminBearer("Bearer secret_admin_tok"));
    try std.testing.expect(auth.verifyAdminBearer("bearer secret_admin_tok"));
    try std.testing.expect(!auth.verifyAdminBearer("Bearer wrong_tok"));
    try std.testing.expect(!auth.verifyAdminBearer("Basic secret_admin_tok"));
    try std.testing.expect(!auth.verifyAdminBearer(null));

    const empty_auth: CallbackAuth = .{};
    try std.testing.expect(!empty_auth.verifyAdminBearer("Bearer secret_admin_tok"));
    try std.testing.expect(!empty_auth.verifyAdminBearer("Bearer "));

    // Official Slack Request Signing documentation test vector
    const slack_ts = "1531420618";
    const slack_body = "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c";
    const slack_sig = "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503";

    try std.testing.expect(auth.verifySlackSignature(slack_ts, slack_sig, slack_body, 1531420618));
    try std.testing.expect(auth.verifySlackSignature(slack_ts, slack_sig, slack_body, 1531420618 + 299));
    try std.testing.expect(!auth.verifySlackSignature(slack_ts, slack_sig, slack_body, 1531420618 + 301));
    try std.testing.expect(!auth.verifySlackSignature(slack_ts, slack_sig, slack_body, 1531420618 - 301));
    try std.testing.expect(!auth.verifySlackSignature(slack_ts, slack_sig, "tampered", 1531420618));
    try std.testing.expect(!auth.verifySlackSignature(slack_ts, "v1=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503", slack_body, 1531420618));
    try std.testing.expect(!auth.verifySlackSignature(slack_ts, "v0=zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", slack_body, 1531420618));
    try std.testing.expect(!empty_auth.verifySlackSignature(slack_ts, slack_sig, slack_body, 1531420618));
}

test "formatLocalPrompt, buildSlackPayload, and sendSlackWebhook produce valid outputs" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const req_info: ApprovalRequest = .{
        .method = .POST,
        .service_name = "stripe",
        .upstream_path = "/v1/refunds",
        .query = "?expand=charge",
        .body_preview = "{\"amount\":50000,\"note\":\"quoted \\\"text\\\"\"}",
    };
    const id = "0123456789abcdef0123456789abcdef";

    var prompt_buf: [1024]u8 = undefined;
    var prompt_w = Io.Writer.fixed(&prompt_buf);
    try formatLocalPrompt(&prompt_w, "http://127.0.0.1:8080/", id, req_info);
    try std.testing.expect(std.mem.startsWith(
        u8,
        prompt_w.buffered(),
        "[APPROVAL REQUIRED] POST stripe /v1/refunds?expand=charge body={\"amount\":50000",
    ));
    try std.testing.expect(std.mem.findPosLinear(
        u8,
        prompt_w.buffered(),
        0,
        "http://127.0.0.1:8080/_koop/approvals/0123456789abcdef0123456789abcdef/approve",
    ) != null);

    // Payload round-trips through JSON parser cleanly without URL buttons
    const payload = try buildSlackPayload(gpa, id, req_info);
    defer gpa.free(payload);

    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, payload, .{});
    defer parsed.deinit();
    const blocks = parsed.value.object.get("blocks").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), blocks.len);
    const elements = blocks[2].object.get("elements").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), elements.len);
    try std.testing.expectEqual(null, elements[0].object.get("url"));
    try std.testing.expectEqual(null, elements[1].object.get("url"));
    try std.testing.expectEqualStrings("koop_approve", elements[0].object.get("action_id").?.string);
    try std.testing.expectEqualStrings(id, elements[0].object.get("value").?.string);
    try std.testing.expectEqualStrings("koop_deny", elements[1].object.get("action_id").?.string);
    try std.testing.expectEqualStrings(id, elements[1].object.get("value").?.string);

    // Spin up a local mock webhook server to verify sendSlackWebhook
    const listen_addr = try Io.net.IpAddress.parse("127.0.0.1", 0);
    var srv = try listen_addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.getPort();

    var received_method: http.Method = .GET;
    var received_ct_buf: [64]u8 = undefined;
    var received_ct_len: usize = 0;
    var received_body_buf: [4096]u8 = undefined;
    var received_body_len: usize = 0;

    const MockWebhook = struct {
        fn run(
            s_io: Io,
            s: *Io.net.Server,
            out_method: *http.Method,
            ct_buf: *[64]u8,
            ct_len: *usize,
            b_buf: *[4096]u8,
            b_len: *usize,
        ) void {
            const stream = s.accept(s_io) catch return;
            defer stream.close(s_io);

            var in_buf: [4096]u8 = undefined;
            var out_buf: [4096]u8 = undefined;
            var r = stream.reader(s_io, &in_buf);
            var w = stream.writer(s_io, &out_buf);
            var http_srv = http.Server.init(&r.interface, &w.interface);

            var req = http_srv.receiveHead() catch return;
            out_method.* = req.head.method;
            var it = req.iterateHeaders();
            while (it.next()) |h| {
                if (std.ascii.eqlIgnoreCase(h.name, "content-type")) {
                    const n = @min(h.value.len, ct_buf.len);
                    @memcpy(ct_buf[0..n], h.value[0..n]);
                    ct_len.* = n;
                }
            }

            var tmp: [256]u8 = undefined;
            const body_r = req.readerExpectContinue(&tmp) catch return;
            var body_w = Io.Writer.fixed(b_buf);
            b_len.* = body_r.streamRemaining(&body_w) catch return;

            req.respond("ok", .{ .keep_alive = false }) catch return;
        }
    };

    var group: Io.Group = .init;
    defer group.await(io) catch {};
    try group.concurrent(io, MockWebhook.run, .{
        io,
        &srv,
        &received_method,
        &received_ct_buf,
        &received_ct_len,
        &received_body_buf,
        &received_body_len,
    });

    var http_client: http.Client = .{ .allocator = gpa, .io = io };
    defer http_client.deinit();

    const webhook_url = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}/services/T00/B00/XXX", .{port});
    defer gpa.free(webhook_url);

    try sendSlackWebhook(&http_client, webhook_url, id, req_info);
    try group.await(io);

    try std.testing.expectEqual(http.Method.POST, received_method);
    try std.testing.expectEqualStrings("application/json", received_ct_buf[0..received_ct_len]);
    try std.testing.expectEqualStrings(payload, received_body_buf[0..received_body_len]);
}

test "parseSlackInteractionPayload decodes Slack block_actions form payloads" {
    const gpa = std.testing.allocator;

    const approve_form = "foo=bar&payload=%7B%22type%22%3A%22block_actions%22%2C%22user%22%3A%7B%22id%22%3A%22U1%22%7D%2C%22actions%22%3A%5B%7B%22action_id%22%3A%22koop_approve%22%2C%22value%22%3A%220123abcd%22%2C%22text%22%3A%7B%22text%22%3A%22Approve+Now%22%7D%7D%5D%7D";
    const approved = try parseSlackInteractionPayload(gpa, approve_form);
    try std.testing.expectEqual(Action.approve, approved.action);
    try std.testing.expectEqualStrings("0123abcd", approved.id());

    const deny_form = "payload=%7B%22actions%22%3A%5B%7B%22action_id%22%3A%22koop_deny%22%2C%22value%22%3A%22deadbeef%22%7D%5D%7D";
    const denied = try parseSlackInteractionPayload(gpa, deny_form);
    try std.testing.expectEqual(Action.deny, denied.action);
    try std.testing.expectEqualStrings("deadbeef", denied.id());

    try std.testing.expectError(error.MissingPayloadField, parseSlackInteractionPayload(gpa, "other=1"));
    try std.testing.expectError(error.InvalidPercentEncoding, parseSlackInteractionPayload(gpa, "payload=%7"));
    try std.testing.expectError(error.InvalidPercentEncoding, parseSlackInteractionPayload(gpa, "payload=%ZZ"));
    try std.testing.expectError(error.MissingSlackAction, parseSlackInteractionPayload(gpa, "payload=%7B%22actions%22%3A%5B%5D%7D"));
    try std.testing.expectError(
        error.UnknownSlackAction,
        parseSlackInteractionPayload(gpa, "payload=%7B%22actions%22%3A%5B%7B%22action_id%22%3A%22other%22%2C%22value%22%3A%22abc%22%7D%5D%7D"),
    );
}

test "ApprovalStore cancelAll immediately wakes parked waiters with timed_out" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var store = ApprovalStore.init(gpa);
    defer store.deinit();

    const CancelCtx = struct {
        store: *ApprovalStore,
        io: Io,
        group: Io.Group = .init,

        fn trigger(ctx: *@This()) void {
            ctx.store.cancelAll(ctx.io);
        }

        fn notify(ctx: *@This(), _: []const u8) void {
            ctx.group.concurrent(ctx.io, trigger, .{ctx}) catch {};
        }
    };

    var ctx: CancelCtx = .{ .store = &store, .io = io };
    defer ctx.group.await(io) catch {};
    const decision = try store.waitForApproval(io, .fromSeconds(60), &ctx, CancelCtx.notify);
    ctx.group.await(io) catch {};
    try std.testing.expectEqual(Decision.timed_out, decision);
    try std.testing.expectEqual(@as(usize, 0), store.pending.count());
}

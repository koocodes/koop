const std = @import("std");
const Io = std.Io;
const http = std.http;

const approval = @import("../approval.zig");
const audit = @import("../audit.zig");
const breaker_mod = @import("../breaker.zig");
const dispatch_auth = @import("auth.zig");
const dispatch_config = @import("config.zig");
const dispatch_policy = @import("policy.zig");
const dispatch_upstream = @import("upstream.zig");
const sigv4 = @import("../sigv4.zig");

pub const ConnectionDisposition = dispatch_upstream.ConnectionDisposition;

pub const InitOptions = struct {
    audit_mode: audit.InitMode = .configured,
};

pub const ApprovalCallback = struct {
    id: []const u8,
    action: approval.Action,
};

pub const Route = union(enum) {
    healthz,
    approval_callback: ApprovalCallback,
    slack_interact,
    service: dispatch_upstream.RouteTarget,
    bad_request,
    not_found,
};

pub const Proxy = struct {
    parsed_config: std.json.Parsed(dispatch_config.Config),
    services: []dispatch_auth.ResolvedService,
    http_client: http.Client,
    approval_store: approval.ApprovalStore,
    approval_auth: approval.CallbackAuth,
    audit_logger: audit.AuditLogger,
    slack_webhook_url: ?[]u8 = null,
    callback_base_url: []u8,
    approval_timeout: Io.Duration,
    approval_emit_stderr: bool = true,
    on_approval_created: ?*const fn (ctx: ?*anyopaque, id: []const u8) void = null,
    on_approval_ctx: ?*anyopaque = null,

    /// Loads `Config` from `source`, resolves secrets, and initializes `Proxy`.
    pub fn initFromSource(
        allocator: std.mem.Allocator,
        io: Io,
        environ: std.process.Environ,
        source: dispatch_config.ConfigSource,
    ) !Proxy {
        return initFromSourceWithOptions(allocator, io, environ, source, .{});
    }

    pub fn initFromSourceWithOptions(
        allocator: std.mem.Allocator,
        io: Io,
        environ: std.process.Environ,
        source: dispatch_config.ConfigSource,
        options: InitOptions,
    ) !Proxy {
        const parsed_config = try dispatch_config.loadSource(allocator, io, environ, source);
        errdefer parsed_config.deinit();
        return Proxy.initWithOptions(allocator, parsed_config, io, environ, options);
    }

    /// Takes ownership of `parsed_config` on success, resolves all service secrets
    /// and approval callback credentials from `environ` upfront, and initializes the
    /// shared thread-safe `http.Client`. `allocator` must be thread-safe (`proc_init.gpa`).
    pub fn init(
        allocator: std.mem.Allocator,
        parsed_config: std.json.Parsed(dispatch_config.Config),
        io: Io,
        environ: std.process.Environ,
    ) !Proxy {
        return initWithOptions(allocator, parsed_config, io, environ, .{});
    }

    pub fn initWithOptions(
        allocator: std.mem.Allocator,
        parsed_config: std.json.Parsed(dispatch_config.Config),
        io: Io,
        environ: std.process.Environ,
        options: InitOptions,
    ) !Proxy {
        const cfg = parsed_config.value;
        const services = try dispatch_auth.resolveServices(
            allocator,
            io,
            environ,
            cfg.services,
            cfg.breaker,
        );
        errdefer dispatch_auth.deinitServices(allocator, services);

        var env_map = try environ.createMap(allocator);
        defer env_map.deinit();

        var approval_auth = try approval.CallbackAuth.resolveFromMap(
            allocator,
            &env_map,
            cfg.admin_token_env orelse approval.default_admin_token_env,
            cfg.slack_signing_secret_env orelse approval.default_slack_signing_secret_env,
        );
        errdefer approval_auth.deinit(allocator);

        var audit_logger = try audit.AuditLogger.initFromConfig(
            allocator,
            io,
            &env_map,
            cfg.audit_log,
            options.audit_mode,
        );
        errdefer audit_logger.deinit(io);

        var slack_webhook_url: ?[]u8 = null;
        errdefer if (slack_webhook_url) |u| {
            std.crypto.secureZero(u8, u);
            allocator.free(u);
        };
        if (cfg.approvalConfig()) |acfg| {
            if (env_map.get(acfg.slack_webhook_env)) |val| {
                if (val.len > 0) {
                    if (!dispatch_config.validateHttpUri(val)) return error.InvalidSlackWebhookUri;
                    slack_webhook_url = try allocator.dupe(u8, val);
                }
            }
        }

        const callback_base_url = if (cfg.callback_base_url) |url|
            try allocator.dupe(u8, std.mem.trimEnd(u8, url, "/"))
        else
            try std.fmt.allocPrint(allocator, "http://{s}:{d}", .{ cfg.listen_host, cfg.listen_port });
        errdefer allocator.free(callback_base_url);

        var approval_store = approval.ApprovalStore.init(allocator);
        errdefer approval_store.deinit();
        try approval_store.ensureCapacity(64);

        return .{
            .parsed_config = parsed_config,
            .services = services,
            .http_client = .{
                .allocator = allocator,
                .io = io,
            },
            .approval_store = approval_store,
            .approval_auth = approval_auth,
            .audit_logger = audit_logger,
            .slack_webhook_url = slack_webhook_url,
            .callback_base_url = callback_base_url,
            .approval_timeout = .fromSeconds(@as(i64, cfg.approval_timeout_sec)),
        };
    }

    /// Updates `callback_base_url` when CLI flags override listen host/port and no
    /// explicit `callback_base_url` was set in config.
    pub fn overrideListenAddress(
        self: *Proxy,
        allocator: std.mem.Allocator,
        host: []const u8,
        port: u16,
    ) !void {
        if (self.config().callback_base_url != null) return;
        const next = try std.fmt.allocPrint(allocator, "http://{s}:{d}", .{ host, port });
        allocator.free(self.callback_base_url);
        self.callback_base_url = next;
    }

    pub fn deinit(self: *Proxy, allocator: std.mem.Allocator) void {
        self.audit_logger.deinit(self.http_client.io);
        self.approval_store.deinit();
        self.approval_auth.deinit(allocator);
        if (self.slack_webhook_url) |u| {
            std.crypto.secureZero(u8, u);
            allocator.free(u);
            self.slack_webhook_url = null;
        }
        allocator.free(self.callback_base_url);
        self.http_client.deinit();
        dispatch_auth.deinitServices(allocator, self.services);
        self.parsed_config.deinit();
    }

    pub fn config(self: *const Proxy) dispatch_config.Config {
        return self.parsed_config.value;
    }

    pub fn findService(self: *const Proxy, name: []const u8) ?*dispatch_auth.ResolvedService {
        for (self.services) |*entry| {
            if (std.mem.eql(u8, entry.service.name, name)) return entry;
        }
        return null;
    }

    /// Resolves `target` (stripping `#fragment`, checking for path traversal,
    /// and separating `?query`) into a typed `Route`.
    pub fn resolveRoute(self: *const Proxy, target: []const u8) Route {
        const no_frag = if (std.mem.findScalar(u8, target, '#')) |idx|
            target[0..idx]
        else
            target;

        const path_only, const query = if (std.mem.findScalar(u8, no_frag, '?')) |idx|
            .{ no_frag[0..idx], no_frag[idx..] }
        else
            .{ no_frag, "" };

        if (hasPathTraversal(path_only)) return .bad_request;
        if (std.mem.eql(u8, path_only, "/healthz")) return .healthz;
        if (std.mem.eql(u8, path_only, "/_koop") or std.mem.startsWith(u8, path_only, "/_koop/")) {
            if (std.mem.eql(u8, path_only, "/_koop/slack/interact")) return .slack_interact;
            if (parseApprovalCallback(path_only)) |cb| {
                return .{ .approval_callback = cb };
            }
            return .not_found;
        }
        if (!std.mem.startsWith(u8, path_only, "/")) return .not_found;

        const rest = path_only[1..];
        if (rest.len == 0) return .not_found;

        const service_name, const upstream_path = if (std.mem.findScalar(u8, rest, '/')) |idx|
            .{ rest[0..idx], rest[idx..] }
        else
            .{ rest, "/" };

        if (service_name.len == 0) return .not_found;
        const entry = self.findService(service_name) orelse return .not_found;

        return .{
            .service = .{
                .service = entry,
                .upstream_path = upstream_path,
                .query = query,
            },
        };
    }

    pub fn handleRequest(
        self: *Proxy,
        request: *http.Server.Request,
        disposition: ConnectionDisposition,
    ) !ConnectionDisposition {
        const io = self.http_client.io;
        const start_ts = Io.Clock.awake.now(io);
        const method = request.head.method;
        const declared_bytes: u64 = request.head.content_length orelse 0;

        var audit_path_buf: [512]u8 = undefined;

        switch (self.resolveRoute(request.head.target)) {
            .healthz => {
                if (method != .GET and method != .HEAD) {
                    const disp = try dispatch_upstream.respondRejection(
                        request,
                        .method_not_allowed,
                        "{\"error\":\"method_not_allowed\"}\n",
                        disposition,
                    );
                    self.emitAudit(start_ts, "_koop", method, "/healthz", .method_not_allowed, .method_not_allowed, declared_bytes);
                    return disp;
                }
                try dispatch_upstream.respondJson(request, .ok, "{\"status\":\"ok\"}\n", disposition);
                self.emitAudit(start_ts, "_koop", method, "/healthz", .allow, .ok, 0);
                return disposition;
            },
            .approval_callback => |cb| return self.handleApprovalCallback(start_ts, request, cb, disposition),
            .slack_interact => return self.handleSlackInteract(start_ts, request, disposition),
            .bad_request => {
                const raw_path = stripQueryAndFragment(request.head.target);
                const path_len = @min(raw_path.len, audit_path_buf.len);
                @memcpy(audit_path_buf[0..path_len], raw_path[0..path_len]);
                const disp = try dispatch_upstream.respondRejection(
                    request,
                    .bad_request,
                    "{\"error\":\"bad_request\"}\n",
                    disposition,
                );
                self.emitAudit(start_ts, "_koop", method, audit_path_buf[0..path_len], .bad_request, .bad_request, declared_bytes);
                return disp;
            },
            .not_found => {
                const raw_path = stripQueryAndFragment(request.head.target);
                const path_len = @min(raw_path.len, audit_path_buf.len);
                @memcpy(audit_path_buf[0..path_len], raw_path[0..path_len]);
                const disp = try dispatch_upstream.respondRejection(
                    request,
                    .not_found,
                    "{\"error\":\"unknown_service\"}\n",
                    disposition,
                );
                self.emitAudit(start_ts, "_koop", method, audit_path_buf[0..path_len], .not_found, .not_found, declared_bytes);
                return disp;
            },
            .service => |route| {
                const svc_name = route.service.service.name;
                const path_len = @min(route.upstream_path.len, audit_path_buf.len);
                @memcpy(audit_path_buf[0..path_len], route.upstream_path[0..path_len]);
                const audit_path = audit_path_buf[0..path_len];

                const policy_action = dispatch_policy.evaluate(route.service.service.rules, method, route.upstream_path);
                if (policy_action == .deny) {
                    const disp = try dispatch_upstream.respondRejection(
                        request,
                        .forbidden,
                        "{\"error\":\"blocked_by_koop_policy\"}\n",
                        disposition,
                    );
                    self.emitAudit(start_ts, svc_name, method, audit_path, .deny, .forbidden, declared_bytes);
                    return disp;
                }

                const needs_prebuf = (policy_action == .approve) or
                    if (route.service.breaker) |*b| b.needsBody(method) else false;

                var prebuf: ?dispatch_upstream.PrebufferedRequest = null;
                defer if (prebuf) |*pb| pb.deinit(self.http_client.allocator);

                if (needs_prebuf) {
                    switch (try dispatch_upstream.captureRequest(self.http_client.allocator, request, route, disposition)) {
                        .ok => |pb| prebuf = pb,
                        .rejected => |rej_disp| {
                            self.emitAudit(start_ts, svc_name, method, audit_path, .payload_too_large, .payload_too_large, declared_bytes);
                            return rej_disp;
                        },
                    }
                }

                const body_bytes: u64 = if (prebuf) |*pb|
                    if (pb.bodySlice()) |b| b.len else 0
                else
                    declared_bytes;

                if (route.service.breaker) |*b| {
                    const req_path = if (prebuf) |*pb| pb.upstreamPath() else route.upstream_path;
                    const req_query = if (prebuf) |*pb| pb.query() else route.query;
                    const req_body_slice: []const u8 = if (prebuf) |*pb| pb.bodySlice() orelse "" else "";
                    const now_sec = Io.Clock.real.now(io).toSeconds();

                    switch (b.checkAndRecord(io, now_sec, method, req_path, req_query, req_body_slice)) {
                        .allowed => {},
                        .tripped => |trip| {
                            var retry_buf: [16]u8 = undefined;
                            const retry_str = std.fmt.bufPrint(&retry_buf, "{d}", .{trip.retry_after_sec}) catch "60";
                            const trip_body = switch (trip.reason) {
                                .duplicate_mutating_request => "{\"error\":\"circuit_breaker_tripped\",\"reason\":\"duplicate_mutating_request\"}\n",
                                .rate_limit_exceeded => "{\"error\":\"circuit_breaker_tripped\",\"reason\":\"rate_limit_exceeded\"}\n",
                            };
                            const extra = [_]http.Header{.{ .name = "retry-after", .value = retry_str }};

                            const disp = if (prebuf != null) blk: {
                                request.head.expect = null;
                                try dispatch_upstream.respondJsonWithHeaders(
                                    request,
                                    .too_many_requests,
                                    trip_body,
                                    disposition,
                                    &extra,
                                );
                                break :blk disposition;
                            } else try dispatch_upstream.respondJsonRejectionWithHeaders(
                                request,
                                .too_many_requests,
                                trip_body,
                                disposition,
                                &extra,
                            );

                            self.emitAudit(start_ts, svc_name, method, audit_path, .breaker_tripped, .too_many_requests, body_bytes);
                            return disp;
                        },
                    }
                }

                if (policy_action == .approve) {
                    return self.handleApprovedRequest(
                        start_ts,
                        request,
                        route,
                        svc_name,
                        audit_path,
                        &prebuf.?,
                        disposition,
                    );
                }

                const res = try dispatch_upstream.forward(
                    &self.http_client,
                    request,
                    route,
                    disposition,
                    if (prebuf != null) &prebuf.? else null,
                );
                const outcome: audit.Outcome = if (res.upstream_error) .upstream_error else .allow;
                self.emitAudit(start_ts, svc_name, method, audit_path, outcome, res.status, res.body_bytes);
                return res.disposition;
            },
        }
    }

    fn emitAudit(
        self: *Proxy,
        start_ts: Io.Timestamp,
        service: []const u8,
        method: http.Method,
        path: []const u8,
        outcome: audit.Outcome,
        status: http.Status,
        body_bytes: u64,
    ) void {
        const io = self.http_client.io;
        const end_ts = Io.Clock.awake.now(io);
        const raw_ms = start_ts.durationTo(end_ts).toMilliseconds();
        self.audit_logger.log(io, .{
            .ts_ms = Io.Clock.real.now(io).toMilliseconds(),
            .service = service,
            .method = @tagName(method),
            .path = path,
            .outcome = @tagName(outcome),
            .status = @intFromEnum(status),
            .latency_ms = @max(0, raw_ms),
            .body_bytes = body_bytes,
        });
    }

    fn handleApprovalCallback(
        self: *Proxy,
        start_ts: Io.Timestamp,
        request: *http.Server.Request,
        cb: ApprovalCallback,
        disposition: ConnectionDisposition,
    ) !ConnectionDisposition {
        const method = request.head.method;
        const declared_bytes: u64 = request.head.content_length orelse 0;
        const redacted_path = "/_koop/approvals/[redacted]";

        if (method != .POST) {
            const disp = try dispatch_upstream.respondRejection(
                request,
                .method_not_allowed,
                "{\"error\":\"method_not_allowed\"}\n",
                disposition,
            );
            self.emitAudit(start_ts, "_koop", method, redacted_path, .method_not_allowed, .method_not_allowed, declared_bytes);
            return disp;
        }

        // Snapshot cb.id and auth headers before any body read invalidates request.head_buffer.
        var id_buf: [64]u8 = undefined;
        if (cb.id.len > id_buf.len) {
            const disp = try dispatch_upstream.respondJsonRejection(
                request,
                .unauthorized,
                "{\"error\":\"unauthorized\"}\n",
                disposition,
            );
            self.emitAudit(start_ts, "_koop", method, redacted_path, .approval_callback, .unauthorized, declared_bytes);
            return disp;
        }
        @memcpy(id_buf[0..cb.id.len], cb.id);
        const id = id_buf[0..cb.id.len];

        var auth_hdr_buf: [1024]u8 = undefined;
        defer std.crypto.secureZero(u8, &auth_hdr_buf);
        var auth_hdr_len: usize = 0;

        var slack_ts_buf: [64]u8 = undefined;
        var slack_ts_len: usize = 0;

        var slack_sig_buf: [128]u8 = undefined;
        var slack_sig_len: usize = 0;

        var it = request.iterateHeaders();
        while (it.next()) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "authorization") and auth_hdr_len == 0) {
                if (h.value.len <= auth_hdr_buf.len) {
                    @memcpy(auth_hdr_buf[0..h.value.len], h.value);
                    auth_hdr_len = h.value.len;
                }
            } else if (std.ascii.eqlIgnoreCase(h.name, "x-slack-request-timestamp") and slack_ts_len == 0) {
                if (h.value.len <= slack_ts_buf.len) {
                    @memcpy(slack_ts_buf[0..h.value.len], h.value);
                    slack_ts_len = h.value.len;
                }
            } else if (std.ascii.eqlIgnoreCase(h.name, "x-slack-signature") and slack_sig_len == 0) {
                if (h.value.len <= slack_sig_buf.len) {
                    @memcpy(slack_sig_buf[0..h.value.len], h.value);
                    slack_sig_len = h.value.len;
                }
            }
        }

        const auth_hdr: ?[]const u8 = if (auth_hdr_len > 0) auth_hdr_buf[0..auth_hdr_len] else null;
        var authorized = self.approval_auth.verifyAdminBearer(auth_hdr);
        var callback_body: ?[]u8 = null;
        defer if (callback_body) |b| {
            std.crypto.secureZero(u8, b);
            self.http_client.allocator.free(b);
        };
        var body_drained = false;
        var logged_bytes: u64 = declared_bytes;

        if (!authorized and
            slack_ts_len > 0 and
            slack_sig_len > 0 and
            self.approval_auth.slack_signing_secret != null)
        {
            const raw_body: []const u8 = switch (try readBoundedCallbackBody(
                self.http_client.allocator,
                request,
                disposition,
            )) {
                .empty => "",
                .buffered => |b| blk: {
                    callback_body = b;
                    body_drained = true;
                    logged_bytes = b.len;
                    break :blk b;
                },
                .rejected => |rej_disp| {
                    self.emitAudit(start_ts, "_koop", method, redacted_path, .payload_too_large, .payload_too_large, declared_bytes);
                    return rej_disp;
                },
            };

            const now_sec = Io.Clock.real.now(self.http_client.io).toSeconds();
            authorized = self.approval_auth.verifySlackSignature(
                slack_ts_buf[0..slack_ts_len],
                slack_sig_buf[0..slack_sig_len],
                raw_body,
                now_sec,
            );
        }

        if (!authorized) {
            const disp = if (body_drained) blk: {
                request.head.expect = null;
                try dispatch_upstream.respondJson(
                    request,
                    .unauthorized,
                    "{\"error\":\"unauthorized\"}\n",
                    disposition,
                );
                break :blk disposition;
            } else try dispatch_upstream.respondJsonRejection(
                request,
                .unauthorized,
                "{\"error\":\"unauthorized\"}\n",
                disposition,
            );
            self.emitAudit(start_ts, "_koop", method, redacted_path, .approval_callback, .unauthorized, logged_bytes);
            return disp;
        }

        const status: http.Status, const json_body: []const u8 = switch (self.approval_store.resolve(self.http_client.io, id, cb.action)) {
            .resolved => switch (cb.action) {
                .approve => .{ .ok, "{\"status\":\"approved\"}\n" },
                .deny => .{ .ok, "{\"status\":\"denied\"}\n" },
            },
            .not_found => .{ .not_found, "{\"error\":\"approval_not_found\"}\n" },
        };

        const disp = if (body_drained) blk: {
            request.head.expect = null;
            try dispatch_upstream.respondJson(request, status, json_body, disposition);
            break :blk disposition;
        } else try dispatch_upstream.respondJsonRejection(request, status, json_body, disposition);
        self.emitAudit(start_ts, "_koop", method, redacted_path, .approval_callback, status, logged_bytes);
        return disp;
    }

    fn handleSlackInteract(
        self: *Proxy,
        start_ts: Io.Timestamp,
        request: *http.Server.Request,
        disposition: ConnectionDisposition,
    ) !ConnectionDisposition {
        const method = request.head.method;
        const declared_bytes: u64 = request.head.content_length orelse 0;
        const interact_path = "/_koop/slack/interact";

        if (method != .POST) {
            const disp = try dispatch_upstream.respondRejection(
                request,
                .method_not_allowed,
                "{\"error\":\"method_not_allowed\"}\n",
                disposition,
            );
            self.emitAudit(start_ts, "_koop", method, interact_path, .method_not_allowed, .method_not_allowed, declared_bytes);
            return disp;
        }

        var slack_ts_buf: [64]u8 = undefined;
        var slack_ts_len: usize = 0;
        var slack_sig_buf: [128]u8 = undefined;
        var slack_sig_len: usize = 0;

        var it = request.iterateHeaders();
        while (it.next()) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "x-slack-request-timestamp") and slack_ts_len == 0) {
                if (h.value.len <= slack_ts_buf.len) {
                    @memcpy(slack_ts_buf[0..h.value.len], h.value);
                    slack_ts_len = h.value.len;
                }
            } else if (std.ascii.eqlIgnoreCase(h.name, "x-slack-signature") and slack_sig_len == 0) {
                if (h.value.len <= slack_sig_buf.len) {
                    @memcpy(slack_sig_buf[0..h.value.len], h.value);
                    slack_sig_len = h.value.len;
                }
            }
        }

        if (slack_ts_len == 0 or slack_sig_len == 0 or self.approval_auth.slack_signing_secret == null) {
            const disp = try dispatch_upstream.respondJsonRejection(
                request,
                .unauthorized,
                "{\"error\":\"unauthorized\"}\n",
                disposition,
            );
            self.emitAudit(start_ts, "_koop", method, interact_path, .approval_callback, .unauthorized, declared_bytes);
            return disp;
        }

        var callback_body: ?[]u8 = null;
        defer if (callback_body) |b| {
            std.crypto.secureZero(u8, b);
            self.http_client.allocator.free(b);
        };
        var body_drained = false;
        var logged_bytes: u64 = declared_bytes;

        const raw_body: []const u8 = switch (try readBoundedCallbackBody(
            self.http_client.allocator,
            request,
            disposition,
        )) {
            .empty => "",
            .buffered => |b| blk: {
                callback_body = b;
                body_drained = true;
                logged_bytes = b.len;
                break :blk b;
            },
            .rejected => |rej_disp| {
                self.emitAudit(start_ts, "_koop", method, interact_path, .payload_too_large, .payload_too_large, declared_bytes);
                return rej_disp;
            },
        };

        const now_sec = Io.Clock.real.now(self.http_client.io).toSeconds();
        if (!self.approval_auth.verifySlackSignature(
            slack_ts_buf[0..slack_ts_len],
            slack_sig_buf[0..slack_sig_len],
            raw_body,
            now_sec,
        )) {
            const disp = if (body_drained) blk: {
                request.head.expect = null;
                try dispatch_upstream.respondJson(request, .unauthorized, "{\"error\":\"unauthorized\"}\n", disposition);
                break :blk disposition;
            } else try dispatch_upstream.respondJsonRejection(
                request,
                .unauthorized,
                "{\"error\":\"unauthorized\"}\n",
                disposition,
            );
            self.emitAudit(start_ts, "_koop", method, interact_path, .approval_callback, .unauthorized, logged_bytes);
            return disp;
        }

        const interaction = approval.parseSlackInteractionPayload(self.http_client.allocator, raw_body) catch {
            request.head.expect = null;
            try dispatch_upstream.respondJson(
                request,
                .bad_request,
                "{\"error\":\"invalid_slack_payload\"}\n",
                disposition,
            );
            self.emitAudit(start_ts, "_koop", method, interact_path, .bad_request, .bad_request, logged_bytes);
            return disposition;
        };

        const status: http.Status, const json_body: []const u8 = switch (self.approval_store.resolve(
            self.http_client.io,
            interaction.id(),
            interaction.action,
        )) {
            .resolved => switch (interaction.action) {
                .approve => .{ .ok, "{\"status\":\"approved\",\"text\":\"Approved via koop\"}\n" },
                .deny => .{ .ok, "{\"status\":\"denied\",\"text\":\"Denied via koop\"}\n" },
            },
            .not_found => .{ .not_found, "{\"error\":\"approval_not_found\"}\n" },
        };

        request.head.expect = null;
        try dispatch_upstream.respondJson(request, status, json_body, disposition);
        self.emitAudit(start_ts, "_koop", method, interact_path, .approval_callback, status, logged_bytes);
        return disposition;
    }

    fn handleApprovedRequest(
        self: *Proxy,
        start_ts: Io.Timestamp,
        request: *http.Server.Request,
        route: dispatch_upstream.RouteTarget,
        svc_name: []const u8,
        audit_path: []const u8,
        prebuf: *dispatch_upstream.PrebufferedRequest,
        disposition: ConnectionDisposition,
    ) !ConnectionDisposition {
        const body_bytes: u64 = if (prebuf.bodySlice()) |b| b.len else 0;

        const NotifyCtx = struct {
            proxy: *Proxy,
            req_info: approval.ApprovalRequest,

            fn notify(ctx: *const @This(), id: []const u8) void {
                if (ctx.proxy.approval_emit_stderr) {
                    approval.printLocalPrompt(ctx.proxy.callback_base_url, id, ctx.req_info);
                }
                if (ctx.proxy.slack_webhook_url) |webhook_url| {
                    approval.sendSlackWebhook(
                        &ctx.proxy.http_client,
                        webhook_url,
                        id,
                        ctx.req_info,
                    ) catch |err| {
                        if (ctx.proxy.approval_emit_stderr) {
                            std.debug.print("[APPROVAL WEBHOOK WARN] {}\n", .{err});
                        }
                    };
                }
                if (ctx.proxy.on_approval_created) |cb| {
                    cb(ctx.proxy.on_approval_ctx, id);
                }
            }
        };

        const notify_ctx: NotifyCtx = .{
            .proxy = self,
            .req_info = .{
                .method = prebuf.method,
                .service_name = svc_name,
                .upstream_path = prebuf.upstreamPath(),
                .query = prebuf.query(),
                .body_preview = approval.makeBodyPreview(prebuf.bodySlice()),
            },
        };

        const decision = try self.approval_store.waitForApproval(
            self.http_client.io,
            self.approval_timeout,
            &notify_ctx,
            NotifyCtx.notify,
        );

        switch (decision) {
            .approved => {
                const res = try dispatch_upstream.forward(&self.http_client, request, route, disposition, prebuf);
                const outcome: audit.Outcome = if (res.upstream_error) .upstream_error else .approve_ok;
                self.emitAudit(start_ts, svc_name, prebuf.method, audit_path, outcome, res.status, res.body_bytes);
                return res.disposition;
            },
            .denied => {
                request.head.expect = null;
                try dispatch_upstream.respondJson(
                    request,
                    .forbidden,
                    "{\"error\":\"denied_by_approver\"}\n",
                    disposition,
                );
                self.emitAudit(start_ts, svc_name, prebuf.method, audit_path, .approve_deny, .forbidden, body_bytes);
                return disposition;
            },
            .timed_out, .pending => {
                request.head.expect = null;
                try dispatch_upstream.respondJson(
                    request,
                    .gateway_timeout,
                    "{\"error\":\"approval_timed_out\"}\n",
                    disposition,
                );
                self.emitAudit(start_ts, svc_name, prebuf.method, audit_path, .approve_timeout, .gateway_timeout, body_bytes);
                return disposition;
            },
        }
    }
};

const max_callback_body_bytes: usize = 64 * 1024;

const CallbackBodyResult = union(enum) {
    empty,
    buffered: []u8,
    rejected: ConnectionDisposition,
};

fn readBoundedCallbackBody(
    allocator: std.mem.Allocator,
    request: *http.Server.Request,
    disposition: ConnectionDisposition,
) !CallbackBodyResult {
    const has_body = request.head.content_length != null or request.head.transfer_encoding != .none;
    if (!has_body) return .empty;

    if (request.head.content_length) |cl| {
        if (cl > max_callback_body_bytes) {
            return .{ .rejected = try dispatch_upstream.respondJsonRejection(
                request,
                .payload_too_large,
                "{\"error\":\"payload_too_large\"}\n",
                disposition,
            ) };
        }
    }

    var req_transfer_buf: [4096]u8 = undefined;
    const req_reader = try request.readerExpectContinue(&req_transfer_buf);
    const body = req_reader.allocRemaining(
        allocator,
        .limited(max_callback_body_bytes),
    ) catch |err| switch (err) {
        error.StreamTooLong => {
            request.head.expect = null;
            try dispatch_upstream.respondJson(
                request,
                .payload_too_large,
                "{\"error\":\"payload_too_large\"}\n",
                .close,
            );
            return .{ .rejected = .close };
        },
        else => return err,
    };
    return .{ .buffered = body };
}

fn stripQueryAndFragment(target: []const u8) []const u8 {
    const no_frag = if (std.mem.findScalar(u8, target, '#')) |idx| target[0..idx] else target;
    return if (std.mem.findScalar(u8, no_frag, '?')) |idx| no_frag[0..idx] else no_frag;
}

fn parseApprovalCallback(path_only: []const u8) ?ApprovalCallback {
    const prefix = "/_koop/approvals/";
    if (!std.mem.startsWith(u8, path_only, prefix)) return null;
    const tail = path_only[prefix.len..];
    const slash = std.mem.findScalar(u8, tail, '/') orelse return null;
    const id = tail[0..slash];
    const action_str = tail[slash + 1 ..];
    if (id.len == 0 or id.len > 64) return null;

    const action: approval.Action = if (std.mem.eql(u8, action_str, "approve"))
        .approve
    else if (std.mem.eql(u8, action_str, "deny"))
        .deny
    else
        return null;

    return .{ .id = id, .action = action };
}

/// Rejects raw `\\`, NUL bytes, percent-encoded slashes/backslashes/NUL (`%2f`,
/// `%5c`, `%00`), and dot-dot path segments (`..`, `%2e%2e`, `.%2e`, `%2e.`).
pub fn hasPathTraversal(path: []const u8) bool {
    var i: usize = 0;
    while (i < path.len) : (i += 1) {
        const c = path[i];
        if (c == '\\' or c == 0) return true;
        if (c == '%' and i + 2 < path.len) {
            const h1 = path[i + 1];
            const h2 = path[i + 2];
            if ((h1 == '2' and (h2 == 'f' or h2 == 'F')) or
                (h1 == '5' and (h2 == 'c' or h2 == 'C')) or
                (h1 == '0' and h2 == '0'))
            {
                return true;
            }
        }
    }

    var it = std.mem.splitScalar(u8, path, '/');
    while (it.next()) |seg| {
        if (isDotDotSegment(seg)) return true;
    }
    return false;
}

fn parseDot(s: []const u8) ?usize {
    if (s.len >= 1 and s[0] == '.') return 1;
    if (s.len >= 3 and s[0] == '%' and s[1] == '2' and (s[2] == 'e' or s[2] == 'E')) return 3;
    return null;
}

fn isDotDotSegment(seg: []const u8) bool {
    const first = parseDot(seg) orelse return false;
    const second = parseDot(seg[first..]) orelse return false;
    return first + second == seg.len;
}

test "Proxy resolveRoute, pointer lookup, traversal rejection, policy, and rejections" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const state_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/hs_state.json", .{tmp.sub_path});
    defer gpa.free(state_path);

    // Spin up a local mock upstream server and a mock OAuth2 token server.
    const listen_addr = try Io.net.IpAddress.parse("127.0.0.1", 0);
    var mock_server = try listen_addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer mock_server.deinit(io);
    const mock_port = mock_server.socket.address.getPort();

    var token_server = try listen_addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer token_server.deinit(io);
    const token_port = token_server.socket.address.getPort();

    // Reserve an unused local port for unreachable-upstream 502 testing.
    var closed_server = try listen_addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    const closed_port = closed_server.socket.address.getPort();
    closed_server.deinit(io);

    const MockUpstream = struct {
        fn run(s_io: Io, srv: *Io.net.Server) void {
            for (0..6) |_| {
                const stream = srv.accept(s_io) catch return;
                defer stream.close(s_io);

                var in_buf: [4096]u8 = undefined;
                var out_buf: [4096]u8 = undefined;
                var r = stream.reader(s_io, &in_buf);
                var w = stream.writer(s_io, &out_buf);
                var http_srv = http.Server.init(&r.interface, &w.interface);

                var req = http_srv.receiveHead() catch return;
                var target_copy_buf: [128]u8 = undefined;
                const target_len = @min(req.head.target.len, target_copy_buf.len);
                @memcpy(target_copy_buf[0..target_len], req.head.target[0..target_len]);

                var auth_copy_buf: [512]u8 = undefined;
                var auth_len: usize = 0;
                var date_copy_buf: [32]u8 = undefined;
                var date_len: usize = 0;
                var sha_copy_buf: [80]u8 = undefined;
                var sha_len: usize = 0;
                var target_hdr_buf: [128]u8 = undefined;
                var target_hdr_len: usize = 0;
                var has_sec_tok = false;

                var it = req.iterateHeaders();
                while (it.next()) |h| {
                    if (std.ascii.eqlIgnoreCase(h.name, "authorization") or
                        std.ascii.eqlIgnoreCase(h.name, "x-api-key"))
                    {
                        auth_len = @min(h.value.len, auth_copy_buf.len);
                        @memcpy(auth_copy_buf[0..auth_len], h.value[0..auth_len]);
                    } else if (std.ascii.eqlIgnoreCase(h.name, "x-amz-date")) {
                        date_len = @min(h.value.len, date_copy_buf.len);
                        @memcpy(date_copy_buf[0..date_len], h.value[0..date_len]);
                    } else if (std.ascii.eqlIgnoreCase(h.name, "x-amz-content-sha256")) {
                        sha_len = @min(h.value.len, sha_copy_buf.len);
                        @memcpy(sha_copy_buf[0..sha_len], h.value[0..sha_len]);
                    } else if (std.ascii.eqlIgnoreCase(h.name, "x-amz-target")) {
                        target_hdr_len = @min(h.value.len, target_hdr_buf.len);
                        @memcpy(target_hdr_buf[0..target_hdr_len], h.value[0..target_hdr_len]);
                    } else if (std.ascii.eqlIgnoreCase(h.name, "x-amz-security-token")) {
                        has_sec_tok = true;
                    }
                }

                var req_body_buf: [256]u8 = undefined;
                var req_body_len: usize = 0;
                if (req.head.content_length != null or req.head.transfer_encoding != .none) {
                    var tmp_buf: [256]u8 = undefined;
                    const body_reader = req.readerExpectContinue(&tmp_buf) catch return;
                    var body_writer = Io.Writer.fixed(&req_body_buf);
                    req_body_len = body_reader.streamRemaining(&body_writer) catch return;
                }

                var body_buf: [1024]u8 = undefined;
                const resp_body = if (date_len > 0)
                    std.fmt.bufPrint(
                        &body_buf,
                        "{s}|{s}|{s}|{s}|{s}|{s}|{}",
                        .{
                            target_copy_buf[0..target_len],
                            auth_copy_buf[0..auth_len],
                            req_body_buf[0..req_body_len],
                            date_copy_buf[0..date_len],
                            sha_copy_buf[0..sha_len],
                            target_hdr_buf[0..target_hdr_len],
                            has_sec_tok,
                        },
                    ) catch return
                else
                    std.fmt.bufPrint(
                        &body_buf,
                        "{s}|{s}|{s}",
                        .{ target_copy_buf[0..target_len], auth_copy_buf[0..auth_len], req_body_buf[0..req_body_len] },
                    ) catch return;
                req.respond(resp_body, .{
                    .keep_alive = false,
                    .extra_headers = &.{
                        .{ .name = "content-type", .value = "text/plain" },
                    },
                }) catch return;
            }
        }
    };

    const MockToken = struct {
        fn run(s_io: Io, srv: *Io.net.Server) void {
            const stream = srv.accept(s_io) catch return;
            defer stream.close(s_io);

            var in_buf: [4096]u8 = undefined;
            var out_buf: [4096]u8 = undefined;
            var r = stream.reader(s_io, &in_buf);
            var w = stream.writer(s_io, &out_buf);
            var http_srv = http.Server.init(&r.interface, &w.interface);

            var req = http_srv.receiveHead() catch return;
            var tmp_buf: [256]u8 = undefined;
            const body_reader = req.readerExpectContinue(&tmp_buf) catch return;
            _ = body_reader.discardRemaining() catch return;

            req.respond(
                \\{"access_token":"hs_fresh_token","expires_in":3600,"refresh_token":"rt_hs_2"}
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

    var group: Io.Group = .init;
    defer group.await(io) catch {};
    try group.concurrent(io, MockUpstream.run, .{ io, &mock_server });
    try group.concurrent(io, MockToken.run, .{ io, &token_server });

    const cfg_json = try std.fmt.allocPrint(gpa,
        \\{{
        \\  "services": [
        \\    {{
        \\      "name": "stripe",
        \\      "upstream": "http://127.0.0.1:{d}/",
        \\      "auth": {{
        \\        "type": "static_header",
        \\        "header": "Authorization",
        \\        "prefix": "Bearer ",
        \\        "secret_env": "REAL_STRIPE_KEY"
        \\      }},
        \\      "rules": [
        \\        {{ "method": "GET", "path": "/v1/*", "action": "allow" }},
        \\        {{ "method": "POST", "path": "/v1/refunds", "action": "approve" }},
        \\        {{ "method": "POST", "path": "/v1/*", "action": "allow" }},
        \\        {{ "method": "DELETE", "path": "/*", "action": "deny" }}
        \\      ]
        \\    }},
        \\    {{
        \\      "name": "custom",
        \\      "upstream": "http://127.0.0.1:{d}",
        \\      "auth": {{
        \\        "type": "static_header",
        \\        "header": "X-Api-Key",
        \\        "secret_env": "CUSTOM_KEY"
        \\      }},
        \\      "rules": [
        \\        {{ "method": "GET", "path": "/*", "action": "allow" }}
        \\      ]
        \\    }},
        \\    {{
        \\      "name": "hubspot",
        \\      "upstream": "http://127.0.0.1:{d}",
        \\      "auth": {{
        \\        "type": "oauth2_refresh",
        \\        "token_url": "http://127.0.0.1:{d}/oauth/v1/token",
        \\        "client_id_env": "HUBSPOT_CLIENT_ID",
        \\        "client_secret_env": "HUBSPOT_CLIENT_SECRET",
        \\        "refresh_token_env": "HUBSPOT_REFRESH_TOKEN",
        \\        "state_file": "{s}"
        \\      }},
        \\      "rules": [
        \\        {{ "method": "*", "path": "/*", "action": "allow" }}
        \\      ]
        \\    }},
        \\    {{
        \\      "name": "s3",
        \\      "upstream": "http://127.0.0.1:{d}",
        \\      "auth": {{
        \\        "type": "aws_sigv4",
        \\        "region": "us-east-1",
        \\        "service": "s3",
        \\        "access_key_env": "AWS_AK",
        \\        "secret_key_env": "AWS_SK"
        \\      }},
        \\      "rules": [
        \\        {{ "method": "*", "path": "/*", "action": "allow" }}
        \\      ]
        \\    }},
        \\    {{
        \\      "name": "down",
        \\      "upstream": "http://127.0.0.1:{d}",
        \\      "auth": {{
        \\        "type": "static_header",
        \\        "header": "Authorization",
        \\        "secret_env": "REAL_STRIPE_KEY"
        \\      }},
        \\      "rules": [
        \\        {{ "method": "*", "path": "/*", "action": "allow" }}
        \\      ]
        \\    }}
        \\  ]
        \\}}
    , .{ mock_port, mock_port, mock_port, token_port, state_path, mock_port, closed_port });
    defer gpa.free(cfg_json);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("REAL_STRIPE_KEY", "sk_real_999");
    try env_map.put("CUSTOM_KEY", "xak_real_42");
    try env_map.put("HUBSPOT_CLIENT_ID", "cid");
    try env_map.put("HUBSPOT_CLIENT_SECRET", "csec");
    try env_map.put("HUBSPOT_REFRESH_TOKEN", "rtok");
    try env_map.put("AWS_AK", "AKIA");
    try env_map.put("AWS_SK", "SECRET");

    const environ: std.process.Environ = .{ .block = try env_map.createPosixBlock(gpa, .{}) };
    defer environ.block.deinit(gpa);

    const parsed_cfg = try dispatch_config.parseFromSlice(gpa, cfg_json);
    errdefer parsed_cfg.deinit();

    var proxy = try Proxy.initWithOptions(gpa, parsed_cfg, io, environ, .{ .audit_mode = .disabled });
    defer proxy.deinit(gpa);

    // 1. Pointer identity from findService and resolveRoute
    try std.testing.expectEqual(&proxy.services[0], proxy.findService("stripe").?);
    try std.testing.expectEqual(&proxy.services[0], proxy.resolveRoute("/stripe/v1/x").service.service);

    // 2. resolveRoute edge cases & traversal rejection
    try std.testing.expectEqual(Route.healthz, proxy.resolveRoute("/healthz"));
    try std.testing.expectEqual(Route.healthz, proxy.resolveRoute("/healthz?check=1"));
    try std.testing.expectEqual(Route.not_found, proxy.resolveRoute("/"));
    try std.testing.expectEqual(Route.not_found, proxy.resolveRoute("/unknown/v1/x"));

    const r_root = proxy.resolveRoute("/stripe?foo=1").service;
    try std.testing.expectEqualStrings("/", r_root.upstream_path);
    try std.testing.expectEqualStrings("?foo=1", r_root.query);

    const r_frag = proxy.resolveRoute("/stripe/v1/charges?a=1#frag").service;
    try std.testing.expectEqualStrings("/v1/charges", r_frag.upstream_path);
    try std.testing.expectEqualStrings("?a=1", r_frag.query);

    try std.testing.expectEqual(Route.bad_request, proxy.resolveRoute("/stripe/v1/public/../admin/secrets"));
    try std.testing.expectEqual(Route.bad_request, proxy.resolveRoute("/stripe/v1/%2e%2e/admin"));
    try std.testing.expectEqual(Route.bad_request, proxy.resolveRoute("/stripe/v1/.%2E/admin"));
    try std.testing.expectEqual(Route.bad_request, proxy.resolveRoute("/stripe/v1/%2e./admin"));
    try std.testing.expectEqual(Route.bad_request, proxy.resolveRoute("/stripe/v1/a%2f..%2fb"));
    try std.testing.expectEqual(Route.bad_request, proxy.resolveRoute("/stripe/v1/a\\b"));
    try std.testing.expectEqual(Route.bad_request, proxy.resolveRoute("/../healthz"));

    // Benign double-dots inside filenames remain allowed
    try std.testing.expectEqualStrings("/v1/foo..bar", proxy.resolveRoute("/stripe/v1/foo..bar").service.upstream_path);
    try std.testing.expectEqualStrings("/v1.2/items", proxy.resolveRoute("/stripe/v1.2/items").service.upstream_path);

    // Internal HITL callback routing and traversal protection
    const cb_approve = proxy.resolveRoute("/_koop/approvals/abc123/approve").approval_callback;
    try std.testing.expectEqualStrings("abc123", cb_approve.id);
    try std.testing.expectEqual(approval.Action.approve, cb_approve.action);

    const cb_deny = proxy.resolveRoute("/_koop/approvals/abc123/deny").approval_callback;
    try std.testing.expectEqualStrings("abc123", cb_deny.id);
    try std.testing.expectEqual(approval.Action.deny, cb_deny.action);

    try std.testing.expectEqual(Route.slack_interact, proxy.resolveRoute("/_koop/slack/interact"));
    try std.testing.expectEqual(Route.not_found, proxy.resolveRoute("/_koop"));
    try std.testing.expectEqual(Route.not_found, proxy.resolveRoute("/_koop/approvals/abc123/unknown"));
    try std.testing.expectEqual(Route.bad_request, proxy.resolveRoute("/_koop/approvals/../approve"));

    // 3. Traversal handleRequest -> 400 Bad Request
    {
        const raw_req = "GET /stripe/v1/public/../admin/secrets HTTP/1.1\r\nHost: localhost\r\n\r\n";
        var in_reader = Io.Reader.fixed(raw_req);
        var out_buf: [512]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        const disp = try proxy.handleRequest(&req, .keep_alive);
        try std.testing.expectEqual(ConnectionDisposition.keep_alive, disp);
        try std.testing.expect(std.mem.startsWith(u8, out_writer.buffered(), "HTTP/1.1 400 Bad Request\r\n"));
        try std.testing.expect(std.mem.findPosLinear(u8, out_writer.buffered(), 0, "content-type: application/json\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, out_writer.buffered(), "{\"error\":\"bad_request\"}\n"));
    }

    // 4. /healthz with query param
    {
        const raw_req = "GET /healthz?check=1 HTTP/1.1\r\nHost: localhost\r\n\r\n";
        var in_reader = Io.Reader.fixed(raw_req);
        var out_buf: [512]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        const disp = try proxy.handleRequest(&req, .keep_alive);
        try std.testing.expectEqual(ConnectionDisposition.keep_alive, disp);
        try std.testing.expect(std.mem.endsWith(u8, out_writer.buffered(), "{\"status\":\"ok\"}\n"));
    }

    // 5. Bodiless policy deny and unreachable 502 preserve .keep_alive
    {
        const raw_req = "DELETE /stripe/v1/charges HTTP/1.1\r\nHost: localhost\r\n\r\n";
        var in_reader = Io.Reader.fixed(raw_req);
        var out_buf: [512]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        const disp = try proxy.handleRequest(&req, .keep_alive);
        try std.testing.expectEqual(ConnectionDisposition.keep_alive, disp);
        try std.testing.expect(std.mem.startsWith(u8, out_writer.buffered(), "HTTP/1.1 403 Forbidden\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, out_writer.buffered(), "{\"error\":\"blocked_by_koop_policy\"}\n"));
    }
    {
        const raw_req = "GET /down/ping HTTP/1.1\r\nHost: localhost\r\n\r\n";
        var in_reader = Io.Reader.fixed(raw_req);
        var out_buf: [512]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        const disp = try proxy.handleRequest(&req, .keep_alive);
        try std.testing.expectEqual(ConnectionDisposition.keep_alive, disp);
        try std.testing.expect(std.mem.startsWith(u8, out_writer.buffered(), "HTTP/1.1 502 Bad Gateway\r\n"));
    }

    // 6. Early rejections WITH a request body force .close, emit connection: close, and suppress 100-continue
    const body_reject_cases = [_]struct { req: []const u8, status_line: []const u8 }{
        .{
            .req = "POST /stripe/v1/../admin HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nbody",
            .status_line = "HTTP/1.1 400 Bad Request\r\n",
        },
        .{
            .req = "DELETE /stripe/v1/charges HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\nbody",
            .status_line = "HTTP/1.1 403 Forbidden\r\n",
        },
        .{
            .req = "DELETE /stripe/v1/charges HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nbody",
            .status_line = "HTTP/1.1 403 Forbidden\r\n",
        },
        .{
            .req = "POST /unknown/v1/x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nbody",
            .status_line = "HTTP/1.1 404 Not Found\r\n",
        },
        .{
            .req = "POST /down/ping HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nbody",
            .status_line = "HTTP/1.1 502 Bad Gateway\r\n",
        },
    };
    for (body_reject_cases) |case| {
        var in_reader = Io.Reader.fixed(case.req);
        var out_buf: [512]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        const disp = try proxy.handleRequest(&req, .keep_alive);
        try std.testing.expectEqual(ConnectionDisposition.close, disp);
        const written = out_writer.buffered();
        try std.testing.expect(std.mem.startsWith(u8, written, case.status_line));
        try std.testing.expect(std.mem.findPosLinear(u8, written, 0, "content-type: application/json\r\n") != null);
        try std.testing.expect(std.mem.findPosLinear(u8, written, 0, "connection: close\r\n") != null);
        try std.testing.expect(std.mem.findPosLinear(u8, written, 0, "100 Continue") == null);
    }

    // 7. Allowed GET forwards to upstream with rewritten URI and replaced Authorization
    {
        const raw_req = "GET /stripe/v1/charges?limit=5#sec HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer dummy_key\r\n\r\n";
        var in_reader = Io.Reader.fixed(raw_req);
        var out_buf: [1024]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        const disp = try proxy.handleRequest(&req, .keep_alive);
        try std.testing.expectEqual(ConnectionDisposition.keep_alive, disp);
        try std.testing.expect(std.mem.startsWith(u8, out_writer.buffered(), "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, out_writer.buffered(), "/v1/charges?limit=5|Bearer sk_real_999|"));
    }

    // 8. Allowed POST forwards JSON body and replaced Authorization
    {
        const raw_req =
            "POST /stripe/v1/charges HTTP/1.1\r\n" ++
            "Host: localhost\r\n" ++
            "Authorization: Bearer dummy_key\r\n" ++
            "Content-Type: application/json\r\n" ++
            "Content-Length: 16\r\n\r\n" ++
            "{\"hello\":\"koop\"}";
        var in_reader = Io.Reader.fixed(raw_req);
        var out_buf: [1024]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        const disp = try proxy.handleRequest(&req, .keep_alive);
        try std.testing.expectEqual(ConnectionDisposition.keep_alive, disp);
        try std.testing.expect(std.mem.startsWith(u8, out_writer.buffered(), "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(
            u8,
            out_writer.buffered(),
            "/v1/charges|Bearer sk_real_999|{\"hello\":\"koop\"}",
        ));
    }

    // 9. Custom header replacement (X-Api-Key)
    {
        const raw_req = "GET /custom/items HTTP/1.1\r\nHost: localhost\r\nX-Api-Key: dummy_xak\r\n\r\n";
        var in_reader = Io.Reader.fixed(raw_req);
        var out_buf: [1024]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        const disp = try proxy.handleRequest(&req, .close);
        try std.testing.expectEqual(ConnectionDisposition.close, disp);
        try std.testing.expect(std.mem.endsWith(u8, out_writer.buffered(), "/items|xak_real_42|"));
    }

    // 10. OAuth2 refresh injects refreshed Bearer token into upstream request and persists rotated refresh token
    {
        const raw_req = "GET /hubspot/crm/v3/objects HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer dummy_hs\r\n\r\n";
        var in_reader = Io.Reader.fixed(raw_req);
        var out_buf: [1024]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        const disp = try proxy.handleRequest(&req, .keep_alive);
        try std.testing.expectEqual(ConnectionDisposition.keep_alive, disp);
        try std.testing.expect(std.mem.startsWith(u8, out_writer.buffered(), "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, out_writer.buffered(), "/crm/v3/objects|Bearer hs_fresh_token|"));
        try std.testing.expectEqualStrings("rt_hs_2", proxy.findService("hubspot").?.auth.oauth2_refresh.refresh_token);
    }

    // 11. AWS SigV4 GET strips dummy AWS headers, preserves x-amz-target, and signs with empty_payload_hash
    {
        const raw_req =
            "GET /s3/my-bucket/key?list-type=2 HTTP/1.1\r\n" ++
            "Host: localhost\r\n" ++
            "Authorization: AWS4-HMAC-SHA256 Credential=DUMMY/20200101/us-east-1/s3/aws4_request\r\n" ++
            "X-Amz-Date: 20200101T000000Z\r\n" ++
            "X-Amz-Content-Sha256: deadbeef\r\n" ++
            "X-Amz-Security-Token: dummy_tok\r\n" ++
            "X-Amz-Target: DynamoDB_20120810.GetItem\r\n\r\n";
        var in_reader = Io.Reader.fixed(raw_req);
        var out_buf: [2048]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        const disp = try proxy.handleRequest(&req, .keep_alive);
        try std.testing.expectEqual(ConnectionDisposition.keep_alive, disp);

        const written = out_writer.buffered();
        try std.testing.expect(std.mem.startsWith(u8, written, "HTTP/1.1 200 OK\r\n"));
        const body_start = std.mem.findPosLinear(u8, written, 0, "\r\n\r\n").? + 4;
        const body = written[body_start..];
        try std.testing.expect(std.mem.startsWith(u8, body, "/my-bucket/key?list-type=2|AWS4-HMAC-SHA256 Credential=AKIA/"));
        try std.testing.expect(std.mem.findPosLinear(u8, body, 0, "/us-east-1/s3/aws4_request") != null);
        try std.testing.expect(std.mem.findPosLinear(u8, body, 0, "x-amz-target") != null);
        try std.testing.expect(std.mem.findPosLinear(u8, body, 0, sigv4.empty_payload_hash) != null);
        try std.testing.expect(std.mem.findPosLinear(u8, body, 0, "|DynamoDB_20120810.GetItem|false") != null);
        try std.testing.expect(std.mem.findPosLinear(u8, body, 0, "DUMMY") == null);
    }

    // 12. AWS SigV4 PUT buffers & hashes body and signs content-type
    {
        const payload = "{\"hello\":\"sigv4\"}";
        const expected_hash = sigv4.hashPayloadHex(payload);
        const raw_req =
            "PUT /s3/my-bucket/obj HTTP/1.1\r\n" ++
            "Host: localhost\r\n" ++
            "Content-Type: application/json\r\n" ++
            "Content-Length: 17\r\n\r\n" ++
            payload;
        var in_reader = Io.Reader.fixed(raw_req);
        var out_buf: [2048]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        const disp = try proxy.handleRequest(&req, .keep_alive);
        try std.testing.expectEqual(ConnectionDisposition.keep_alive, disp);

        const written = out_writer.buffered();
        try std.testing.expect(std.mem.startsWith(u8, written, "HTTP/1.1 200 OK\r\n"));
        const body_start = std.mem.findPosLinear(u8, written, 0, "\r\n\r\n").? + 4;
        const body = written[body_start..];
        try std.testing.expect(std.mem.startsWith(u8, body, "/my-bucket/obj|AWS4-HMAC-SHA256 Credential=AKIA/"));
        try std.testing.expect(std.mem.findPosLinear(u8, body, 0, "content-type") != null);
        try std.testing.expect(std.mem.findPosLinear(u8, body, 0, "|" ++ payload ++ "|") != null);
        try std.testing.expect(std.mem.findPosLinear(u8, body, 0, &expected_hash) != null);
    }
}

test "Proxy HITL approval flow, callback auth, Slack webhook, SigV4, deny, and timeout" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const listen_addr = try Io.net.IpAddress.parse("127.0.0.1", 0);
    var mock_upstream = try listen_addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer mock_upstream.deinit(io);
    const mock_port = mock_upstream.socket.address.getPort();

    var mock_slack = try listen_addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer mock_slack.deinit(io);
    const slack_port = mock_slack.socket.address.getPort();

    const MockUpstream = struct {
        fn run(s_io: Io, srv: *Io.net.Server, served_count: *std.atomic.Value(u32)) void {
            for (0..2) |_| {
                const stream = srv.accept(s_io) catch return;
                defer stream.close(s_io);

                var in_buf: [4096]u8 = undefined;
                var out_buf: [4096]u8 = undefined;
                var r = stream.reader(s_io, &in_buf);
                var w = stream.writer(s_io, &out_buf);
                var http_srv = http.Server.init(&r.interface, &w.interface);

                var req = http_srv.receiveHead() catch return;
                var target_copy_buf: [128]u8 = undefined;
                const target_len = @min(req.head.target.len, target_copy_buf.len);
                @memcpy(target_copy_buf[0..target_len], req.head.target[0..target_len]);

                var auth_copy_buf: [512]u8 = undefined;
                var auth_len: usize = 0;
                var sha_copy_buf: [80]u8 = undefined;
                var sha_len: usize = 0;

                var it = req.iterateHeaders();
                while (it.next()) |h| {
                    if (std.ascii.eqlIgnoreCase(h.name, "authorization")) {
                        auth_len = @min(h.value.len, auth_copy_buf.len);
                        @memcpy(auth_copy_buf[0..auth_len], h.value[0..auth_len]);
                    } else if (std.ascii.eqlIgnoreCase(h.name, "x-amz-content-sha256")) {
                        sha_len = @min(h.value.len, sha_copy_buf.len);
                        @memcpy(sha_copy_buf[0..sha_len], h.value[0..sha_len]);
                    }
                }

                var req_body_buf: [256]u8 = undefined;
                var req_body_len: usize = 0;
                if (req.head.content_length != null or req.head.transfer_encoding != .none) {
                    var tmp_buf: [256]u8 = undefined;
                    const body_reader = req.readerExpectContinue(&tmp_buf) catch return;
                    var body_writer = Io.Writer.fixed(&req_body_buf);
                    req_body_len = body_reader.streamRemaining(&body_writer) catch return;
                }

                _ = served_count.fetchAdd(1, .monotonic);

                var body_buf: [1024]u8 = undefined;
                const resp_body = if (sha_len > 0)
                    std.fmt.bufPrint(
                        &body_buf,
                        "{s}|{s}|{s}|{s}",
                        .{
                            target_copy_buf[0..target_len],
                            auth_copy_buf[0..auth_len],
                            req_body_buf[0..req_body_len],
                            sha_copy_buf[0..sha_len],
                        },
                    ) catch return
                else
                    std.fmt.bufPrint(
                        &body_buf,
                        "{s}|{s}|{s}",
                        .{ target_copy_buf[0..target_len], auth_copy_buf[0..auth_len], req_body_buf[0..req_body_len] },
                    ) catch return;
                req.respond(resp_body, .{
                    .keep_alive = false,
                    .extra_headers = &.{
                        .{ .name = "content-type", .value = "text/plain" },
                    },
                }) catch return;
            }
        }
    };

    const MockSlack = struct {
        fn run(s_io: Io, srv: *Io.net.Server, first_payload: *[4096]u8, first_len: *usize) void {
            for (0..4) |idx| {
                const stream = srv.accept(s_io) catch return;
                defer stream.close(s_io);

                var in_buf: [4096]u8 = undefined;
                var out_buf: [4096]u8 = undefined;
                var r = stream.reader(s_io, &in_buf);
                var w = stream.writer(s_io, &out_buf);
                var http_srv = http.Server.init(&r.interface, &w.interface);

                var req = http_srv.receiveHead() catch return;
                var tmp_buf: [512]u8 = undefined;
                const body_reader = req.readerExpectContinue(&tmp_buf) catch return;
                var sink_buf: [4096]u8 = undefined;
                var bw = Io.Writer.fixed(&sink_buf);
                const n = body_reader.streamRemaining(&bw) catch return;
                if (idx == 0) {
                    @memcpy(first_payload[0..n], sink_buf[0..n]);
                    first_len.* = n;
                }
                req.respond("ok", .{ .keep_alive = false }) catch return;
            }
        }
    };

    var upstream_count: std.atomic.Value(u32) = .init(0);
    var first_slack_buf: [4096]u8 = undefined;
    var first_slack_len: usize = 0;

    var bg_group: Io.Group = .init;
    defer bg_group.await(io) catch {};
    try bg_group.concurrent(io, MockUpstream.run, .{ io, &mock_upstream, &upstream_count });
    try bg_group.concurrent(io, MockSlack.run, .{ io, &mock_slack, &first_slack_buf, &first_slack_len });

    const slack_webhook_url = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}/hook", .{slack_port});
    defer gpa.free(slack_webhook_url);

    const cfg_json = try std.fmt.allocPrint(gpa,
        \\{{
        \\  "approval_timeout_sec": 5,
        \\  "slack_webhook_env": "KOOP_SLACK_WEBHOOK",
        \\  "services": [
        \\    {{
        \\      "name": "stripe",
        \\      "upstream": "http://127.0.0.1:{d}",
        \\      "auth": {{
        \\        "type": "static_header",
        \\        "header": "Authorization",
        \\        "prefix": "Bearer ",
        \\        "secret_env": "REAL_STRIPE_KEY"
        \\      }},
        \\      "rules": [
        \\        {{ "method": "POST", "path": "/v1/refunds", "action": "approve" }}
        \\      ]
        \\    }},
        \\    {{
        \\      "name": "s3",
        \\      "upstream": "http://127.0.0.1:{d}",
        \\      "auth": {{
        \\        "type": "aws_sigv4",
        \\        "region": "us-east-1",
        \\        "service": "s3",
        \\        "access_key_env": "AWS_AK",
        \\        "secret_key_env": "AWS_SK"
        \\      }},
        \\      "rules": [
        \\        {{ "method": "PUT", "path": "/sensitive/*", "action": "approve" }}
        \\      ]
        \\    }}
        \\  ]
        \\}}
    , .{ mock_port, mock_port });
    defer gpa.free(cfg_json);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("REAL_STRIPE_KEY", "sk_real_hitl");
    try env_map.put("AWS_AK", "AKIA");
    try env_map.put("AWS_SK", "SECRET");
    try env_map.put("KOOP_ADMIN_TOKEN", "real_admin_token");
    try env_map.put("KOOP_SLACK_SIGNING_SECRET", "slack_test_secret");
    try env_map.put("KOOP_SLACK_WEBHOOK", slack_webhook_url);

    const environ: std.process.Environ = .{ .block = try env_map.createPosixBlock(gpa, .{}) };
    defer environ.block.deinit(gpa);

    const parsed_cfg = try dispatch_config.parseFromSlice(gpa, cfg_json);
    errdefer parsed_cfg.deinit();

    var proxy = try Proxy.initWithOptions(gpa, parsed_cfg, io, environ, .{ .audit_mode = .disabled });
    defer proxy.deinit(gpa);
    proxy.approval_emit_stderr = false;

    const ApprovalHook = struct {
        io: Io,
        event: Io.Event = .unset,
        id: [32]u8 = undefined,

        fn onCreated(raw_ctx: ?*anyopaque, id: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(raw_ctx.?));
            @memcpy(&self.id, id);
            self.event.set(self.io);
        }
    };

    var hook: ApprovalHook = .{ .io = io };
    proxy.on_approval_ctx = &hook;
    proxy.on_approval_created = ApprovalHook.onCreated;

    const WorkerRunner = struct {
        fn run(
            p: *Proxy,
            raw_req: []const u8,
            out_buf: []u8,
            out_len: *usize,
            out_disp: *ConnectionDisposition,
            out_failed: *bool,
        ) void {
            var in_reader = Io.Reader.fixed(raw_req);
            var out_writer = Io.Writer.fixed(out_buf);
            var http_srv = http.Server.init(&in_reader, &out_writer);
            var req = http_srv.receiveHead() catch {
                out_failed.* = true;
                return;
            };
            const disp = p.handleRequest(&req, .keep_alive) catch {
                out_failed.* = true;
                return;
            };
            out_disp.* = disp;
            out_len.* = out_writer.buffered().len;
        }
    };

    // 1. static_header POST .approve -> Slack webhook + callback auth lockdown + approve -> forwards buffered JSON
    {
        hook.event.reset();
        const raw_req =
            "POST /stripe/v1/refunds HTTP/1.1\r\n" ++
            "Host: localhost\r\n" ++
            "Authorization: Bearer dummy_key\r\n" ++
            "Content-Type: application/json\r\n" ++
            "Content-Length: 34\r\n\r\n" ++
            "{\"amount\":50000,\"charge\":\"ch_123\"}";

        var resp_buf: [2048]u8 = undefined;
        var resp_len: usize = 0;
        var resp_disp: ConnectionDisposition = .close;
        var failed = false;

        var req_group: Io.Group = .init;
        defer req_group.await(io) catch {};
        try req_group.concurrent(io, WorkerRunner.run, .{
            &proxy,
            raw_req,
            &resp_buf,
            &resp_len,
            &resp_disp,
            &failed,
        });

        try hook.event.wait(io);

        // Wrong HTTP method -> 405
        {
            var cb_req_buf: [256]u8 = undefined;
            const cb_req = try std.fmt.bufPrint(
                &cb_req_buf,
                "GET /_koop/approvals/{s}/approve HTTP/1.1\r\nHost: localhost\r\n\r\n",
                .{hook.id},
            );
            var in_reader = Io.Reader.fixed(cb_req);
            var out_buf: [512]u8 = undefined;
            var out_writer = Io.Writer.fixed(&out_buf);
            var http_srv = http.Server.init(&in_reader, &out_writer);
            var req = try http_srv.receiveHead();
            _ = try proxy.handleRequest(&req, .keep_alive);
            try std.testing.expect(std.mem.startsWith(u8, out_writer.buffered(), "HTTP/1.1 405 Method Not Allowed\r\n"));
        }

        // Unauthenticated POST -> 401
        {
            var cb_req_buf: [256]u8 = undefined;
            const cb_req = try std.fmt.bufPrint(
                &cb_req_buf,
                "POST /_koop/approvals/{s}/approve HTTP/1.1\r\nHost: localhost\r\n\r\n",
                .{hook.id},
            );
            var in_reader = Io.Reader.fixed(cb_req);
            var out_buf: [512]u8 = undefined;
            var out_writer = Io.Writer.fixed(&out_buf);
            var http_srv = http.Server.init(&in_reader, &out_writer);
            var req = try http_srv.receiveHead();
            _ = try proxy.handleRequest(&req, .keep_alive);
            try std.testing.expect(std.mem.startsWith(u8, out_writer.buffered(), "HTTP/1.1 401 Unauthorized\r\n"));
            try std.testing.expect(std.mem.endsWith(u8, out_writer.buffered(), "{\"error\":\"unauthorized\"}\n"));
        }

        // Admin bearer approve -> 200 {"status":"approved"}
        {
            var cb_req_buf: [256]u8 = undefined;
            const cb_req = try std.fmt.bufPrint(
                &cb_req_buf,
                "POST /_koop/approvals/{s}/approve HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer real_admin_token\r\n\r\n",
                .{hook.id},
            );
            var in_reader = Io.Reader.fixed(cb_req);
            var out_buf: [512]u8 = undefined;
            var out_writer = Io.Writer.fixed(&out_buf);
            var http_srv = http.Server.init(&in_reader, &out_writer);
            var req = try http_srv.receiveHead();
            const cb_disp = try proxy.handleRequest(&req, .keep_alive);
            try std.testing.expectEqual(ConnectionDisposition.keep_alive, cb_disp);
            try std.testing.expect(std.mem.startsWith(u8, out_writer.buffered(), "HTTP/1.1 200 OK\r\n"));
            try std.testing.expect(std.mem.endsWith(u8, out_writer.buffered(), "{\"status\":\"approved\"}\n"));
        }

        // Duplicate resolve -> 404 {"error":"approval_not_found"}
        {
            var cb_req_buf: [256]u8 = undefined;
            const cb_req = try std.fmt.bufPrint(
                &cb_req_buf,
                "POST /_koop/approvals/{s}/approve HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer real_admin_token\r\n\r\n",
                .{hook.id},
            );
            var in_reader = Io.Reader.fixed(cb_req);
            var out_buf: [512]u8 = undefined;
            var out_writer = Io.Writer.fixed(&out_buf);
            var http_srv = http.Server.init(&in_reader, &out_writer);
            var req = try http_srv.receiveHead();
            _ = try proxy.handleRequest(&req, .keep_alive);
            try std.testing.expect(std.mem.startsWith(u8, out_writer.buffered(), "HTTP/1.1 404 Not Found\r\n"));
            try std.testing.expect(std.mem.endsWith(u8, out_writer.buffered(), "{\"error\":\"approval_not_found\"}\n"));
        }

        try req_group.await(io);
        try std.testing.expect(!failed);
        try std.testing.expectEqual(ConnectionDisposition.keep_alive, resp_disp);
        const resp = resp_buf[0..resp_len];
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(
            u8,
            resp,
            "/v1/refunds|Bearer sk_real_hitl|{\"amount\":50000,\"charge\":\"ch_123\"}",
        ));
    }

    // 2. AWS SigV4 PUT .approve + Slack Interactivity /_koop/slack/interact -> signs & forwards prebuffered body
    {
        hook.event.reset();
        const payload = "{\"sigv4\":\"approved\"}";
        const expected_hash = sigv4.hashPayloadHex(payload);
        const raw_req =
            "PUT /s3/sensitive/doc.json HTTP/1.1\r\n" ++
            "Host: localhost\r\n" ++
            "Content-Type: application/json\r\n" ++
            "Content-Length: 20\r\n\r\n" ++
            payload;

        var resp_buf: [2048]u8 = undefined;
        var resp_len: usize = 0;
        var resp_disp: ConnectionDisposition = .close;
        var failed = false;

        var req_group: Io.Group = .init;
        defer req_group.await(io) catch {};
        try req_group.concurrent(io, WorkerRunner.run, .{
            &proxy,
            raw_req,
            &resp_buf,
            &resp_len,
            &resp_disp,
            &failed,
        });

        try hook.event.wait(io);

        const ts = Io.Clock.real.now(io).toSeconds();
        var ts_buf: [32]u8 = undefined;
        const ts_str = try std.fmt.bufPrint(&ts_buf, "{d}", .{ts});
        var cb_body_buf: [256]u8 = undefined;
        const cb_body = try std.fmt.bufPrint(
            &cb_body_buf,
            "payload=%7B%22type%22%3A%22block_actions%22%2C%22actions%22%3A%5B%7B%22action_id%22%3A%22koop_approve%22%2C%22value%22%3A%22{s}%22%7D%5D%7D",
            .{hook.id},
        );

        // Non-POST on Slack interact -> 405
        {
            const bad_method = "GET /_koop/slack/interact HTTP/1.1\r\nHost: localhost\r\n\r\n";
            var in_reader = Io.Reader.fixed(bad_method);
            var out_buf: [512]u8 = undefined;
            var out_writer = Io.Writer.fixed(&out_buf);
            var http_srv = http.Server.init(&in_reader, &out_writer);
            var req = try http_srv.receiveHead();
            _ = try proxy.handleRequest(&req, .keep_alive);
            try std.testing.expect(std.mem.startsWith(u8, out_writer.buffered(), "HTTP/1.1 405 Method Not Allowed\r\n"));
        }

        // Tampered Slack signature -> 401
        {
            var cb_req_buf: [768]u8 = undefined;
            const cb_req = try std.fmt.bufPrint(
                &cb_req_buf,
                "POST /_koop/slack/interact HTTP/1.1\r\nHost: localhost\r\n" ++
                    "X-Slack-Request-Timestamp: {s}\r\n" ++
                    "X-Slack-Signature: v0=0000000000000000000000000000000000000000000000000000000000000000\r\n" ++
                    "Content-Length: {d}\r\n\r\n{s}",
                .{ ts_str, cb_body.len, cb_body },
            );
            var in_reader = Io.Reader.fixed(cb_req);
            var out_buf: [512]u8 = undefined;
            var out_writer = Io.Writer.fixed(&out_buf);
            var http_srv = http.Server.init(&in_reader, &out_writer);
            var req = try http_srv.receiveHead();
            const cb_disp = try proxy.handleRequest(&req, .keep_alive);
            try std.testing.expectEqual(ConnectionDisposition.keep_alive, cb_disp);
            try std.testing.expect(std.mem.startsWith(u8, out_writer.buffered(), "HTTP/1.1 401 Unauthorized\r\n"));
        }

        // Signed invalid Slack payload -> 400
        {
            const bad_form = "not_payload=1";
            var hmac = std.crypto.auth.hmac.sha2.HmacSha256.init("slack_test_secret");
            hmac.update("v0:");
            hmac.update(ts_str);
            hmac.update(":");
            hmac.update(bad_form);
            var mac: [std.crypto.auth.hmac.sha2.HmacSha256.mac_length]u8 = undefined;
            hmac.final(&mac);
            const sig_hex = std.fmt.bytesToHex(mac, .lower);

            var cb_req_buf: [512]u8 = undefined;
            const cb_req = try std.fmt.bufPrint(
                &cb_req_buf,
                "POST /_koop/slack/interact HTTP/1.1\r\nHost: localhost\r\n" ++
                    "X-Slack-Request-Timestamp: {s}\r\n" ++
                    "X-Slack-Signature: v0={s}\r\n" ++
                    "Content-Length: {d}\r\n\r\n{s}",
                .{ ts_str, &sig_hex, bad_form.len, bad_form },
            );
            var in_reader = Io.Reader.fixed(cb_req);
            var out_buf: [512]u8 = undefined;
            var out_writer = Io.Writer.fixed(&out_buf);
            var http_srv = http.Server.init(&in_reader, &out_writer);
            var req = try http_srv.receiveHead();
            _ = try proxy.handleRequest(&req, .keep_alive);
            try std.testing.expect(std.mem.startsWith(u8, out_writer.buffered(), "HTTP/1.1 400 Bad Request\r\n"));
            try std.testing.expect(std.mem.endsWith(u8, out_writer.buffered(), "{\"error\":\"invalid_slack_payload\"}\n"));
        }

        // Valid Slack HMAC-SHA256 signed block_actions payload -> 200 approved
        {
            var hmac = std.crypto.auth.hmac.sha2.HmacSha256.init("slack_test_secret");
            hmac.update("v0:");
            hmac.update(ts_str);
            hmac.update(":");
            hmac.update(cb_body);
            var mac: [std.crypto.auth.hmac.sha2.HmacSha256.mac_length]u8 = undefined;
            hmac.final(&mac);
            const sig_hex = std.fmt.bytesToHex(mac, .lower);

            var cb_req_buf: [768]u8 = undefined;
            const cb_req = try std.fmt.bufPrint(
                &cb_req_buf,
                "POST /_koop/slack/interact HTTP/1.1\r\nHost: localhost\r\n" ++
                    "X-Slack-Request-Timestamp: {s}\r\n" ++
                    "X-Slack-Signature: v0={s}\r\n" ++
                    "Content-Length: {d}\r\n\r\n{s}",
                .{ ts_str, &sig_hex, cb_body.len, cb_body },
            );
            var in_reader = Io.Reader.fixed(cb_req);
            var out_buf: [512]u8 = undefined;
            var out_writer = Io.Writer.fixed(&out_buf);
            var http_srv = http.Server.init(&in_reader, &out_writer);
            var req = try http_srv.receiveHead();
            const cb_disp = try proxy.handleRequest(&req, .keep_alive);
            try std.testing.expectEqual(ConnectionDisposition.keep_alive, cb_disp);
            try std.testing.expect(std.mem.startsWith(u8, out_writer.buffered(), "HTTP/1.1 200 OK\r\n"));
            try std.testing.expect(std.mem.endsWith(u8, out_writer.buffered(), "{\"status\":\"approved\",\"text\":\"Approved via koop\"}\n"));
        }

        try req_group.await(io);
        try std.testing.expect(!failed);
        try std.testing.expectEqual(ConnectionDisposition.keep_alive, resp_disp);
        const resp = resp_buf[0..resp_len];
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.findPosLinear(u8, resp, 0, "/sensitive/doc.json|AWS4-HMAC-SHA256 Credential=AKIA/") != null);
        try std.testing.expect(std.mem.findPosLinear(u8, resp, 0, "|" ++ payload ++ "|" ++ expected_hash) != null);
    }

    // 3. Denied by approver -> 403 {"error":"denied_by_approver"}, upstream not hit
    {
        hook.event.reset();
        const before_upstream = upstream_count.load(.monotonic);
        const raw_req =
            "POST /stripe/v1/refunds HTTP/1.1\r\n" ++
            "Host: localhost\r\n" ++
            "Content-Length: 14\r\n\r\n" ++
            "{\"amount\":999}";

        var resp_buf: [1024]u8 = undefined;
        var resp_len: usize = 0;
        var resp_disp: ConnectionDisposition = .close;
        var failed = false;

        var req_group: Io.Group = .init;
        defer req_group.await(io) catch {};
        try req_group.concurrent(io, WorkerRunner.run, .{
            &proxy,
            raw_req,
            &resp_buf,
            &resp_len,
            &resp_disp,
            &failed,
        });

        try hook.event.wait(io);

        var cb_req_buf: [256]u8 = undefined;
        const cb_req = try std.fmt.bufPrint(
            &cb_req_buf,
            "POST /_koop/approvals/{s}/deny HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer real_admin_token\r\n\r\n",
            .{hook.id},
        );
        var in_reader = Io.Reader.fixed(cb_req);
        var out_buf: [512]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        _ = try proxy.handleRequest(&req, .keep_alive);
        try std.testing.expect(std.mem.endsWith(u8, out_writer.buffered(), "{\"status\":\"denied\"}\n"));

        try req_group.await(io);
        try std.testing.expect(!failed);
        try std.testing.expectEqual(ConnectionDisposition.keep_alive, resp_disp);
        const resp = resp_buf[0..resp_len];
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 403 Forbidden\r\n"));
        try std.testing.expect(std.mem.findPosLinear(u8, resp, 0, "content-type: application/json\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, resp, "{\"error\":\"denied_by_approver\"}\n"));
        try std.testing.expectEqual(before_upstream, upstream_count.load(.monotonic));
    }

    // 4. Approval timeout -> 504 {"error":"approval_timed_out"}, map cleaned up
    {
        proxy.approval_timeout = .fromMilliseconds(40);
        const before_upstream = upstream_count.load(.monotonic);
        const raw_req =
            "POST /stripe/v1/refunds HTTP/1.1\r\n" ++
            "Host: localhost\r\n" ++
            "Content-Length: 13\r\n\r\n" ++
            "{\"amount\":42}";

        var in_reader = Io.Reader.fixed(raw_req);
        var out_buf: [1024]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        const disp = try proxy.handleRequest(&req, .keep_alive);
        try std.testing.expectEqual(ConnectionDisposition.keep_alive, disp);
        const resp = out_writer.buffered();
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 504 Gateway Timeout\r\n"));
        try std.testing.expect(std.mem.findPosLinear(u8, resp, 0, "content-type: application/json\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, resp, "{\"error\":\"approval_timed_out\"}\n"));
        try std.testing.expectEqual(before_upstream, upstream_count.load(.monotonic));
        try std.testing.expectEqual(@as(usize, 0), proxy.approval_store.pending.count());
    }

    try bg_group.await(io);
    try std.testing.expectEqual(@as(u32, 2), upstream_count.load(.monotonic));
    const slack_json = first_slack_buf[0..first_slack_len];
    try std.testing.expect(std.mem.findPosLinear(u8, slack_json, 0, "Koop Approval Required") != null);
    try std.testing.expect(std.mem.findPosLinear(u8, slack_json, 0, "/v1/refunds") != null);
    try std.testing.expect(std.mem.findPosLinear(u8, slack_json, 0, "ch_123") != null);
    try std.testing.expect(std.mem.findPosLinear(u8, slack_json, 0, "\"koop_approve\"") != null);
    try std.testing.expect(std.mem.findPosLinear(u8, slack_json, 0, "\"koop_deny\"") != null);
    try std.testing.expect(std.mem.findPosLinear(u8, slack_json, 0, "\"url\"") == null);
}

test "Proxy circuit breaker, JSONL audit log redaction, and gzip passthrough" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const audit_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/proxy_audit.jsonl", .{tmp.sub_path});
    defer gpa.free(audit_path);

    const listen_addr = try Io.net.IpAddress.parse("127.0.0.1", 0);
    var mock_upstream = try listen_addr.listen(io, .{ .mode = .stream, .reuse_address = true });
    defer mock_upstream.deinit(io);
    const mock_port = mock_upstream.socket.address.getPort();

    // Pre-compressed gzip frame for "hello-gzip\n"
    const gzip_sample = [_]u8{
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xd7,
        0x4d, 0xaf, 0xca, 0x2c, 0xe0, 0x02, 0x00, 0x52,
        0x36, 0x5e, 0x16, 0x0b, 0x00, 0x00, 0x00,
    };

    const MockUpstream = struct {
        fn run(s_io: Io, srv: *Io.net.Server, gz: []const u8) void {
            // Expect: 5 stripe POSTs + 2 stripe GETs + 1 stripe POST approve + 1 gz GET = 9 requests.
            for (0..9) |_| {
                const stream = srv.accept(s_io) catch return;
                defer stream.close(s_io);

                var in_buf: [4096]u8 = undefined;
                var out_buf: [4096]u8 = undefined;
                var r = stream.reader(s_io, &in_buf);
                var w = stream.writer(s_io, &out_buf);
                var http_srv = http.Server.init(&r.interface, &w.interface);

                var req = http_srv.receiveHead() catch return;
                var target_buf: [128]u8 = undefined;
                const tlen = @min(req.head.target.len, target_buf.len);
                @memcpy(target_buf[0..tlen], req.head.target[0..tlen]);

                if (req.head.content_length != null or req.head.transfer_encoding != .none) {
                    var tmp_buf: [256]u8 = undefined;
                    const br = req.readerExpectContinue(&tmp_buf) catch return;
                    _ = br.discardRemaining() catch return;
                }

                if (std.mem.startsWith(u8, target_buf[0..tlen], "/gzip")) {
                    req.respond(gz, .{
                        .keep_alive = false,
                        .extra_headers = &.{
                            .{ .name = "content-type", .value = "application/json" },
                            .{ .name = "content-encoding", .value = "gzip" },
                        },
                    }) catch return;
                } else {
                    req.respond("{\"ok\":true}\n", .{
                        .keep_alive = false,
                        .extra_headers = &.{
                            .{ .name = "content-type", .value = "application/json" },
                        },
                    }) catch return;
                }
            }
        }
    };

    var bg_group: Io.Group = .init;
    defer bg_group.await(io) catch {};
    try bg_group.concurrent(io, MockUpstream.run, .{ io, &mock_upstream, &gzip_sample });

    const cfg_json = try std.fmt.allocPrint(gpa,
        \\{{
        \\  "audit_log": "{s}",
        \\  "breaker": {{ "window_sec": 60, "max_duplicates": 5, "max_requests": 8 }},
        \\  "services": [
        \\    {{
        \\      "name": "stripe",
        \\      "upstream": "http://127.0.0.1:{d}",
        \\      "auth": {{
        \\        "type": "static_header",
        \\        "header": "Authorization",
        \\        "prefix": "Bearer ",
        \\        "secret_env": "REAL_STRIPE_KEY"
        \\      }},
        \\      "rules": [
        \\        {{ "method": "GET", "path": "/v1/*", "action": "allow" }},
        \\        {{ "method": "POST", "path": "/v1/refunds", "action": "approve" }},
        \\        {{ "method": "POST", "path": "/v1/*", "action": "allow" }},
        \\        {{ "method": "DELETE", "path": "/*", "action": "deny" }}
        \\      ]
        \\    }},
        \\    {{
        \\      "name": "gz",
        \\      "upstream": "http://127.0.0.1:{d}",
        \\      "auth": {{
        \\        "type": "static_header",
        \\        "header": "Authorization",
        \\        "secret_env": "REAL_STRIPE_KEY"
        \\      }},
        \\      "rules": [
        \\        {{ "method": "GET", "path": "/*", "action": "allow" }}
        \\      ]
        \\    }}
        \\  ]
        \\}}
    , .{ audit_path, mock_port, mock_port });
    defer gpa.free(cfg_json);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();
    try env_map.put("REAL_STRIPE_KEY", "sk_real_secret_never_log");
    try env_map.put("KOOP_ADMIN_TOKEN", "admin_secret_never_log");

    const environ: std.process.Environ = .{ .block = try env_map.createPosixBlock(gpa, .{}) };
    defer environ.block.deinit(gpa);

    const parsed_cfg = try dispatch_config.parseFromSlice(gpa, cfg_json);
    errdefer parsed_cfg.deinit();

    var proxy = try Proxy.initWithOptions(gpa, parsed_cfg, io, environ, .{ .audit_mode = .configured });
    defer proxy.deinit(gpa);
    proxy.approval_emit_stderr = false;

    const secret_body = "{\"card\":\"tok_secret_body_never_log\"}";

    // 1. 5 identical mutating POSTs succeed; 6th trips duplicate_mutating_request (429 + retry-after)
    for (0..5) |_| {
        var req_buf: [512]u8 = undefined;
        const raw_req = try std.fmt.bufPrint(
            &req_buf,
            "POST /stripe/v1/charges?api_key=secret_query_never_log HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer dummy_hdr_secret\r\nContent-Length: {d}\r\n\r\n{s}",
            .{ secret_body.len, secret_body },
        );
        var in_reader = Io.Reader.fixed(raw_req);
        var out_buf: [1024]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        const disp = try proxy.handleRequest(&req, .keep_alive);
        try std.testing.expectEqual(ConnectionDisposition.keep_alive, disp);
        try std.testing.expect(std.mem.startsWith(u8, out_writer.buffered(), "HTTP/1.1 200 OK\r\n"));
    }

    {
        var req_buf: [512]u8 = undefined;
        const raw_req = try std.fmt.bufPrint(
            &req_buf,
            "POST /stripe/v1/charges?api_key=secret_query_never_log HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n\r\n{s}",
            .{ secret_body.len, secret_body },
        );
        var in_reader = Io.Reader.fixed(raw_req);
        var out_buf: [1024]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        const disp = try proxy.handleRequest(&req, .keep_alive);
        try std.testing.expectEqual(ConnectionDisposition.keep_alive, disp);
        const written = out_writer.buffered();
        try std.testing.expect(std.mem.startsWith(u8, written, "HTTP/1.1 429 Too Many Requests\r\n"));
        try std.testing.expect(std.mem.findPosLinear(u8, written, 0, "retry-after: ") != null);
        try std.testing.expect(std.mem.endsWith(
            u8,
            written,
            "{\"error\":\"circuit_breaker_tripped\",\"reason\":\"duplicate_mutating_request\"}\n",
        ));
    }

    // 2. Identical GETs pass (exempt from duplicate cap), until max_requests=8 trips (5 POST + 1 approve + 2 GET = 8 -> next trips)
    for (0..2) |_| {
        const raw_req = "GET /stripe/v1/charges?api_key=secret_query_never_log HTTP/1.1\r\nHost: localhost\r\n\r\n";
        var in_reader = Io.Reader.fixed(raw_req);
        var out_buf: [1024]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        const disp = try proxy.handleRequest(&req, .keep_alive);
        try std.testing.expectEqual(ConnectionDisposition.keep_alive, disp);
        try std.testing.expect(std.mem.startsWith(u8, out_writer.buffered(), "HTTP/1.1 200 OK\r\n"));
    }

    // 3. Policy deny logged with JSON body
    {
        const raw_req = "DELETE /stripe/v1/charges HTTP/1.1\r\nHost: localhost\r\n\r\n";
        var in_reader = Io.Reader.fixed(raw_req);
        var out_buf: [1024]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        _ = try proxy.handleRequest(&req, .keep_alive);
        try std.testing.expect(std.mem.endsWith(u8, out_writer.buffered(), "{\"error\":\"blocked_by_koop_policy\"}\n"));
    }

    // 4. Approved refund uses the 8th slot in breaker (approve_ok), and 9th request trips rate_limit_exceeded
    {
        const ApprovalHook = struct {
            io: Io,
            event: Io.Event = .unset,
            id: [32]u8 = undefined,

            fn onCreated(raw_ctx: ?*anyopaque, id: []const u8) void {
                const self: *@This() = @ptrCast(@alignCast(raw_ctx.?));
                @memcpy(&self.id, id);
                self.event.set(self.io);
            }
        };
        var hook: ApprovalHook = .{ .io = io };
        proxy.on_approval_ctx = &hook;
        proxy.on_approval_created = ApprovalHook.onCreated;
        defer {
            proxy.on_approval_created = null;
            proxy.on_approval_ctx = null;
        }

        const Worker = struct {
            fn run(p: *Proxy, raw_req: []const u8, buf: []u8, len: *usize) void {
                var r = Io.Reader.fixed(raw_req);
                var w = Io.Writer.fixed(buf);
                var s = http.Server.init(&r, &w);
                var req = s.receiveHead() catch return;
                _ = p.handleRequest(&req, .keep_alive) catch return;
                len.* = w.buffered().len;
            }
        };
        const refund_req =
            "POST /stripe/v1/refunds HTTP/1.1\r\nHost: localhost\r\nContent-Length: 13\r\n\r\n{\"amt\":12345}";
        var r_buf: [1024]u8 = undefined;
        var r_len: usize = 0;
        var g: Io.Group = .init;
        defer g.await(io) catch {};
        try g.concurrent(io, Worker.run, .{ &proxy, refund_req, &r_buf, &r_len });

        try hook.event.wait(io);
        var cb_buf: [256]u8 = undefined;
        const cb_raw = try std.fmt.bufPrint(
            &cb_buf,
            "POST /_koop/approvals/{s}/approve HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer admin_secret_never_log\r\n\r\n",
            .{hook.id},
        );
        var cr = Io.Reader.fixed(cb_raw);
        var cw_buf: [512]u8 = undefined;
        var cw = Io.Writer.fixed(&cw_buf);
        var cs = http.Server.init(&cr, &cw);
        var creq = try cs.receiveHead();
        _ = try proxy.handleRequest(&creq, .keep_alive);
        try g.await(io);
        try std.testing.expect(std.mem.startsWith(u8, r_buf[0..r_len], "HTTP/1.1 200 OK\r\n"));

        // 9th active request exceeds max_requests=8 -> rate_limit_exceeded
        const rate_req = "GET /stripe/v1/customers HTTP/1.1\r\nHost: localhost\r\n\r\n";
        var rr = Io.Reader.fixed(rate_req);
        var rw_buf: [512]u8 = undefined;
        var rw = Io.Writer.fixed(&rw_buf);
        var rs = http.Server.init(&rr, &rw);
        var rreq = try rs.receiveHead();
        _ = try proxy.handleRequest(&rreq, .keep_alive);
        try std.testing.expect(std.mem.startsWith(u8, rw.buffered(), "HTTP/1.1 429 Too Many Requests\r\n"));
        try std.testing.expect(std.mem.endsWith(
            u8,
            rw.buffered(),
            "{\"error\":\"circuit_breaker_tripped\",\"reason\":\"rate_limit_exceeded\"}\n",
        ));
    }

    // 5. Gzip Content-Encoding passthrough preserves raw compressed bytes without decompressing
    {
        const raw_req = "GET /gz/gzip HTTP/1.1\r\nHost: localhost\r\n\r\n";
        var in_reader = Io.Reader.fixed(raw_req);
        var out_buf: [1024]u8 = undefined;
        var out_writer = Io.Writer.fixed(&out_buf);
        var http_srv = http.Server.init(&in_reader, &out_writer);
        var req = try http_srv.receiveHead();
        const disp = try proxy.handleRequest(&req, .keep_alive);
        try std.testing.expectEqual(ConnectionDisposition.keep_alive, disp);
        const written = out_writer.buffered();
        try std.testing.expect(std.mem.startsWith(u8, written, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.findPosLinear(u8, written, 0, "content-encoding: gzip\r\n") != null);
        const body_start = std.mem.findPosLinear(u8, written, 0, "\r\n\r\n").? + 4;
        try std.testing.expectEqualSlices(u8, &gzip_sample, written[body_start..]);
    }

    try bg_group.await(io);
    proxy.audit_logger.flush(io);

    // 6. Verify JSONL audit log contents and strict secret/query/body redaction
    const log_bytes = try Io.Dir.cwd().readFileAlloc(io, audit_path, gpa, .limited(64 * 1024));
    defer gpa.free(log_bytes);

    try std.testing.expect(std.mem.findPosLinear(u8, log_bytes, 0, "sk_real_secret_never_log") == null);
    try std.testing.expect(std.mem.findPosLinear(u8, log_bytes, 0, "admin_secret_never_log") == null);
    try std.testing.expect(std.mem.findPosLinear(u8, log_bytes, 0, "dummy_hdr_secret") == null);
    try std.testing.expect(std.mem.findPosLinear(u8, log_bytes, 0, "secret_query_never_log") == null);
    try std.testing.expect(std.mem.findPosLinear(u8, log_bytes, 0, "tok_secret_body_never_log") == null);
    try std.testing.expect(std.mem.findPosLinear(u8, log_bytes, 0, "amt") == null);

    var saw_allow = false;
    var saw_breaker = false;
    var saw_deny = false;
    var saw_approve_ok = false;
    var lines_parsed: usize = 0;

    var line_it = std.mem.tokenizeScalar(u8, log_bytes, '\n');
    while (line_it.next()) |line| {
        const parsed_line = try std.json.parseFromSlice(audit.AuditRecord, gpa, line, .{});
        defer parsed_line.deinit();
        lines_parsed += 1;

        if (std.mem.eql(u8, parsed_line.value.outcome, "allow")) saw_allow = true;
        if (std.mem.eql(u8, parsed_line.value.outcome, "breaker_tripped")) saw_breaker = true;
        if (std.mem.eql(u8, parsed_line.value.outcome, "deny")) saw_deny = true;
        if (std.mem.eql(u8, parsed_line.value.outcome, "approve_ok")) saw_approve_ok = true;
    }

    try std.testing.expect(saw_allow);
    try std.testing.expect(saw_breaker);
    try std.testing.expect(saw_deny);
    try std.testing.expect(saw_approve_ok);
    // 5 POST allow + 1 dup breaker + 2 GET allow + 1 DELETE deny + 1 approve cb + 1 approve_ok + 1 rate breaker + 1 gz allow = 13
    try std.testing.expectEqual(@as(usize, 13), lines_parsed);
}

const std = @import("std");
const Io = std.Io;
const http = std.http;

const dispatch_auth = @import("auth.zig");
const sigv4 = @import("../sigv4.zig");

const max_headers = 64;
const max_uri_bytes = 4096;
const max_prebuf_header_bytes: usize = 65535;
const transfer_buffer_size = 8192;
pub const max_buffered_body_bytes: usize = 10 * 1024 * 1024;

pub const ConnectionDisposition = enum {
    keep_alive,
    close,

    pub fn fromBool(keep_alive: bool) ConnectionDisposition {
        return if (keep_alive) .keep_alive else .close;
    }

    pub fn keepAlive(self: ConnectionDisposition) bool {
        return self == .keep_alive;
    }
};

pub const RouteTarget = struct {
    service: *dispatch_auth.ResolvedService,
    upstream_path: []const u8,
    query: []const u8,
};

pub const ForwardResult = struct {
    disposition: ConnectionDisposition,
    status: http.Status,
    body_bytes: u64,
    upstream_error: bool = false,
};

pub fn rejectDisposition(
    request: *const http.Server.Request,
    requested: ConnectionDisposition,
) ConnectionDisposition {
    return if (RequestBody.fromHead(request.head) != .none) .close else requested;
}

pub fn respondJsonWithHeaders(
    request: *http.Server.Request,
    status: http.Status,
    body: []const u8,
    disposition: ConnectionDisposition,
    extra_headers: []const http.Header,
) !void {
    var hdrs: [max_headers]http.Header = undefined;
    if (2 + extra_headers.len > hdrs.len) return error.TooManyHeaders;
    hdrs[0] = .{ .name = "content-type", .value = "application/json" };
    hdrs[1] = .{ .name = "server", .value = "koop" };
    for (extra_headers, 0..) |h, idx| {
        hdrs[2 + idx] = h;
    }

    return request.respond(body, .{
        .status = status,
        .keep_alive = disposition.keepAlive(),
        .extra_headers = hdrs[0 .. 2 + extra_headers.len],
    });
}

pub fn respondJson(
    request: *http.Server.Request,
    status: http.Status,
    body: []const u8,
    disposition: ConnectionDisposition,
) !void {
    return respondJsonWithHeaders(request, status, body, disposition, &.{});
}

/// Sends a JSON rejection before body reading begins, forcing `.close` if a body
/// was declared and suppressing `100 Continue`.
pub fn respondJsonRejectionWithHeaders(
    request: *http.Server.Request,
    status: http.Status,
    body: []const u8,
    requested: ConnectionDisposition,
    extra_headers: []const http.Header,
) !ConnectionDisposition {
    const disp = rejectDisposition(request, requested);
    request.head.expect = null;
    try respondJsonWithHeaders(request, status, body, disp, extra_headers);
    return disp;
}

pub fn respondJsonRejection(
    request: *http.Server.Request,
    status: http.Status,
    body: []const u8,
    requested: ConnectionDisposition,
) !ConnectionDisposition {
    return respondJsonRejectionWithHeaders(request, status, body, requested, &.{});
}

pub const respondRejection = respondJsonRejection;

pub const PrebufferedRequest = struct {
    const Span = struct {
        start: u16 = 0,
        len: u16 = 0,
    };

    const HeaderSpan = struct {
        name: Span,
        value: Span,
    };

    method: http.Method,
    text_buf: []u8 = &.{},
    text_used: usize = 0,
    upstream_path_span: Span = .{},
    query_span: Span = .{},
    headers: [max_headers]HeaderSpan = undefined,
    header_count: usize = 0,
    body: ?[]u8 = null,

    fn appendText(self: *PrebufferedRequest, src: []const u8) Span {
        const start: u16 = @intCast(self.text_used);
        const len: u16 = @intCast(src.len);
        @memcpy(self.text_buf[self.text_used..][0..src.len], src);
        self.text_used += src.len;
        return .{ .start = start, .len = len };
    }

    pub fn upstreamPath(self: *const PrebufferedRequest) []const u8 {
        return self.text_buf[self.upstream_path_span.start..][0..self.upstream_path_span.len];
    }

    pub fn query(self: *const PrebufferedRequest) []const u8 {
        return self.text_buf[self.query_span.start..][0..self.query_span.len];
    }

    pub fn headerAt(self: *const PrebufferedRequest, idx: usize) http.Header {
        const h = self.headers[idx];
        return .{
            .name = self.text_buf[h.name.start..][0..h.name.len],
            .value = self.text_buf[h.value.start..][0..h.value.len],
        };
    }

    pub fn bodySlice(self: *const PrebufferedRequest) ?[]const u8 {
        return self.body;
    }

    pub fn deinit(self: *PrebufferedRequest, allocator: std.mem.Allocator) void {
        if (self.body) |b| {
            std.crypto.secureZero(u8, b);
            allocator.free(b);
            self.body = null;
        }
        if (self.text_buf.len > 0) {
            std.crypto.secureZero(u8, self.text_buf);
            allocator.free(self.text_buf);
            self.text_buf = &.{};
        }
    }
};

pub const CaptureResult = union(enum) {
    ok: PrebufferedRequest,
    rejected: ConnectionDisposition,
};

/// Snapshots request method, routed path/query, non-hop-by-hop headers, and any
/// bounded request body BEFORE calling `readerExpectContinue` (which invalidates
/// `request.head_buffer` string slices). Allocates header/path storage on `allocator`
/// to keep worker thread stack footprint tiny on static musl targets.
pub fn captureRequest(
    allocator: std.mem.Allocator,
    request: *http.Server.Request,
    route: RouteTarget,
    requested: ConnectionDisposition,
) !CaptureResult {
    const req_body = RequestBody.fromHead(request.head);
    if (req_body == .content_length and req_body.content_length > max_buffered_body_bytes) {
        return .{ .rejected = try respondJsonRejection(
            request,
            .payload_too_large,
            "{\"error\":\"payload_too_large\"}\n",
            requested,
        ) };
    }

    var total_text_bytes: usize = route.upstream_path.len + route.query.len;
    var count: usize = 0;
    var count_it = request.iterateHeaders();
    while (count_it.next()) |header| {
        if (isHopByHopHeader(header.name)) continue;
        if (count >= max_headers) return error.TooManyHeaders;
        total_text_bytes += header.name.len + header.value.len;
        if (total_text_bytes > max_prebuf_header_bytes) return error.TooManyHeaders;
        count += 1;
    }

    var out: PrebufferedRequest = .{
        .method = request.head.method,
        .text_buf = if (total_text_bytes > 0) try allocator.alloc(u8, total_text_bytes) else &.{},
    };
    errdefer out.deinit(allocator);

    out.upstream_path_span = out.appendText(route.upstream_path);
    out.query_span = out.appendText(route.query);

    var it = request.iterateHeaders();
    while (it.next()) |header| {
        if (isHopByHopHeader(header.name)) continue;
        out.headers[out.header_count] = .{
            .name = out.appendText(header.name),
            .value = out.appendText(header.value),
        };
        out.header_count += 1;
    }

    if (req_body != .none) {
        var req_body_buf: [transfer_buffer_size]u8 = undefined;
        const req_reader = try request.readerExpectContinue(&req_body_buf);
        out.body = req_reader.allocRemaining(
            allocator,
            .limited(max_buffered_body_bytes),
        ) catch |err| switch (err) {
            error.StreamTooLong => {
                out.deinit(allocator);
                request.head.expect = null;
                try respondJson(request, .payload_too_large, "{\"error\":\"payload_too_large\"}\n", .close);
                return .{ .rejected = .close };
            },
            else => return err,
        };
    }

    return .{ .ok = out };
}

const RequestBody = union(enum) {
    none,
    content_length: u64,
    chunked,

    fn fromHead(head: http.Server.Request.Head) RequestBody {
        if (head.content_length) |len| return .{ .content_length = len };
        return switch (head.transfer_encoding) {
            .chunked => .chunked,
            .none => .none,
        };
    }
};

const ResponseBodyFraming = union(enum) {
    elided,
    content_length: u64,
    chunked,

    fn fromResponse(req_method: http.Method, resp_head: http.Client.Response.Head) ResponseBodyFraming {
        const status = resp_head.status;
        if (status == .no_content or status == .not_modified or status.class() == .informational) {
            return .elided;
        }
        if (resp_head.content_length) |len| {
            return .{ .content_length = len };
        }
        if (!req_method.responseHasBody()) {
            return .elided;
        }
        return .chunked;
    }
};

fn respondForwardFailure(
    request: *http.Server.Request,
    status: http.Status,
    body: []const u8,
    requested: ConnectionDisposition,
    body_drained: bool,
    body_bytes: u64,
) !ForwardResult {
    const disp = if (body_drained) blk: {
        request.head.expect = null;
        try respondJson(request, status, body, requested);
        break :blk requested;
    } else try respondJsonRejection(request, status, body, requested);

    return .{
        .disposition = disp,
        .status = status,
        .body_bytes = body_bytes,
        .upstream_error = true,
    };
}

/// Rewrites the URI to `<service.upstream_base><upstream_path><query>`, strips
/// hop-by-hop and incoming credential headers, injects resolved credentials,
/// forwards over HTTP/HTTPS via `http_client`, and returns `ForwardResult`.
pub fn forward(
    http_client: *http.Client,
    request: *http.Server.Request,
    route: RouteTarget,
    requested: ConnectionDisposition,
    prebuffered: ?*PrebufferedRequest,
) !ForwardResult {
    const prebuf_bytes: u64 = if (prebuffered) |pb|
        if (pb.body) |b| b.len else 0
    else
        0;

    var auth_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &auth_buf);

    const auth_action = route.service.auth.resolveAction(http_client, &auth_buf) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.TokenRefreshFailed, error.StatePersistFailed, error.AuthBufferTooSmall => {
            return respondForwardFailure(
                request,
                .bad_gateway,
                "{\"error\":\"upstream_auth_refresh_failed\"}\n",
                requested,
                prebuffered != null,
                prebuf_bytes,
            );
        },
    };
    const cred = switch (auth_action) {
        .inject => |c| c,
        .aws_sigv4 => |aws| return forwardAwsSigV4(http_client, request, route, aws, requested, prebuffered),
    };

    const method = if (prebuffered) |pb| pb.method else request.head.method;
    const upstream_path = if (prebuffered) |pb| pb.upstreamPath() else route.upstream_path;
    const query = if (prebuffered) |pb| pb.query() else route.query;
    const req_body: RequestBody = if (prebuffered != null) .none else RequestBody.fromHead(request.head);

    var uri_buf: [max_uri_bytes]u8 = undefined;
    const uri = try buildUpstreamUri(&uri_buf, route.service.upstream_base, upstream_path, query);

    var req_headers_buf: [max_headers]http.Header = undefined;
    var req_header_count: usize = 0;

    if (prebuffered) |pb| {
        for (0..pb.header_count) |idx| {
            const header = pb.headerAt(idx);
            if (isHopByHopHeader(header.name)) continue;
            if (std.ascii.eqlIgnoreCase(header.name, "host")) continue;
            if (std.ascii.eqlIgnoreCase(header.name, "content-length")) continue;
            if (std.ascii.eqlIgnoreCase(header.name, cred.headerName())) continue;
            if (req_header_count >= req_headers_buf.len) return error.TooManyHeaders;
            req_headers_buf[req_header_count] = header;
            req_header_count += 1;
        }
    } else {
        var it = request.iterateHeaders();
        while (it.next()) |header| {
            if (isHopByHopHeader(header.name)) continue;
            if (std.ascii.eqlIgnoreCase(header.name, "host")) continue;
            if (std.ascii.eqlIgnoreCase(header.name, "content-length")) continue;
            if (std.ascii.eqlIgnoreCase(header.name, cred.headerName())) continue;
            if (req_header_count >= req_headers_buf.len) return error.TooManyHeaders;
            req_headers_buf[req_header_count] = .{ .name = header.name, .value = header.value };
            req_header_count += 1;
        }
    }

    var client_headers: http.Client.Request.Headers = .{
        .authorization = .omit,
        .user_agent = .omit,
        .accept_encoding = .omit,
    };

    switch (cred) {
        .authorization => |v| client_headers.authorization = .{ .override = v },
        .custom => |h| {
            if (req_header_count >= req_headers_buf.len) return error.TooManyHeaders;
            req_headers_buf[req_header_count] = h;
            req_header_count += 1;
        },
    }

    // Phase 1 (uncommitted client response): open upstream request, forward body, receive head.
    var upstream_req = http_client.request(method, uri, .{
        .redirect_behavior = .unhandled,
        .headers = client_headers,
        .extra_headers = req_headers_buf[0..req_header_count],
    }) catch {
        return respondForwardFailure(
            request,
            .bad_gateway,
            "{\"error\":\"bad_gateway\"}\n",
            requested,
            prebuffered != null,
            prebuf_bytes,
        );
    };
    defer upstream_req.deinit();

    var sent_bytes: u64 = prebuf_bytes;
    if (prebuffered) |pb| {
        const send_res = if (pb.body) |body_bytes|
            upstream_req.sendBodyComplete(body_bytes)
        else
            upstream_req.sendBodiless();
        send_res catch {
            return respondForwardFailure(
                request,
                .bad_gateway,
                "{\"error\":\"bad_gateway\"}\n",
                requested,
                true,
                sent_bytes,
            );
        };
    } else {
        switch (try sendRequestBody(request, &upstream_req, req_body, requested)) {
            .sent => |n| sent_bytes = n,
            .err_response => |err_disp| {
                return .{
                    .disposition = err_disp,
                    .status = .bad_gateway,
                    .body_bytes = sent_bytes,
                    .upstream_error = true,
                };
            },
        }
    }

    var redirect_buf: [transfer_buffer_size]u8 = undefined;
    var upstream_resp = upstream_req.receiveHead(&redirect_buf) catch {
        const err_disp: ConnectionDisposition = if (prebuffered != null or req_body == .none) requested else .close;
        request.head.expect = null;
        try respondJson(request, .bad_gateway, "{\"error\":\"bad_gateway\"}\n", err_disp);
        return .{
            .disposition = err_disp,
            .status = .bad_gateway,
            .body_bytes = sent_bytes,
            .upstream_error = true,
        };
    };

    // Phase 2 (committed client response): write status/headers and stream body.
    try streamResponseToClient(request, method, &upstream_resp, requested);
    return .{
        .disposition = requested,
        .status = upstream_resp.head.status,
        .body_bytes = sent_bytes,
        .upstream_error = false,
    };
}

fn forwardAwsSigV4(
    http_client: *http.Client,
    request: *http.Server.Request,
    route: RouteTarget,
    aws: dispatch_auth.ResolvedAuth.AwsSigV4,
    requested: ConnectionDisposition,
    prebuffered: ?*PrebufferedRequest,
) !ForwardResult {
    var local_prebuf: ?PrebufferedRequest = null;
    defer if (local_prebuf) |*lp| lp.deinit(http_client.allocator);

    const pb: *PrebufferedRequest = prebuffered orelse switch (try captureRequest(
        http_client.allocator,
        request,
        route,
        requested,
    )) {
        .ok => |captured| blk: {
            local_prebuf = captured;
            break :blk &local_prebuf.?;
        },
        .rejected => |rej_disp| {
            return .{
                .disposition = rej_disp,
                .status = .payload_too_large,
                .body_bytes = 0,
                .upstream_error = true,
            };
        },
    };

    const method = pb.method;
    const upstream_path = pb.upstreamPath();
    const query = pb.query();

    var uri_buf: [max_uri_bytes]u8 = undefined;
    const uri = try buildUpstreamUri(&uri_buf, route.service.upstream_base, upstream_path, query);

    var host_buf: [512]u8 = undefined;
    const host_str = try formatUpstreamHost(&host_buf, uri);
    const raw_query = if (query.len > 0 and query[0] == '?') query[1..] else query;

    var req_headers_buf: [max_headers]http.Header = undefined;
    var req_header_count: usize = 0;

    var sign_headers_buf: [max_headers]http.Header = undefined;
    var sign_header_count: usize = 0;

    for (0..pb.header_count) |idx| {
        const header = pb.headerAt(idx);
        if (isHopByHopHeader(header.name)) continue;
        if (isStrippedSigV4Header(header.name)) continue;
        // Reserve 2 slots for x-amz-date and x-amz-content-sha256.
        if (req_header_count + 2 >= req_headers_buf.len) return error.TooManyHeaders;

        req_headers_buf[req_header_count] = header;
        req_header_count += 1;

        if (shouldSignHeader(header.name)) {
            sign_headers_buf[sign_header_count] = header;
            sign_header_count += 1;
        }
    }

    var sent_bytes: u64 = 0;
    var payload_hash_buf: [64]u8 = undefined;
    const payload_hash: []const u8 = if (pb.body) |body_bytes| blk: {
        sent_bytes = body_bytes.len;
        payload_hash_buf = sigv4.hashPayloadHex(body_bytes);
        break :blk &payload_hash_buf;
    } else sigv4.empty_payload_hash;

    const sigv4_err_disp: ConnectionDisposition = if (prebuffered != null or pb.body == null) requested else .close;
    const raw_epoch = Io.Clock.real.now(http_client.io).toSeconds();
    const signed = sigv4.sign(http_client.allocator, .{
        .method = method,
        .path = upstream_path,
        .raw_query = raw_query,
        .host = host_str,
        .extra_headers = sign_headers_buf[0..sign_header_count],
        .payload_hash = payload_hash,
        .epoch_secs = @intCast(@max(0, raw_epoch)),
        .creds = .{
            .access_key = aws.access_key,
            .secret_key = aws.secret_key,
            .region = aws.region,
            .service = aws.service,
        },
    }) catch {
        request.head.expect = null;
        try respondJson(request, .bad_gateway, "{\"error\":\"bad_gateway\"}\n", sigv4_err_disp);
        return .{
            .disposition = sigv4_err_disp,
            .status = .bad_gateway,
            .body_bytes = sent_bytes,
            .upstream_error = true,
        };
    };

    req_headers_buf[req_header_count] = .{ .name = "x-amz-date", .value = signed.amzDate() };
    req_header_count += 1;
    req_headers_buf[req_header_count] = .{ .name = "x-amz-content-sha256", .value = payload_hash };
    req_header_count += 1;

    const client_headers: http.Client.Request.Headers = .{
        .host = .{ .override = host_str },
        .authorization = .{ .override = signed.authorization() },
        .user_agent = .omit,
        .accept_encoding = .omit,
    };

    // Phase 1 (uncommitted client response): open upstream request, send signed payload, receive head.
    var upstream_req = http_client.request(method, uri, .{
        .redirect_behavior = .unhandled,
        .headers = client_headers,
        .extra_headers = req_headers_buf[0..req_header_count],
    }) catch {
        request.head.expect = null;
        try respondJson(request, .bad_gateway, "{\"error\":\"bad_gateway\"}\n", sigv4_err_disp);
        return .{
            .disposition = sigv4_err_disp,
            .status = .bad_gateway,
            .body_bytes = sent_bytes,
            .upstream_error = true,
        };
    };
    defer upstream_req.deinit();

    const send_res = if (pb.body) |body_bytes|
        upstream_req.sendBodyComplete(body_bytes)
    else
        upstream_req.sendBodiless();
    send_res catch {
        request.head.expect = null;
        try respondJson(request, .bad_gateway, "{\"error\":\"bad_gateway\"}\n", sigv4_err_disp);
        return .{
            .disposition = sigv4_err_disp,
            .status = .bad_gateway,
            .body_bytes = sent_bytes,
            .upstream_error = true,
        };
    };

    var redirect_buf: [transfer_buffer_size]u8 = undefined;
    var upstream_resp = upstream_req.receiveHead(&redirect_buf) catch {
        request.head.expect = null;
        try respondJson(request, .bad_gateway, "{\"error\":\"bad_gateway\"}\n", sigv4_err_disp);
        return .{
            .disposition = sigv4_err_disp,
            .status = .bad_gateway,
            .body_bytes = sent_bytes,
            .upstream_error = true,
        };
    };

    // Phase 2 (committed client response): write status/headers and stream body.
    try streamResponseToClient(request, method, &upstream_resp, requested);
    return .{
        .disposition = requested,
        .status = upstream_resp.head.status,
        .body_bytes = sent_bytes,
        .upstream_error = false,
    };
}

const SendBodyResult = union(enum) {
    sent: u64,
    err_response: ConnectionDisposition,
};

/// Sends upstream request headers and any request body while the client response
/// is still uncommitted.
fn sendRequestBody(
    request: *http.Server.Request,
    upstream_req: *http.Client.Request,
    req_body: RequestBody,
    requested: ConnectionDisposition,
) !SendBodyResult {
    switch (req_body) {
        .none => {
            upstream_req.sendBodiless() catch {
                return .{ .err_response = try respondJsonRejection(
                    request,
                    .bad_gateway,
                    "{\"error\":\"bad_gateway\"}\n",
                    requested,
                ) };
            };
            return .{ .sent = 0 };
        },
        .content_length => |len| upstream_req.transfer_encoding = .{ .content_length = len },
        .chunked => upstream_req.transfer_encoding = .chunked,
    }

    var upstream_body_buf: [transfer_buffer_size]u8 = undefined;
    var upstream_bw = upstream_req.sendBody(&upstream_body_buf) catch {
        return .{ .err_response = try respondJsonRejection(
            request,
            .bad_gateway,
            "{\"error\":\"bad_gateway\"}\n",
            requested,
        ) };
    };

    var req_body_buf: [transfer_buffer_size]u8 = undefined;
    const req_reader = try request.readerExpectContinue(&req_body_buf);

    // Once client body reading begins, unread bytes on failure leave the stream desynced.
    const sent = req_reader.streamRemaining(&upstream_bw.writer) catch {
        request.head.expect = null;
        try respondJson(request, .bad_gateway, "{\"error\":\"bad_gateway\"}\n", .close);
        return .{ .err_response = .close };
    };
    upstream_bw.end() catch {
        request.head.expect = null;
        try respondJson(request, .bad_gateway, "{\"error\":\"bad_gateway\"}\n", .close);
        return .{ .err_response = .close };
    };
    upstream_req.connection.?.flush() catch {
        request.head.expect = null;
        try respondJson(request, .bad_gateway, "{\"error\":\"bad_gateway\"}\n", .close);
        return .{ .err_response = .close };
    };

    return .{ .sent = sent };
}

fn streamResponseToClient(
    request: *http.Server.Request,
    method: http.Method,
    upstream_resp: *http.Client.Response,
    disposition: ConnectionDisposition,
) !void {
    var resp_headers_buf: [max_headers]http.Header = undefined;
    var resp_header_count: usize = 0;
    var resp_it = upstream_resp.head.iterateHeaders();
    while (resp_it.next()) |header| {
        if (isHopByHopHeader(header.name)) continue;
        if (std.ascii.eqlIgnoreCase(header.name, "content-length")) continue;
        if (resp_header_count >= resp_headers_buf.len) break;
        resp_headers_buf[resp_header_count] = .{ .name = header.name, .value = header.value };
        resp_header_count += 1;
    }

    const framing = ResponseBodyFraming.fromResponse(method, upstream_resp.head);

    var client_body_buf: [transfer_buffer_size]u8 = undefined;
    var client_bw = try request.respondStreaming(&client_body_buf, .{
        .content_length = switch (framing) {
            .content_length => |len| len,
            .elided, .chunked => null,
        },
        .respond_options = .{
            .status = upstream_resp.head.status,
            .reason = upstream_resp.head.reason,
            .keep_alive = disposition.keepAlive(),
            .transfer_encoding = if (framing == .elided) .none else null,
            .extra_headers = resp_headers_buf[0..resp_header_count],
        },
    });

    if (framing != .elided and method.responseHasBody()) {
        var resp_transfer_buf: [transfer_buffer_size]u8 = undefined;
        const resp_reader = upstream_resp.reader(&resp_transfer_buf);
        _ = try resp_reader.streamRemaining(&client_bw.writer);
    }
    try client_bw.end();
}

pub fn buildUpstreamUri(
    buf: []u8,
    upstream_base: []const u8,
    upstream_path: []const u8,
    query: []const u8,
) !std.Uri {
    const trimmed_base = std.mem.trimEnd(u8, upstream_base, "/");
    const uri_str = try std.fmt.bufPrint(buf, "{s}{s}{s}", .{
        trimmed_base,
        upstream_path,
        query,
    });
    return std.Uri.parse(uri_str);
}

fn formatUpstreamHost(buf: []u8, uri: std.Uri) ![]const u8 {
    if (uri.host == null) return error.UriMissingHost;
    const include_port = if (uri.port) |port| blk: {
        const default_port: u16 = if (std.ascii.eqlIgnoreCase(uri.scheme, "https")) 443 else 80;
        break :blk port != default_port;
    } else false;

    var w = Io.Writer.fixed(buf);
    try uri.writeToStream(&w, .{ .authority = true, .port = include_port });
    return w.buffered();
}

fn isStrippedSigV4Header(name: []const u8) bool {
    const stripped = [_][]const u8{
        "host",
        "content-length",
        "authorization",
        "x-amz-date",
        "x-amz-content-sha256",
        "x-amz-security-token",
    };
    for (stripped) |h| {
        if (std.ascii.eqlIgnoreCase(name, h)) return true;
    }
    return false;
}

fn shouldSignHeader(name: []const u8) bool {
    return std.ascii.startsWithIgnoreCase(name, "x-amz-") or
        std.ascii.eqlIgnoreCase(name, "content-type") or
        std.ascii.eqlIgnoreCase(name, "range");
}

fn isHopByHopHeader(name: []const u8) bool {
    const hop_by_hop = [_][]const u8{
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    };
    for (hop_by_hop) |h| {
        if (std.ascii.eqlIgnoreCase(name, h)) return true;
    }
    return false;
}

test "buildUpstreamUri joins base, path, and query cleanly" {
    var buf: [512]u8 = undefined;
    const uri = try buildUpstreamUri(&buf, "https://api.stripe.com/", "/v1/charges", "?limit=10");
    try std.testing.expectEqualStrings("https", uri.scheme);
    try std.testing.expectEqualStrings("api.stripe.com", uri.host.?.percent_encoded);
    try std.testing.expectEqualStrings("/v1/charges", uri.path.percent_encoded);
    try std.testing.expectEqualStrings("limit=10", uri.query.?.percent_encoded);
}

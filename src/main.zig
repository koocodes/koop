const builtin = @import("builtin");
const std = @import("std");
const Io = std.Io;
const http = std.http;
const posix = std.posix;

const build_options = @import("build_options");
const koop = @import("koop");
const audit = koop.audit;
const dispatch_auth = koop.dispatch.auth;
const dispatch_config = koop.dispatch.config;
const dispatch_policy = koop.dispatch.policy;
const dispatch_proxy = koop.dispatch.proxy;
const Proxy = dispatch_proxy.Proxy;
const ConnectionDisposition = dispatch_proxy.ConnectionDisposition;

const http_buffer_size = 8192;

pub const Command = enum {
    serve,
    check,
    version,
};

pub const ServerConfig = struct {
    host: []const u8 = "127.0.0.1",
    port: u16 = 8080,
    worker_count: usize = 64,
    queue_capacity: usize = 1024,
    max_requests_per_connection: usize = 100,
    read_timeout_sec: u32 = 30,
    write_timeout_sec: u32 = 30,
};

pub const CliError = std.fmt.ParseIntError || error{
    MissingFlagValue,
    UnknownFlag,
    UnexpectedArgument,
    ConflictingFlags,
};

pub const CliOptions = struct {
    command: Command = .serve,
    config_source: dispatch_config.ConfigSource = .default_home,
    host_override: ?[]const u8 = null,
    port_override: ?u16 = null,
    worker_count_override: ?usize = null,
    queue_capacity_override: ?usize = null,
};

pub fn parseCli(args: []const []const u8) CliError!CliOptions {
    var opts: CliOptions = .{};

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--version") or std.mem.eql(u8, arg, "-V")) {
            if (opts.command == .check) return error.ConflictingFlags;
            opts.command = .version;
        } else if (std.mem.eql(u8, arg, "--check")) {
            if (opts.command == .version) return error.ConflictingFlags;
            opts.command = .check;
        } else if (std.mem.eql(u8, arg, "--config") or std.mem.eql(u8, arg, "-c")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            if (opts.config_source != .default_home) return error.UnexpectedArgument;
            i += 1;
            opts.config_source = .{ .path = args[i] };
        } else if (std.mem.eql(u8, arg, "--host")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            i += 1;
            opts.host_override = args[i];
        } else if (std.mem.eql(u8, arg, "--port")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            i += 1;
            opts.port_override = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--workers")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            i += 1;
            opts.worker_count_override = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--queue-cap")) {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            i += 1;
            opts.queue_capacity_override = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.startsWith(u8, arg, "-")) {
            return error.UnknownFlag;
        } else {
            if (opts.config_source != .default_home) return error.UnexpectedArgument;
            opts.config_source = .{ .path = arg };
        }
    }

    return opts;
}

const WorkerSlot = struct {
    in_buf: [http_buffer_size]u8 = undefined,
    out_buf: [http_buffer_size]u8 = undefined,
};

pub const Server = struct {
    pub const State = enum { idle, running };

    config: ServerConfig,
    proxy: Proxy,
    slots: []WorkerSlot,
    queue_buf: []Io.net.Stream,
    state: State = .idle,

    pub fn init(
        allocator: std.mem.Allocator,
        config: ServerConfig,
        proxy: Proxy,
    ) !Server {
        if (config.worker_count == 0 or config.queue_capacity == 0) {
            return error.InvalidServerConfig;
        }

        const slots = try allocator.alloc(WorkerSlot, config.worker_count);
        errdefer allocator.free(slots);

        const queue_buf = try allocator.alloc(Io.net.Stream, config.queue_capacity);
        errdefer allocator.free(queue_buf);

        return .{
            .config = config,
            .proxy = proxy,
            .slots = slots,
            .queue_buf = queue_buf,
        };
    }

    pub fn deinit(self: *Server, allocator: std.mem.Allocator) void {
        allocator.free(self.queue_buf);
        allocator.free(self.slots);
        self.proxy.deinit(allocator);
    }
};

/// Parses CLI options, loads `koop.json` (via `ConfigSource`), resolves secrets,
/// and allocates all `Proxy` and `Server` resources at startup.
pub fn init(proc_init: std.process.Init) !Server {
    const arena: std.mem.Allocator = proc_init.arena.allocator();
    const args = try proc_init.minimal.args.toSlice(arena);
    const cli = try parseCli(args);
    return initFromCli(proc_init, cli);
}

fn initFromCli(proc_init: std.process.Init, cli: CliOptions) !Server {
    const gpa = proc_init.gpa;
    var proxy = try Proxy.initFromSource(gpa, proc_init.io, proc_init.minimal.environ, cli.config_source);
    errdefer proxy.deinit(gpa);

    const dispatch_cfg = proxy.config();
    var config: ServerConfig = .{
        .host = dispatch_cfg.listen_host,
        .port = dispatch_cfg.listen_port,
    };
    if (cli.host_override) |h| config.host = h;
    if (cli.port_override) |p| config.port = p;
    if (cli.host_override != null or cli.port_override != null) {
        try proxy.overrideListenAddress(gpa, config.host, config.port);
    }
    if (cli.worker_count_override) |w| config.worker_count = w;
    if (cli.queue_capacity_override) |q| config.queue_capacity = q;

    return Server.init(gpa, config, proxy);
}

var shutdown_pipe_wr: std.atomic.Value(posix.fd_t) = .init(-1);

fn handleShutdownSignal(_: posix.SIG) callconv(.c) void {
    const fd = shutdown_pipe_wr.load(.acquire);
    if (fd < 0) return;
    const byte = [_]u8{1};
    _ = posix.system.write(fd, &byte, byte.len);
}

fn waitForShutdownSignal(rd_fd: posix.fd_t) void {
    var buf: [1]u8 = undefined;
    while (true) {
        const rc = posix.system.read(rd_fd, &buf, buf.len);
        switch (posix.errno(rc)) {
            .INTR => continue,
            else => return,
        }
    }
}

/// Runs a multi-threaded HTTP/1.1 server using the pre-allocated `Server`
/// worker pool without taking or calling an `Allocator`, delegating requests to `srv.proxy`.
/// Handles `SIGINT` and `SIGTERM` cleanly by cancelling `acceptLoop`, waking parked
/// HITL waiters, awaiting worker completion, and flushing the audit log.
pub fn server(srv: *Server, io: Io) !void {
    if (srv.state != .idle) return error.ServerAlreadyRunning;
    srv.state = .running;
    defer srv.state = .idle;

    var queue: Io.Queue(Io.net.Stream) = .init(srv.queue_buf);
    var group: Io.Group = .init;
    defer {
        queue.close(io);
        srv.proxy.approval_store.cancelAll(io);
        group.await(io) catch {};
        while (queue.getOneUncancelable(io)) |stream| {
            stream.close(io);
        } else |_| {}
        srv.proxy.audit_logger.flush(io);
    }

    for (srv.slots) |*slot| {
        try group.concurrent(io, workerLoop, .{ io, &queue, slot, &srv.proxy, srv.config });
    }

    const address = try Io.net.IpAddress.parse(srv.config.host, srv.config.port);
    var tcp_server = try address.listen(io, .{
        .mode = .stream,
        .reuse_address = true,
    });
    defer tcp_server.deinit(io);

    std.log.info("http server listening on http://{s}:{d} (workers={d}, queue_capacity={d}, services={d})", .{
        srv.config.host,
        srv.config.port,
        srv.config.worker_count,
        srv.config.queue_capacity,
        srv.proxy.config().services.len,
    });

    if (comptime builtin.os.tag == .windows) {
        try acceptLoop(io, &tcp_server, &queue, null);
        return;
    }

    var pipe_fds: [2]posix.fd_t = undefined;
    if (posix.errno(posix.system.pipe(&pipe_fds)) != .SUCCESS) {
        return error.ShutdownPipeFailed;
    }
    const pipe_rd: Io.File = .{ .handle = pipe_fds[0], .flags = .{ .nonblocking = false } };
    const pipe_wr: Io.File = .{ .handle = pipe_fds[1], .flags = .{ .nonblocking = false } };
    defer {
        pipe_rd.close(io);
        pipe_wr.close(io);
    }

    var old_int: posix.Sigaction = undefined;
    var old_term: posix.Sigaction = undefined;
    const sa: posix.Sigaction = .{
        .handler = .{ .handler = handleShutdownSignal },
        .mask = posix.sigemptyset(),
        .flags = posix.SA.RESTART,
    };

    shutdown_pipe_wr.store(pipe_wr.handle, .release);
    posix.sigaction(.INT, &sa, &old_int);
    posix.sigaction(.TERM, &sa, &old_term);
    defer {
        shutdown_pipe_wr.store(-1, .release);
        posix.sigaction(.INT, &old_int, null);
        posix.sigaction(.TERM, &old_term, null);
    }

    var accept_future = try io.concurrent(acceptLoop, .{ io, &tcp_server, &queue, pipe_wr.handle });
    defer _ = accept_future.cancel(io) catch {};

    waitForShutdownSignal(pipe_rd.handle);

    std.log.info("shutdown signal received; draining active workers", .{});
    accept_future.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => return err,
    };
}

fn acceptLoop(
    io: Io,
    tcp_server: *Io.net.Server,
    queue: *Io.Queue(Io.net.Stream),
    wake_fd: ?posix.fd_t,
) !void {
    defer if (wake_fd) |fd| {
        const byte = [_]u8{1};
        _ = posix.system.write(fd, &byte, byte.len);
    };

    while (true) {
        const stream = tcp_server.accept(io) catch |err| {
            if (err == error.Canceled) return err;
            std.log.err("accept failed: {}", .{err});
            continue;
        };

        queue.putOne(io, stream) catch |err| {
            stream.close(io);
            return err;
        };
    }
}

fn workerLoop(
    io: Io,
    queue: *Io.Queue(Io.net.Stream),
    slot: *WorkerSlot,
    proxy: *Proxy,
    config: ServerConfig,
) Io.Cancelable!void {
    while (true) {
        const stream = queue.getOne(io) catch |err| switch (err) {
            error.Closed => return,
            error.Canceled => |e| return e,
        };
        handleConnection(io, stream, slot, proxy, config);
    }
}

fn handleConnection(
    io: Io,
    stream: Io.net.Stream,
    slot: *WorkerSlot,
    proxy: *Proxy,
    config: ServerConfig,
) void {
    defer {
        @memset(&slot.in_buf, 0);
        @memset(&slot.out_buf, 0);
        stream.close(io);
    }

    configureSocket(stream.socket.handle);

    servePlainConnection(io, stream, slot, proxy, config) catch |err| {
        logConnectionError(err);
    };
}

fn servePlainConnection(
    io: Io,
    stream: Io.net.Stream,
    slot: *WorkerSlot,
    proxy: *Proxy,
    config: ServerConfig,
) !void {
    var tcp_reader = TimedStreamReader.init(stream, io, &slot.in_buf, timeoutFromSeconds(config.read_timeout_sec));
    var tcp_writer = TimedStreamWriter.init(stream, io, &slot.out_buf, timeoutFromSeconds(config.write_timeout_sec));

    var http_server = http.Server.init(&tcp_reader.interface, &tcp_writer.interface);
    var req_count: usize = 0;

    while (req_count < config.max_requests_per_connection) : (req_count += 1) {
        var request = http_server.receiveHead() catch |err| switch (err) {
            error.HttpConnectionClosing => return,
            error.ReadFailed => return tcp_reader.err orelse error.ReadFailed,
            else => return err,
        };

        const requested = ConnectionDisposition.fromBool(
            request.head.keep_alive and (req_count + 1 < config.max_requests_per_connection),
        );
        const actual = proxy.handleRequest(&request, requested) catch |err| switch (err) {
            error.ReadFailed => return tcp_reader.err orelse error.ReadFailed,
            error.WriteFailed => return tcp_writer.err orelse error.WriteFailed,
            else => return err,
        };
        if (actual == .close) return;
    }
}

fn timeoutFromSeconds(sec: u32) Io.Timeout {
    if (sec == 0) return .none;
    return .{ .duration = .{
        .raw = .fromSeconds(@as(i64, sec)),
        .clock = .awake,
    } };
}

/// Stream reader enforcing per-read `Io.operateTimeout` (`poll`) instead of `SO_RCVTIMEO`,
/// because Zig 0.17.1's `Threaded.netReadPosix` panics on `EAGAIN`.
const TimedStreamReader = struct {
    io: Io,
    interface: Io.Reader,
    stream: Io.net.Stream,
    timeout: Io.Timeout,
    err: ?Error = null,

    pub const Error = Io.Operation.NetRead.Error || Io.OperateTimeoutError;

    pub fn init(stream: Io.net.Stream, io: Io, buffer: []u8, timeout: Io.Timeout) TimedStreamReader {
        return .{
            .io = io,
            .stream = stream,
            .timeout = timeout,
            .interface = .{
                .vtable = &.{
                    .stream = streamImpl,
                    .readVec = readVec,
                },
                .buffer = buffer,
                .seek = 0,
                .end = 0,
            },
        };
    }

    fn streamImpl(io_r: *Io.Reader, io_w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const dest = limit.slice(try io_w.writableSliceGreedy(1));
        var data: [1][]u8 = .{dest};
        const n = try readVec(io_r, &data);
        io_w.advance(n);
        return n;
    }

    fn readVec(io_r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
        const r: *TimedStreamReader = @alignCast(@fieldParentPtr("interface", io_r));
        var iovecs_buffer: [8][]u8 = undefined;
        const dest_n, const data_size = try io_r.writableVector(&iovecs_buffer, data);
        const dest = iovecs_buffer[0..dest_n];
        std.debug.assert(dest[0].len > 0);

        const op_res = r.io.operateTimeout(.{ .net_read = .{
            .socket_handle = r.stream.socket.handle,
            .data = dest,
            .control = &.{},
        } }, r.timeout) catch |err| {
            r.err = err;
            return error.ReadFailed;
        };
        const result = op_res.net_read catch |err| {
            r.err = err;
            return error.ReadFailed;
        };
        if (result.data_len == 0) {
            return error.EndOfStream;
        }
        if (result.data_len > data_size) {
            r.interface.end += result.data_len - data_size;
            return data_size;
        }
        return result.data_len;
    }
};

/// Stream writer enforcing per-write `Io.operateTimeout` (`poll`) instead of `SO_SNDTIMEO`,
/// because Zig 0.17.1's `Threaded.netWritePosix` panics on `EAGAIN`.
const TimedStreamWriter = struct {
    io: Io,
    interface: Io.Writer,
    stream: Io.net.Stream,
    timeout: Io.Timeout,
    err: ?Error = null,

    pub const Error = Io.Operation.NetWrite.Error || Io.OperateTimeoutError;

    pub fn init(stream: Io.net.Stream, io: Io, buffer: []u8, timeout: Io.Timeout) TimedStreamWriter {
        return .{
            .io = io,
            .stream = stream,
            .timeout = timeout,
            .interface = .{
                .vtable = &.{
                    .drain = drain,
                },
                .buffer = buffer,
            },
        };
    }

    fn drain(io_w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const w: *TimedStreamWriter = @alignCast(@fieldParentPtr("interface", io_w));
        const buffered = io_w.buffered();
        const op_res = w.io.operateTimeout(.{ .net_write = .{
            .socket_handle = w.stream.socket.handle,
            .header = buffered,
            .data = data,
            .splat = splat,
            .control = &.{},
        } }, w.timeout) catch |err| {
            w.err = err;
            return error.WriteFailed;
        };
        const n = op_res.net_write catch |err| {
            w.err = err;
            return error.WriteFailed;
        };
        return io_w.consume(n);
    }
};

fn configureSocket(fd: posix.socket_t) void {
    const nodelay: c_int = 1;
    posix.setsockopt(fd, posix.IPPROTO.TCP, posix.TCP.NODELAY, std.mem.asBytes(&nodelay)) catch {};
}

fn logConnectionError(err: anyerror) void {
    switch (err) {
        error.EndOfStream,
        error.ConnectionResetByPeer,
        error.BrokenPipe,
        error.Timeout,
        error.Canceled,
        error.SocketUnconnected,
        => {},
        else => std.log.err("connection error: {}", .{err}),
    }
}

pub fn main(proc_init: std.process.Init) !void {
    const arena: std.mem.Allocator = proc_init.arena.allocator();
    const args = try proc_init.minimal.args.toSlice(arena);
    const cli = try parseCli(args);

    const io = proc_init.io;
    switch (cli.command) {
        .version => {
            var buf: [128]u8 = undefined;
            const out = try std.fmt.bufPrint(&buf, "koop {s}\n", .{build_options.version});
            try Io.File.stdout().writeStreamingAll(io, out);
        },
        .check => {
            var proxy = try Proxy.initFromSourceWithOptions(
                proc_init.gpa,
                io,
                proc_init.minimal.environ,
                cli.config_source,
                .{ .audit_mode = .disabled },
            );
            defer proxy.deinit(proc_init.gpa);

            var buf: [128]u8 = undefined;
            const out = try std.fmt.bufPrint(&buf, "koop config ok ({d} services)\n", .{
                proxy.config().services.len,
            });
            try Io.File.stdout().writeStreamingAll(io, out);
        },
        .serve => {
            var srv = try initFromCli(proc_init, cli);
            defer srv.deinit(proc_init.gpa);

            try server(&srv, io);
        },
    }
}

test "parseCli handles flags, positional config, --check, --version, and invalid arguments" {
    // Default home config with overrides
    {
        const args = [_][]const u8{ "koop", "--host", "0.0.0.0", "--port", "9090", "--workers", "16", "--queue-cap", "128" };
        const opts = try parseCli(&args);
        try std.testing.expectEqual(Command.serve, opts.command);
        try std.testing.expectEqual(dispatch_config.ConfigSource.default_home, opts.config_source);
        try std.testing.expectEqualStrings("0.0.0.0", opts.host_override.?);
        try std.testing.expectEqual(@as(u16, 9090), opts.port_override.?);
        try std.testing.expectEqual(@as(usize, 16), opts.worker_count_override.?);
        try std.testing.expectEqual(@as(usize, 128), opts.queue_capacity_override.?);
    }

    // --check / --version / -V
    {
        const args = [_][]const u8{ "koop", "--check", "--config", "custom.json" };
        const opts = try parseCli(&args);
        try std.testing.expectEqual(Command.check, opts.command);
        try std.testing.expectEqualStrings("custom.json", opts.config_source.path);
    }
    {
        const args = [_][]const u8{ "koop", "--version" };
        const opts = try parseCli(&args);
        try std.testing.expectEqual(Command.version, opts.command);
    }
    {
        const args = [_][]const u8{ "koop", "-V" };
        const opts = try parseCli(&args);
        try std.testing.expectEqual(Command.version, opts.command);
    }

    // Explicit --config / -c / positional
    {
        const args = [_][]const u8{ "koop", "--config", "custom.json" };
        const opts = try parseCli(&args);
        try std.testing.expectEqualStrings("custom.json", opts.config_source.path);
    }
    {
        const args = [_][]const u8{ "koop", "positional.json" };
        const opts = try parseCli(&args);
        try std.testing.expectEqualStrings("positional.json", opts.config_source.path);
    }

    // Missing value, unknown flag typo, conflicting flags, duplicate/extra positional
    try std.testing.expectError(error.MissingFlagValue, parseCli(&.{ "koop", "--port" }));
    try std.testing.expectError(error.UnknownFlag, parseCli(&.{ "koop", "--prot", "9000" }));
    try std.testing.expectError(error.ConflictingFlags, parseCli(&.{ "koop", "--check", "--version" }));
    try std.testing.expectError(error.ConflictingFlags, parseCli(&.{ "koop", "-V", "--check" }));
    try std.testing.expectError(error.UnexpectedArgument, parseCli(&.{ "koop", "a.json", "b.json" }));
    try std.testing.expectError(error.UnexpectedArgument, parseCli(&.{ "koop", "-c", "a.json", "--config", "b.json" }));
}

test "fuzz policy.matchPath" {
    try std.testing.fuzz({}, fuzzMatchPath, .{});
}

fn fuzzMatchPath(_: void, smith: *std.testing.Smith) !void {
    var pat_buf: [64]u8 = undefined;
    var path_buf: [64]u8 = undefined;

    const pat_len = smith.valueRangeAtMost(u8, 0, pat_buf.len);
    const path_len = smith.valueRangeAtMost(u8, 0, path_buf.len);

    const pat = pat_buf[0..pat_len];
    const path = path_buf[0..path_len];
    smith.bytes(pat);
    smith.bytes(path);

    _ = dispatch_policy.matchPath(pat, path);
    try std.testing.expect(dispatch_policy.matchPath("*", path));
    if (std.mem.findScalar(u8, path, '*') == null) {
        try std.testing.expect(dispatch_policy.matchPath(path, path));
    }
}

test "fuzz Proxy.resolveRoute" {
    var services = [_]dispatch_auth.ResolvedService{
        .{
            .service = .{
                .name = "stripe",
                .upstream = "https://api.stripe.com",
                .auth = .{ .static_header = .{
                    .header = "Authorization",
                    .secret_env = "REAL_STRIPE_KEY",
                } },
            },
            .upstream_base = "https://api.stripe.com",
            .auth = .{ .static_header = .{
                .header = "Authorization",
                .header_value = @constCast("Bearer dummy"),
            } },
        },
    };
    const proxy: Proxy = .{
        .parsed_config = undefined,
        .services = &services,
        .http_client = undefined,
        .approval_store = undefined,
        .approval_auth = undefined,
        .audit_logger = audit.AuditLogger.initDisabled(),
        .callback_base_url = undefined,
        .approval_timeout = undefined,
    };

    try std.testing.fuzz(&proxy, fuzzResolveRoute, .{});
}

fn fuzzResolveRoute(proxy: *const Proxy, smith: *std.testing.Smith) !void {
    var target_buf: [136]u8 = undefined;
    const prefix: []const u8 = if (smith.value(bool)) "/stripe/" else "";
    const rest_len = smith.valueRangeAtMost(u8, 0, 128);

    @memcpy(target_buf[0..prefix.len], prefix);
    const rest = target_buf[prefix.len..][0..rest_len];
    smith.bytes(rest);

    const target = target_buf[0 .. prefix.len + rest_len];
    switch (proxy.resolveRoute(target)) {
        .healthz, .slack_interact, .bad_request, .not_found => {},
        .approval_callback => |cb| {
            try std.testing.expect(cb.id.len > 0 and cb.id.len <= 64);
            try std.testing.expect(!dispatch_proxy.hasPathTraversal(cb.id));
        },
        .service => |route| {
            try std.testing.expectEqual(&proxy.services[0], route.service);
            try std.testing.expect(route.upstream_path.len > 0 and route.upstream_path[0] == '/');
            try std.testing.expect(std.mem.findAny(u8, route.upstream_path, "?#\\") == null);
            try std.testing.expect(!dispatch_proxy.hasPathTraversal(route.upstream_path));
            try std.testing.expect(route.query.len == 0 or route.query[0] == '?');
            try std.testing.expect(std.mem.findScalar(u8, route.query, '#') == null);
        },
    }
}

test "TimedStreamReader and TimedStreamWriter handle idle keep-alive timeout without EAGAIN panic" {
    const io = std.testing.io;

    const listen_addr = try Io.net.IpAddress.parse("127.0.0.1", 0);
    var tcp_server = try listen_addr.listen(io, .{
        .mode = .stream,
        .reuse_address = true,
    });
    defer tcp_server.deinit(io);

    const bound_addr = tcp_server.socket.address;
    const timeout: Io.Timeout = .{ .duration = .{
        .raw = .fromMilliseconds(50),
        .clock = .awake,
    } };

    // 1. Idle first-read timeout must return error.Timeout via tcp_reader.err without EAGAIN panic.
    {
        const idle_client = try bound_addr.connect(io, .{ .mode = .stream });
        defer idle_client.close(io);

        const srv_stream = try tcp_server.accept(io);
        defer srv_stream.close(io);
        configureSocket(srv_stream.socket.handle);

        var in_buf: [http_buffer_size]u8 = undefined;
        var out_buf: [http_buffer_size]u8 = undefined;
        var tcp_reader = TimedStreamReader.init(srv_stream, io, &in_buf, timeout);
        var tcp_writer = TimedStreamWriter.init(srv_stream, io, &out_buf, timeout);
        var http_server = http.Server.init(&tcp_reader.interface, &tcp_writer.interface);

        try std.testing.expectError(error.ReadFailed, http_server.receiveHead());
        try std.testing.expectEqual(@as(?TimedStreamReader.Error, error.Timeout), tcp_reader.err);
        logConnectionError(tcp_reader.err.?);
    }

    // 2. Request/response followed by idle keep-alive timeout on the next receiveHead().
    {
        const ka_client = try bound_addr.connect(io, .{ .mode = .stream });
        defer ka_client.close(io);

        const srv_stream = try tcp_server.accept(io);
        defer srv_stream.close(io);
        configureSocket(srv_stream.socket.handle);

        var cli_out_buf: [1024]u8 = undefined;
        var cli_in_buf: [1024]u8 = undefined;
        var cli_writer = ka_client.writer(io, &cli_out_buf);
        var cli_reader = ka_client.reader(io, &cli_in_buf);

        try cli_writer.interface.writeAll("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        try cli_writer.interface.flush();

        var in_buf: [http_buffer_size]u8 = undefined;
        var out_buf: [http_buffer_size]u8 = undefined;
        var tcp_reader = TimedStreamReader.init(srv_stream, io, &in_buf, timeout);
        var tcp_writer = TimedStreamWriter.init(srv_stream, io, &out_buf, timeout);
        var http_server = http.Server.init(&tcp_reader.interface, &tcp_writer.interface);

        var req = try http_server.receiveHead();
        try std.testing.expectEqual(http.Method.GET, req.head.method);
        try std.testing.expectEqualStrings("/healthz", req.head.target);
        try req.respond("ok", .{ .keep_alive = true });

        const status_line = try cli_reader.interface.takeDelimiterInclusive('\n');
        try std.testing.expectEqualStrings("HTTP/1.1 200 OK\r\n", status_line);

        // Keep client open with no 2nd request and wait for keep-alive read timeout.
        try std.testing.expectError(error.ReadFailed, http_server.receiveHead());
        try std.testing.expectEqual(@as(?TimedStreamReader.Error, error.Timeout), tcp_reader.err);
        logConnectionError(tcp_reader.err.?);
    }
}

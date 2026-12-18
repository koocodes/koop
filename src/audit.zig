const builtin = @import("builtin");
const std = @import("std");
const Io = std.Io;
const posix = std.posix;

pub const Outcome = enum {
    allow,
    deny,
    approve_ok,
    approve_deny,
    approve_timeout,
    breaker_tripped,
    upstream_error,
    bad_request,
    not_found,
    method_not_allowed,
    payload_too_large,
    approval_callback,
};

pub const AuditRecord = struct {
    ts_ms: i64,
    service: []const u8,
    method: []const u8,
    path: []const u8,
    outcome: []const u8,
    status: u16,
    latency_ms: i64,
    body_bytes: u64,
};

pub const InitMode = enum {
    configured,
    disabled,
};

pub const Target = union(enum) {
    none,
    stderr,
    file: Io.File,
};

const audit_file_mode: posix.mode_t = 0o600;

/// Thread-safe append-only JSONL audit logger.
///
/// Formats records into a stack buffer with zero heap allocations on writes and emits
/// each JSON line under `mutex` via a single `writeStreamingAll` call so concurrent
/// workers never interleave lines.
pub const AuditLogger = struct {
    mutex: Io.Mutex = .init,
    target: Target = .none,

    pub fn initDisabled() AuditLogger {
        return .{ .target = .none };
    }

    pub fn initStderr() AuditLogger {
        return .{ .target = .stderr };
    }

    pub fn initFromConfig(
        allocator: std.mem.Allocator,
        io: Io,
        env_map: *const std.process.Environ.Map,
        audit_log_path: ?[]const u8,
        mode: InitMode,
    ) !AuditLogger {
        if (mode == .disabled) return initDisabled();
        const raw_path = audit_log_path orelse return initStderr();
        if (raw_path.len == 0) return initStderr();

        const path = try expandPath(allocator, env_map, raw_path);
        defer allocator.free(path);

        const file = openAppendFile(io, path) catch |err| switch (err) {
            error.FileNotFound => blk: {
                if (std.fs.path.dirname(path)) |parent| {
                    if (parent.len > 0 and !std.mem.eql(u8, parent, "/")) {
                        try Io.Dir.cwd().createDirPath(io, parent);
                    }
                }
                break :blk try openAppendFile(io, path);
            },
            else => return err,
        };
        return .{ .target = .{ .file = file } };
    }

    pub fn formatLine(buf: []u8, record: AuditRecord) Io.Writer.Error![]const u8 {
        var w = Io.Writer.fixed(buf);
        try w.print("{f}\n", .{std.json.fmt(record, .{})});
        return w.buffered();
    }

    pub fn log(self: *AuditLogger, io: Io, record: AuditRecord) void {
        if (self.target == .none) return;

        var line_buf: [2048]u8 = undefined;
        const line = formatLine(&line_buf, record) catch blk: {
            var truncated = record;
            truncated.path = record.path[0..@min(record.path.len, 512)];
            break :blk formatLine(&line_buf, truncated) catch return;
        };

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        switch (self.target) {
            .none => {},
            .stderr => Io.File.stderr().writeStreamingAll(io, line) catch {},
            .file => |f| f.writeStreamingAll(io, line) catch {},
        }
    }

    pub fn flush(self: *AuditLogger, io: Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        switch (self.target) {
            .file => |f| f.sync(io) catch {},
            .none, .stderr => {},
        }
    }

    pub fn deinit(self: *AuditLogger, io: Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        switch (self.target) {
            .file => |f| {
                f.sync(io) catch {};
                f.close(io);
            },
            .none, .stderr => {},
        }
        self.target = .none;
    }
};

fn expandPath(
    allocator: std.mem.Allocator,
    env_map: *const std.process.Environ.Map,
    raw_path: []const u8,
) ![]u8 {
    if (std.mem.startsWith(u8, raw_path, "~/")) {
        const home = env_map.get("HOME") orelse return error.EnvironmentVariableMissing;
        if (home.len == 0) return error.EmptyEnvironmentVariable;
        return std.fs.path.join(allocator, &.{ home, raw_path[2..] });
    }
    return allocator.dupe(u8, raw_path);
}

fn openAppendFile(io: Io, path: []const u8) !Io.File {
    if (builtin.os.tag == .windows) {
        return Io.Dir.cwd().createFile(io, path, .{ .truncate = false });
    }

    var flags: posix.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .APPEND = true,
    };
    if (@hasField(posix.O, "LARGEFILE")) flags.LARGEFILE = true;
    if (@hasField(posix.O, "CLOEXEC")) flags.CLOEXEC = true;

    const fd = try posix.openat(Io.Dir.cwd().handle, path, flags, audit_file_mode);
    return .{
        .handle = fd,
        .flags = .{ .nonblocking = false },
    };
}

test "AuditLogger formatLine encodes clean single-line JSON with escaped strings" {
    var buf: [2048]u8 = undefined;
    const line = try AuditLogger.formatLine(&buf, .{
        .ts_ms = 1700000000123,
        .service = "stripe",
        .method = "POST",
        .path = "/v1/charges/\"quoted\"",
        .outcome = @tagName(Outcome.allow),
        .status = 200,
        .latency_ms = 4,
        .body_bytes = 42,
    });

    try std.testing.expect(std.mem.endsWith(u8, line, "\n"));
    const json_slice = line[0 .. line.len - 1];
    try std.testing.expect(std.mem.findScalar(u8, json_slice, '\n') == null);

    const parsed = try std.json.parseFromSlice(AuditRecord, std.testing.allocator, json_slice, .{});
    defer parsed.deinit();

    try std.testing.expectEqual(@as(i64, 1700000000123), parsed.value.ts_ms);
    try std.testing.expectEqualStrings("stripe", parsed.value.service);
    try std.testing.expectEqualStrings("POST", parsed.value.method);
    try std.testing.expectEqualStrings("/v1/charges/\"quoted\"", parsed.value.path);
    try std.testing.expectEqualStrings("allow", parsed.value.outcome);
    try std.testing.expectEqual(@as(u16, 200), parsed.value.status);
    try std.testing.expectEqual(@as(i64, 4), parsed.value.latency_ms);
    try std.testing.expectEqual(@as(u64, 42), parsed.value.body_bytes);
}

test "AuditLogger opens with 0600, appends across reopens, and serializes concurrent writes" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const log_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/nested/audit.jsonl", .{tmp.sub_path});
    defer gpa.free(log_path);

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();

    // First session writes 1 line.
    {
        var logger = try AuditLogger.initFromConfig(gpa, io, &env_map, log_path, .configured);
        defer logger.deinit(io);

        logger.log(io, .{
            .ts_ms = 1000,
            .service = "stripe",
            .method = "GET",
            .path = "/v1/charges",
            .outcome = @tagName(Outcome.allow),
            .status = 200,
            .latency_ms = 2,
            .body_bytes = 0,
        });

        if (builtin.os.tag != .windows) {
            const st = try logger.target.file.stat(io);
            try std.testing.expectEqual(@as(u32, 0o600), st.permissions.toMode() & 0o777);
        }
    }

    // Second session appends 16 concurrent lines without truncating existing line.
    {
        var logger = try AuditLogger.initFromConfig(gpa, io, &env_map, log_path, .configured);
        defer logger.deinit(io);

        const Worker = struct {
            fn run(l: *AuditLogger, w_io: Io, worker_idx: usize) void {
                for (0..4) |j| {
                    l.log(w_io, .{
                        .ts_ms = 2000 + @as(i64, @intCast(worker_idx * 10 + j)),
                        .service = "hubspot",
                        .method = "PATCH",
                        .path = "/crm/v3/objects/deals/1",
                        .outcome = @tagName(Outcome.approve_ok),
                        .status = 200,
                        .latency_ms = 12,
                        .body_bytes = 128,
                    });
                }
            }
        };

        var group: Io.Group = .init;
        defer group.await(io) catch {};
        for (0..4) |idx| {
            try group.concurrent(io, Worker.run, .{ &logger, io, idx });
        }
        try group.await(io);
    }

    const content = try Io.Dir.cwd().readFileAlloc(io, log_path, gpa, .limited(64 * 1024));
    defer gpa.free(content);

    var line_count: usize = 0;
    var it = std.mem.tokenizeScalar(u8, content, '\n');
    while (it.next()) |line| {
        const parsed = try std.json.parseFromSlice(AuditRecord, gpa, line, .{});
        parsed.deinit();
        line_count += 1;
    }
    try std.testing.expectEqual(@as(usize, 17), line_count);
}

test "AuditLogger opens through symlinked parent directory and nested subdirs" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDir(io, "real_dir", .default_dir);
    try tmp.dir.symLink(io, "real_dir", "link_dir", .{ .is_directory = true });

    var env_map: std.process.Environ.Map = .init(gpa);
    defer env_map.deinit();

    // Direct file under a symlinked parent directory (models macOS /tmp -> /private/tmp).
    const direct_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/link_dir/audit.jsonl", .{tmp.sub_path});
    defer gpa.free(direct_path);

    {
        var logger = try AuditLogger.initFromConfig(gpa, io, &env_map, direct_path, .configured);
        defer logger.deinit(io);

        logger.log(io, .{
            .ts_ms = 3000,
            .service = "stripe",
            .method = "GET",
            .path = "/v1/charges",
            .outcome = @tagName(Outcome.allow),
            .status = 200,
            .latency_ms = 3,
            .body_bytes = 0,
        });

        const st = try logger.target.file.stat(io);
        try std.testing.expectEqual(@as(u32, 0o600), st.permissions.toMode() & 0o777);
    }

    const direct_real_content = try tmp.dir.readFileAlloc(io, "real_dir/audit.jsonl", gpa, .limited(64 * 1024));
    defer gpa.free(direct_real_content);
    const direct_trimmed = std.mem.trimEnd(u8, direct_real_content, "\n");
    try std.testing.expect(std.mem.findScalar(u8, direct_trimmed, '\n') == null);

    const direct_parsed = try std.json.parseFromSlice(AuditRecord, gpa, direct_trimmed, .{});
    defer direct_parsed.deinit();
    try std.testing.expectEqual(@as(i64, 3000), direct_parsed.value.ts_ms);
    try std.testing.expectEqualStrings("stripe", direct_parsed.value.service);
    try std.testing.expectEqualStrings("/v1/charges", direct_parsed.value.path);

    // Non-existent nested subdirectory under a symlinked directory.
    const nested_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/link_dir/nested/deep/audit.jsonl", .{tmp.sub_path});
    defer gpa.free(nested_path);

    {
        var logger = try AuditLogger.initFromConfig(gpa, io, &env_map, nested_path, .configured);
        defer logger.deinit(io);

        logger.log(io, .{
            .ts_ms = 4000,
            .service = "stripe",
            .method = "POST",
            .path = "/v1/refunds",
            .outcome = @tagName(Outcome.approve_ok),
            .status = 200,
            .latency_ms = 15,
            .body_bytes = 64,
        });
    }

    const nested_real_content = try tmp.dir.readFileAlloc(io, "real_dir/nested/deep/audit.jsonl", gpa, .limited(64 * 1024));
    defer gpa.free(nested_real_content);
    const nested_trimmed = std.mem.trimEnd(u8, nested_real_content, "\n");
    try std.testing.expect(std.mem.findScalar(u8, nested_trimmed, '\n') == null);

    const nested_parsed = try std.json.parseFromSlice(AuditRecord, gpa, nested_trimmed, .{});
    defer nested_parsed.deinit();
    try std.testing.expectEqual(@as(i64, 4000), nested_parsed.value.ts_ms);
    try std.testing.expectEqualStrings("stripe", nested_parsed.value.service);
    try std.testing.expectEqualStrings("/v1/refunds", nested_parsed.value.path);
    try std.testing.expectEqualStrings("approve_ok", nested_parsed.value.outcome);
}

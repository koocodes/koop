const std = @import("std");
const Io = std.Io;
const http = std.http;

pub const max_ring_capacity: u32 = 65536;

pub const Config = struct {
    window_sec: u32 = 60,
    max_duplicates: u32 = 5,
    max_requests: u32 = 120,
};

pub const Entry = struct {
    fingerprint: u64,
    ts_sec: i64,
    is_mutating: bool,
};

pub const TripReason = enum {
    duplicate_mutating_request,
    rate_limit_exceeded,
};

pub const Decision = union(enum) {
    allowed,
    tripped: struct {
        reason: TripReason,
        retry_after_sec: u32,
    },
};

/// Returns true for HTTP methods that mutate server state (`POST`, `PUT`, `PATCH`, `DELETE`).
pub fn isMutatingMethod(method: http.Method) bool {
    return switch (method) {
        .POST, .PUT, .PATCH, .DELETE => true,
        else => false,
    };
}

/// Computes a deterministic 64-bit Wyhash over method, path, query, and body bytes.
pub fn fingerprint(
    method: http.Method,
    upstream_path: []const u8,
    query: []const u8,
    body: []const u8,
) u64 {
    var hasher = std.hash.Wyhash.init(0);
    hasher.update(@tagName(method));
    hasher.update("\x00");
    hasher.update(upstream_path);
    hasher.update("\x00");
    hasher.update(query);
    hasher.update("\x00");
    hasher.update(body);
    return hasher.final();
}

/// Thread-safe fixed-ring sliding-window circuit breaker per service.
///
/// Tracks all recent requests for a per-window rate cap (`max_requests`) and
/// repeated identical mutating calls (`max_duplicates`) with zero per-request allocations.
pub const Breaker = struct {
    config: Config,
    mutex: Io.Mutex = .init,
    entries: []Entry,
    head: usize = 0,
    len: usize = 0,

    pub fn init(allocator: std.mem.Allocator, cfg: Config) std.mem.Allocator.Error!Breaker {
        const cap: usize = @max(@max(cfg.max_requests, cfg.max_duplicates), 1);
        const entries = try allocator.alloc(Entry, cap);
        return .{
            .config = cfg,
            .entries = entries,
        };
    }

    pub fn deinit(self: *Breaker, allocator: std.mem.Allocator) void {
        allocator.free(self.entries);
    }

    pub fn needsBody(self: *const Breaker, method: http.Method) bool {
        return isMutatingMethod(method) and self.config.max_duplicates > 0;
    }

    /// Evaluates active entries within `[now_sec - window_sec, now_sec]`.
    /// Rejects without recording if duplicate mutating calls reach `max_duplicates`
    /// or total calls reach `max_requests`; otherwise records this call and allows it.
    pub fn checkAndRecord(
        self: *Breaker,
        io: Io,
        now_sec: i64,
        method: http.Method,
        upstream_path: []const u8,
        query: []const u8,
        body: []const u8,
    ) Decision {
        const is_mut = isMutatingMethod(method);
        const fp = if (is_mut and self.config.max_duplicates > 0)
            fingerprint(method, upstream_path, query, body)
        else
            0;

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        var active_count: u32 = 0;
        var dup_count: u32 = 0;
        var oldest_active_ts: ?i64 = null;
        var oldest_dup_ts: ?i64 = null;
        const win: i128 = @as(i128, self.config.window_sec);

        for (self.entries[0..self.len]) |entry| {
            const age = @as(i128, now_sec) - @as(i128, entry.ts_sec);
            if (age > win) continue;

            active_count +|= 1;
            oldest_active_ts = if (oldest_active_ts) |prev| @min(prev, entry.ts_sec) else entry.ts_sec;

            if (is_mut and entry.is_mutating and entry.fingerprint == fp) {
                dup_count +|= 1;
                oldest_dup_ts = if (oldest_dup_ts) |prev| @min(prev, entry.ts_sec) else entry.ts_sec;
            }
        }

        if (is_mut and self.config.max_duplicates > 0 and dup_count >= self.config.max_duplicates) {
            return .{
                .tripped = .{
                    .reason = .duplicate_mutating_request,
                    .retry_after_sec = computeRetryAfter(now_sec, oldest_dup_ts orelse now_sec, self.config.window_sec),
                },
            };
        }

        if (self.config.max_requests > 0 and active_count >= self.config.max_requests) {
            return .{
                .tripped = .{
                    .reason = .rate_limit_exceeded,
                    .retry_after_sec = computeRetryAfter(now_sec, oldest_active_ts orelse now_sec, self.config.window_sec),
                },
            };
        }

        self.entries[self.head] = .{
            .fingerprint = fp,
            .ts_sec = now_sec,
            .is_mutating = is_mut,
        };
        self.head = (self.head + 1) % self.entries.len;
        if (self.len < self.entries.len) self.len += 1;

        return .allowed;
    }
};

fn computeRetryAfter(now_sec: i64, oldest_ts: i64, window_sec: u32) u32 {
    const expiry = @as(i128, oldest_ts) + @as(i128, window_sec) + 1;
    const rem = expiry - @as(i128, now_sec);
    const max_wait: i128 = @as(i128, window_sec) + 1;
    const clamped = @max(@as(i128, 1), @min(rem, max_wait));
    return @intCast(clamped);
}

test "Breaker trips on duplicate mutating requests, ignores rejected calls, and resets after window" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var br = try Breaker.init(gpa, .{
        .window_sec = 60,
        .max_duplicates = 5,
        .max_requests = 120,
    });
    defer br.deinit(gpa);

    // 5 identical mutating POSTs are allowed.
    for (0..5) |i| {
        const d = br.checkAndRecord(io, 1000 + @as(i64, @intCast(i)), .POST, "/v1/refunds", "", "{\"amount\":50}");
        try std.testing.expectEqual(Decision.allowed, d);
    }

    // 6th duplicate trips with duplicate_mutating_request and retry-after.
    const tripped = br.checkAndRecord(io, 1010, .POST, "/v1/refunds", "", "{\"amount\":50}");
    try std.testing.expectEqual(TripReason.duplicate_mutating_request, tripped.tripped.reason);
    try std.testing.expect(tripped.tripped.retry_after_sec >= 50);

    // Rejection was NOT recorded: different payload is still allowed.
    try std.testing.expectEqual(Decision.allowed, br.checkAndRecord(io, 1010, .POST, "/v1/refunds", "", "{\"amount\":51}"));
    try std.testing.expectEqual(Decision.allowed, br.checkAndRecord(io, 1010, .POST, "/v1/refunds", "?id=2", "{\"amount\":50}"));

    // Advance past window expiry of oldest entries (1000 + 60 < 1065).
    for (0..5) |_| {
        try std.testing.expectEqual(Decision.allowed, br.checkAndRecord(io, 1065, .POST, "/v1/refunds", "", "{\"amount\":50}"));
    }
    const tripped_again = br.checkAndRecord(io, 1065, .POST, "/v1/refunds", "", "{\"amount\":50}");
    try std.testing.expectEqual(TripReason.duplicate_mutating_request, tripped_again.tripped.reason);
}

test "Breaker exempts GET polling from duplicate detection while enforcing rate limit" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var br = try Breaker.init(gpa, .{
        .window_sec = 30,
        .max_duplicates = 2,
        .max_requests = 6,
    });
    defer br.deinit(gpa);

    try std.testing.expect(!br.needsBody(.GET));
    try std.testing.expect(!br.needsBody(.HEAD));
    try std.testing.expect(br.needsBody(.POST));
    try std.testing.expect(br.needsBody(.PUT));
    try std.testing.expect(br.needsBody(.PATCH));
    try std.testing.expect(br.needsBody(.DELETE));

    // Identical GET polling passes beyond max_duplicates up to max_requests.
    for (0..6) |_| {
        try std.testing.expectEqual(Decision.allowed, br.checkAndRecord(io, 500, .GET, "/v1/charges", "?limit=10", ""));
    }

    const rate_trip = br.checkAndRecord(io, 510, .GET, "/v1/charges", "?limit=10", "");
    try std.testing.expectEqual(TripReason.rate_limit_exceeded, rate_trip.tripped.reason);
    try std.testing.expectEqual(@as(u32, 21), rate_trip.tripped.retry_after_sec);

    // Once window expires, traffic resumes cleanly.
    try std.testing.expectEqual(Decision.allowed, br.checkAndRecord(io, 531, .GET, "/v1/charges", "?limit=10", ""));
}

test "Breaker concurrent workers enforce exact limits without races" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var br = try Breaker.init(gpa, .{
        .window_sec = 60,
        .max_duplicates = 10,
        .max_requests = 20,
    });
    defer br.deinit(gpa);

    const Worker = struct {
        fn run(b: *Breaker, w_io: Io, allowed_cnt: *std.atomic.Value(u32), tripped_cnt: *std.atomic.Value(u32)) void {
            for (0..8) |_| {
                switch (b.checkAndRecord(w_io, 2000, .POST, "/v1/pay", "", "same")) {
                    .allowed => _ = allowed_cnt.fetchAdd(1, .monotonic),
                    .tripped => _ = tripped_cnt.fetchAdd(1, .monotonic),
                }
            }
        }
    };

    var allowed_cnt: std.atomic.Value(u32) = .init(0);
    var tripped_cnt: std.atomic.Value(u32) = .init(0);

    var group: Io.Group = .init;
    defer group.await(io) catch {};
    for (0..4) |_| {
        try group.concurrent(io, Worker.run, .{ &br, io, &allowed_cnt, &tripped_cnt });
    }
    try group.await(io);

    try std.testing.expectEqual(@as(u32, 10), allowed_cnt.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 22), tripped_cnt.load(.monotonic));
}

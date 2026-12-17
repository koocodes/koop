const std = @import("std");
const http = std.http;
const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

pub const empty_payload_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub const Credentials = struct {
    access_key: []const u8,
    secret_key: []const u8,
    region: []const u8,
    service: []const u8,
};

pub const SignInput = struct {
    method: http.Method,
    /// Path without query string, e.g. "/test.txt"
    path: []const u8,
    /// Raw query string without leading '?', e.g. "list-type=2&prefix=logs%2F"
    raw_query: []const u8,
    /// Exact Host header value sent upstream (include :port only if non-default)
    host: []const u8,
    /// Extra headers to include in the signature (e.g. x-amz-target, range, content-type).
    /// Do NOT include host, x-amz-date, x-amz-content-sha256, or authorization here.
    extra_headers: []const http.Header = &.{},
    /// Lowercase hex SHA-256 of the body, or "UNSIGNED-PAYLOAD" for S3 streaming.
    payload_hash: []const u8 = empty_payload_hash,
    /// UTC epoch seconds from Io.Clock.real.now(io).toSeconds()
    epoch_secs: u64,
    creds: Credentials,
};

pub const SignedHeaders = struct {
    amz_date: [16]u8, // "YYYYMMDDTHHMMSSZ"
    auth_buf: [1024]u8,
    auth_len: usize,

    pub fn amzDate(self: *const SignedHeaders) []const u8 {
        return &self.amz_date;
    }

    pub fn authorization(self: *const SignedHeaders) []const u8 {
        return self.auth_buf[0..self.auth_len];
    }
};

pub fn hashPayloadHex(body: []const u8) [64]u8 {
    var digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(body, &digest, .{});
    return std.fmt.bytesToHex(digest, .lower);
}

pub fn sign(allocator: std.mem.Allocator, input: SignInput) !SignedHeaders {
    var out: SignedHeaders = undefined;
    formatAmzDate(input.epoch_secs, &out.amz_date);
    const date_stamp = out.amz_date[0..8]; // "YYYYMMDD"

    // 1. Canonical query string (normalized & sorted by encoded key, then encoded value)
    const canonical_query = try buildCanonicalQuery(allocator, input.raw_query);
    defer allocator.free(canonical_query);

    // 2. Canonical headers + signed header names list
    const canon_hdrs = try buildCanonicalHeaders(
        allocator,
        input.host,
        &out.amz_date,
        input.payload_hash,
        input.extra_headers,
    );
    defer allocator.free(canon_hdrs.canonical_headers);
    defer allocator.free(canon_hdrs.signed_headers);

    // 3. Step 1: Canonical Request -> SHA-256 hex
    var cr_hasher = Sha256.init(.{});
    cr_hasher.update(@tagName(input.method));
    cr_hasher.update("\n");
    cr_hasher.update(if (input.path.len == 0) "/" else input.path);
    cr_hasher.update("\n");
    cr_hasher.update(canonical_query);
    cr_hasher.update("\n");
    cr_hasher.update(canon_hdrs.canonical_headers);
    cr_hasher.update("\n");
    cr_hasher.update(canon_hdrs.signed_headers);
    cr_hasher.update("\n");
    cr_hasher.update(input.payload_hash);

    var cr_digest: [Sha256.digest_length]u8 = undefined;
    cr_hasher.final(&cr_digest);
    const cr_hex = std.fmt.bytesToHex(cr_digest, .lower);

    // 4. Step 2: String to Sign
    var scope_buf: [256]u8 = undefined;
    const scope = try std.fmt.bufPrint(&scope_buf, "{s}/{s}/{s}/aws4_request", .{
        date_stamp,
        input.creds.region,
        input.creds.service,
    });

    var sts_buf: [512]u8 = undefined;
    const string_to_sign = try std.fmt.bufPrint(&sts_buf, "AWS4-HMAC-SHA256\n{s}\n{s}\n{s}", .{
        &out.amz_date,
        scope,
        &cr_hex,
    });

    // 5. Step 3: 4-stage HMAC Signing Key derivation (zeroed on exit)
    var k_secret_buf: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &k_secret_buf);
    const k_secret = try std.fmt.bufPrint(&k_secret_buf, "AWS4{s}", .{input.creds.secret_key});

    var k_date: [HmacSha256.mac_length]u8 = undefined;
    var k_region: [HmacSha256.mac_length]u8 = undefined;
    var k_service: [HmacSha256.mac_length]u8 = undefined;
    var k_signing: [HmacSha256.mac_length]u8 = undefined;
    defer {
        std.crypto.secureZero(u8, &k_date);
        std.crypto.secureZero(u8, &k_region);
        std.crypto.secureZero(u8, &k_service);
        std.crypto.secureZero(u8, &k_signing);
    }

    HmacSha256.create(&k_date, date_stamp, k_secret);
    HmacSha256.create(&k_region, input.creds.region, &k_date);
    HmacSha256.create(&k_service, input.creds.service, &k_region);
    HmacSha256.create(&k_signing, "aws4_request", &k_service);

    // 6. Step 4: Final Signature + Authorization header
    var sig_mac: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&sig_mac, string_to_sign, &k_signing);
    const sig_hex = std.fmt.bytesToHex(sig_mac, .lower);

    const auth = try std.fmt.bufPrint(
        &out.auth_buf,
        "AWS4-HMAC-SHA256 Credential={s}/{s}, SignedHeaders={s}, Signature={s}",
        .{ input.creds.access_key, scope, canon_hdrs.signed_headers, &sig_hex },
    );
    out.auth_len = auth.len;
    return out;
}

fn formatAmzDate(epoch_secs: u64, out: *[16]u8) void {
    const es: std.time.epoch.EpochSeconds = .{ .secs = epoch_secs };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();

    _ = std.fmt.bufPrint(out, "{d:0>4}{d:0>2}{d:0>2}T{d:0>2}{d:0>2}{d:0>2}Z", .{
        yd.year,
        md.month.numeric(),
        @as(u8, md.day_index) + 1,
        ds.getHoursIntoDay(),
        ds.getMinutesIntoHour(),
        ds.getSecondsIntoMinute(),
    }) catch unreachable;
}

const CanonicalHeadersResult = struct {
    canonical_headers: []u8,
    signed_headers: []u8,
};

fn buildCanonicalHeaders(
    allocator: std.mem.Allocator,
    host: []const u8,
    amz_date: []const u8,
    payload_hash: []const u8,
    extra: []const http.Header,
) !CanonicalHeadersResult {
    const Pair = struct {
        name: []u8,
        value: []u8,

        fn lessThan(_: void, a: @This(), b: @This()) bool {
            return std.mem.order(u8, a.name, b.name) == .lt;
        }
    };

    var list = try std.ArrayList(Pair).initCapacity(allocator, extra.len + 3);
    defer {
        for (list.items) |p| {
            allocator.free(p.name);
            allocator.free(p.value);
        }
        list.deinit(allocator);
    }

    list.appendAssumeCapacity(.{
        .name = try allocator.dupe(u8, "host"),
        .value = try collapseHeaderValue(allocator, host),
    });
    list.appendAssumeCapacity(.{
        .name = try allocator.dupe(u8, "x-amz-content-sha256"),
        .value = try collapseHeaderValue(allocator, payload_hash),
    });
    list.appendAssumeCapacity(.{
        .name = try allocator.dupe(u8, "x-amz-date"),
        .value = try collapseHeaderValue(allocator, amz_date),
    });

    for (extra) |h| {
        const lower = try std.ascii.allocLowerString(allocator, h.name);
        errdefer allocator.free(lower);
        const val = try collapseHeaderValue(allocator, h.value);
        list.appendAssumeCapacity(.{
            .name = lower,
            .value = val,
        });
    }

    std.mem.sort(Pair, list.items, {}, Pair.lessThan);

    var ch: std.ArrayList(u8) = .empty;
    errdefer ch.deinit(allocator);
    var sh: std.ArrayList(u8) = .empty;
    errdefer sh.deinit(allocator);

    for (list.items, 0..) |p, idx| {
        if (idx > 0 and std.mem.eql(u8, list.items[idx - 1].name, p.name)) {
            try ch.append(allocator, ',');
            try ch.appendSlice(allocator, p.value);
        } else {
            if (idx > 0) {
                try ch.append(allocator, '\n');
                try sh.append(allocator, ';');
            }
            try ch.appendSlice(allocator, p.name);
            try ch.append(allocator, ':');
            try ch.appendSlice(allocator, p.value);
            try sh.appendSlice(allocator, p.name);
        }
    }
    if (list.items.len > 0) {
        try ch.append(allocator, '\n');
    }

    return .{
        .canonical_headers = try ch.toOwnedSlice(allocator),
        .signed_headers = try sh.toOwnedSlice(allocator),
    };
}

fn collapseHeaderValue(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    const trimmed = std.mem.trim(u8, raw, " \t");
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var in_space = false;
    for (trimmed) |c| {
        if (c == ' ' or c == '\t') {
            if (!in_space) {
                try out.append(allocator, ' ');
                in_space = true;
            }
        } else {
            try out.append(allocator, c);
            in_space = false;
        }
    }
    return out.toOwnedSlice(allocator);
}

fn buildCanonicalQuery(allocator: std.mem.Allocator, raw_query: []const u8) ![]u8 {
    if (raw_query.len == 0) return allocator.dupe(u8, "");

    const KV = struct {
        k: []u8,
        v: []u8,

        fn lessThan(_: void, a: @This(), b: @This()) bool {
            const ord = std.mem.order(u8, a.k, b.k);
            if (ord != .eq) return ord == .lt;
            return std.mem.order(u8, a.v, b.v) == .lt;
        }
    };

    var pairs: std.ArrayList(KV) = .empty;
    defer {
        for (pairs.items) |kv| {
            allocator.free(kv.k);
            allocator.free(kv.v);
        }
        pairs.deinit(allocator);
    }

    var it = std.mem.splitScalar(u8, raw_query, '&');
    while (it.next()) |part| {
        if (part.len == 0) continue;
        const raw_k, const raw_v = if (std.mem.findScalar(u8, part, '=')) |eq|
            .{ part[0..eq], part[eq + 1 ..] }
        else
            .{ part, "" };

        const enc_k = try sigv4UriEncode(allocator, raw_k);
        errdefer allocator.free(enc_k);
        const enc_v = try sigv4UriEncode(allocator, raw_v);
        errdefer allocator.free(enc_v);

        try pairs.append(allocator, .{ .k = enc_k, .v = enc_v });
    }

    std.mem.sort(KV, pairs.items, {}, KV.lessThan);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (pairs.items, 0..) |kv, idx| {
        if (idx > 0) try out.append(allocator, '&');
        try out.appendSlice(allocator, kv.k);
        try out.append(allocator, '=');
        try out.appendSlice(allocator, kv.v);
    }
    return out.toOwnedSlice(allocator);
}

fn sigv4UriEncode(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var i: usize = 0;
    while (i < raw.len) {
        var b: u8 = raw[i];
        if (b == '%' and i + 2 < raw.len) {
            if (std.fmt.parseInt(u8, raw[i + 1 .. i + 3], 16)) |decoded| {
                b = decoded;
                i += 3;
            } else |_| {
                i += 1;
            }
        } else {
            i += 1;
        }

        const unreserved = switch (b) {
            'A'...'Z', 'a'...'z', '0'...'9', '-', '_', '.', '~' => true,
            else => false,
        };
        if (unreserved) {
            try out.append(allocator, b);
        } else {
            const hex_digits = "0123456789ABCDEF";
            try out.append(allocator, '%');
            try out.append(allocator, hex_digits[b >> 4]);
            try out.append(allocator, hex_digits[b & 0x0F]);
        }
    }
    return out.toOwnedSlice(allocator);
}

test "official AWS S3 GET Object SigV4 test vector" {
    const gpa = std.testing.allocator;

    // 2013-05-24T00:00:00Z = 1369353600
    const res = try sign(gpa, .{
        .method = .GET,
        .path = "/test.txt",
        .raw_query = "",
        .host = "examplebucket.s3.amazonaws.com",
        .extra_headers = &.{
            .{ .name = "Range", .value = "bytes=0-9" },
        },
        .payload_hash = empty_payload_hash,
        .epoch_secs = 1369353600,
        .creds = .{
            .access_key = "AKIAIOSFODNN7EXAMPLE",
            .secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            .region = "us-east-1",
            .service = "s3",
        },
    });

    try std.testing.expectEqualStrings("20130524T000000Z", res.amzDate());
    try std.testing.expectEqualStrings(
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, " ++
            "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, " ++
            "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
        res.authorization(),
    );
}

test "official AWS S3 GET Bucket List Objects SigV4 test vector and query normalization" {
    const gpa = std.testing.allocator;

    // Official AWS SigV4 test vector: GET /?max-keys=2&prefix=J
    const list_res = try sign(gpa, .{
        .method = .GET,
        .path = "/",
        .raw_query = "prefix=J&max-keys=2",
        .host = "examplebucket.s3.amazonaws.com",
        .payload_hash = empty_payload_hash,
        .epoch_secs = 1369353600,
        .creds = .{
            .access_key = "AKIAIOSFODNN7EXAMPLE",
            .secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            .region = "us-east-1",
            .service = "s3",
        },
    });
    try std.testing.expectEqualStrings(
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, " ++
            "SignedHeaders=host;x-amz-content-sha256;x-amz-date, " ++
            "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
        list_res.authorization(),
    );

    const q1 = try buildCanonicalQuery(gpa, "b=2&a=1&prefix=logs/foo&lifecycle");
    defer gpa.free(q1);
    try std.testing.expectEqualStrings("a=1&b=2&lifecycle=&prefix=logs%2Ffoo", q1);

    const q2 = try buildCanonicalQuery(gpa, "prefix=logs%2fbar");
    defer gpa.free(q2);
    const q3 = try buildCanonicalQuery(gpa, "prefix=logs%2Fbar");
    defer gpa.free(q3);
    try std.testing.expectEqualStrings("prefix=logs%2Fbar", q2);
    try std.testing.expectEqualStrings(q2, q3);

    try std.testing.expectEqualStrings(empty_payload_hash, &hashPayloadHex(""));
}

test "canonical headers deduplicate duplicate names and collapse whitespace" {
    const gpa = std.testing.allocator;

    const ch = try buildCanonicalHeaders(gpa, "s3.example.com", "20130524T000000Z", empty_payload_hash, &.{
        .{ .name = "X-Custom", .value = "  foo   \t bar  " },
        .{ .name = "x-custom", .value = " baz " },
    });
    defer gpa.free(ch.canonical_headers);
    defer gpa.free(ch.signed_headers);

    try std.testing.expectEqualStrings("host;x-amz-content-sha256;x-amz-date;x-custom", ch.signed_headers);
    try std.testing.expectEqualStrings(
        "host:s3.example.com\n" ++
            "x-amz-content-sha256:" ++ empty_payload_hash ++ "\n" ++
            "x-amz-date:20130524T000000Z\n" ++
            "x-custom:foo bar,baz\n",
        ch.canonical_headers,
    );
}

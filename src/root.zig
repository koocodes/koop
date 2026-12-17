const std = @import("std");

pub const approval = @import("approval.zig");
pub const audit = @import("audit.zig");
pub const breaker = @import("breaker.zig");
pub const sigv4 = @import("sigv4.zig");

pub const dispatch = struct {
    pub const auth = @import("dispatch/auth.zig");
    pub const config = @import("dispatch/config.zig");
    pub const policy = @import("dispatch/policy.zig");
    pub const proxy = @import("dispatch/proxy.zig");
    pub const upstream = @import("dispatch/upstream.zig");
};

test {
    std.testing.refAllDecls(@This());
    std.testing.refAllDecls(approval);
    std.testing.refAllDecls(audit);
    std.testing.refAllDecls(breaker);
    std.testing.refAllDecls(sigv4);
    std.testing.refAllDecls(dispatch.auth);
    std.testing.refAllDecls(dispatch.config);
    std.testing.refAllDecls(dispatch.policy);
    std.testing.refAllDecls(dispatch.proxy);
    std.testing.refAllDecls(dispatch.upstream);
}

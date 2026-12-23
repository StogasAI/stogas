const std = @import("std");
const native = @import("transport.zig");
fn connect(port: u16) !void {
    const address: std.Io.net.IpAddress = .{ .ip4 = .loopback(port) };
    const stream = try address.connect(std.testing.io, .{ .mode = .stream });
    stream.close(std.testing.io);
}

fn useTransport(port: *u16, interrupted: bool) !void {
    var transport = try native.Transport.init(std.testing.allocator, if (interrupted)
        "{\"environment\":\"staging\",\"security\":\"e2ee\"}"
    else
        "{\"environment\":\"staging\",\"security\":\"tls\"}");
    defer transport.deinit();
    port.* = (try std.Uri.parse(transport.base_url)).port orelse return error.MissingPort;
    try connect(port.*);
    if (interrupted) return error.Interrupted;
}

test "native transport releases its listener on normal return and error" {
    var port: u16 = 0;
    try useTransport(&port, false);
    try std.testing.expectError(error.ConnectionRefused, connect(port));
    try std.testing.expectError(error.Interrupted, useTransport(&port, true));
    try std.testing.expectError(error.ConnectionRefused, connect(port));
    try std.testing.expectError(error.TransportUnavailable, native.Transport.init(std.testing.allocator, "{\"security\":\"unknown\"}"));
}

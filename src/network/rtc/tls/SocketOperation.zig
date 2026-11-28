const std = @import("std");

pub fn run(
    io: std.Io,
    operation: std.Io.Operation,
    timeout: std.Io.Timeout,
) std.Io.OperateTimeoutError!std.Io.Operation.Result {
    return io.operateTimeout(operation, timeout) catch |err| {
        if (err != error.ConcurrencyUnavailable) return err;

        // Windows Threaded cannot time socket operations through Batch.
        const Result = union(enum) {
            operation: std.Io.Cancelable!std.Io.Operation.Result,
            timeout: std.Io.Cancelable!void,
        };

        var buffer: [2]Result = undefined;
        var pending = std.Io.Select(Result).init(io, &buffer);
        defer pending.cancelDiscard();

        try pending.concurrent(.operation, std.Io.operate, .{ io, operation });
        try pending.concurrent(.timeout, std.Io.Timeout.sleep, .{ timeout, io });

        const result = try pending.await();
        if (result == .timeout) {
            try result.timeout;
            return error.Timeout;
        }

        return try result.operation;
    };
}

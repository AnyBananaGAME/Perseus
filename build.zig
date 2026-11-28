const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const mod = b.addModule("Perseus", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const exe = b.addExecutable(.{
        .name = "Perseus",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "Perseus", .module = mod },
            },
        }),
    });
    b.installArtifact(exe);

    const runStep = b.step("run", "Run the app");
    const runCmd = b.addRunArtifact(exe);
    runStep.dependOn(&runCmd.step);
    runCmd.step.dependOn(b.getInstallStep());
    runCmd.addPassthruArgs();

    const modTests = b.addTest(.{
        .root_module = mod,
    });
    const runModTests = b.addRunArtifact(modTests);

    const exeTests = b.addTest(.{
        .root_module = exe.root_module,
    });
    const runExeTests = b.addRunArtifact(exeTests);

    const testStep = b.step("test", "Run tests");
    testStep.dependOn(&runModTests.step);
    testStep.dependOn(&runExeTests.step);
}

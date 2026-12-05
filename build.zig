const std = @import("std");

pub fn build(b: *std.Build) void {
    var targetQuery = b.standardTargetOptionsQueryOnly(.{});
    if (targetQuery.os_tag == .linux and targetQuery.abi == null) {
        targetQuery.abi = .gnu;
        targetQuery.glibc_version = .{ .major = 2, .minor = 28, .patch = 0 };
    }
    const target = b.resolveTargetQuery(targetQuery);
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

    const capiMod = b.createModule(.{
        .root_source_file = b.path("src/capi.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = if (target.result.os.tag == .linux) true else null,
        .imports = &.{
            .{ .name = "Perseus", .module = mod },
        },
    });

    const capiLib = b.addLibrary(.{
        .linkage = .dynamic,
        .name = "perseus",
        .root_module = capiMod,
    });
    const installCapi = b.addInstallArtifact(capiLib, .{});
    const installHeader = b.addInstallFileWithDir(b.path("include/perseus.h"), .header, "perseus.h");

    const capiStep = b.step("capi", "Build the C ABI shared library");
    capiStep.dependOn(&installCapi.step);
    capiStep.dependOn(&installHeader.step);

    const modTests = b.addTest(.{
        .root_module = mod,
    });
    const runModTests = b.addRunArtifact(modTests);

    const exeTests = b.addTest(.{
        .root_module = exe.root_module,
    });
    const runExeTests = b.addRunArtifact(exeTests);

    const capiTests = b.addTest(.{
        .root_module = capiMod,
    });
    const runCapiTests = b.addRunArtifact(capiTests);

    const testStep = b.step("test", "Run tests");
    testStep.dependOn(&runModTests.step);
    testStep.dependOn(&runExeTests.step);
    testStep.dependOn(&runCapiTests.step);
}

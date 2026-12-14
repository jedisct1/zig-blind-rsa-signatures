const std = @import("std");

pub fn build(b: *std.Build) void {
    const optimize = b.standardOptimizeOption(.{});
    const target = b.standardTargetOptions(.{});

    const boringssl_prefix = b.option([]const u8, "boringssl", "Use BoringSSL from this install prefix instead of OpenSSL");

    const openssl_h = b.path("src/openssl.h");
    const ssl_module = if (@hasDecl(std.Build, "addTranslateC")) c: {
        const translate_c = b.addTranslateC(.{
            .root_source_file = openssl_h,
            .target = target,
            .optimize = optimize,
        });

        if (boringssl_prefix) |prefix| {
            translate_c.addSystemIncludePath(.{ .cwd_relative = b.fmt("{s}/include", .{prefix}) });
        } else {
            translate_c.linkSystemLibrary("libcrypto", .{});
        }

        break :c translate_c.createModule();
    } else c: {
        const dep = b.dependency("translate_c", .{});
        const translate_c = lazyImportTranslateC() orelse return;
        const translator: translate_c.Translator = .init(b, dep, .{
            .c_source_file = openssl_h,
            .target = target,
            .optimize = optimize,
            .link_system_libs = if (boringssl_prefix == null) &.{.{ .name = "libcrypto" }} else &.{},
            .default_init = true,
        });

        if (boringssl_prefix) |prefix| {
            translator.addSystemIncludePath(.{ .cwd_relative = b.fmt("{s}/include", .{prefix}) });
        }

        break :c translator.mod;
    };

    const mod = b.addModule("blind_rsa_signatures", .{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "ssl", .module = ssl_module },
        },
    });

    const lib = b.addLibrary(.{
        .name = "blind-rsa-signatures",
        .root_module = mod,
        .linkage = .static,
    });
    b.installArtifact(lib);

    const main_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "ssl", .module = ssl_module },
            },
        }),
    });

    if (boringssl_prefix) |prefix| {
        main_tests.root_module.addLibraryPath(.{ .cwd_relative = b.fmt("{s}/lib", .{prefix}) });
        main_tests.root_module.linkSystemLibrary("crypto", .{ .use_pkg_config = .no });
        main_tests.root_module.linkSystemLibrary("c++", .{ .use_pkg_config = .no });
    } else {
        main_tests.root_module.linkSystemLibrary("libcrypto", .{});
    }

    const run_main_tests = b.addRunArtifact(main_tests);

    const test_step = b.step("test", "Run library tests");
    test_step.dependOn(&run_main_tests.step);
}

// Same as b.lazyImport(@This(), "translate_c"), except that it also works when
// this package is used as a dependency.
// Zig 0.18's lazyImport() returns the wrong build.zig in that case:
// https://codeberg.org/ziglang/zig/issues/37985
fn lazyImportTranslateC() ?type {
    const runner = @import("root");
    const deps = runner.dependencies;
    const own_deps = if (runner.root == @This()) deps.root_deps else for (@typeInfo(deps.packages).@"struct".decl_names) |name| {
        const pkg = @field(deps.packages, name);
        if (@hasDecl(pkg, "build_zig") and pkg.build_zig == @This()) break pkg.deps;
    } else unreachable;
    for (own_deps) |dep| {
        if (std.mem.eql(u8, dep[0], "translate_c")) {
            const pkg = @field(deps.packages, dep[1]);
            return if (@hasDecl(pkg, "build_zig")) pkg.build_zig else null;
        }
    }
    unreachable;
}

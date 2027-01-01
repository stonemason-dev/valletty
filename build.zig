const std = @import("std");
const builtin = @import("builtin");

const BuildZon = struct {
    version: []const u8,
};

fn addVaultCFlags(b: *std.Build, flags: *std.ArrayList([]const u8), os_tag: std.Target.Os.Tag) void {
    flags.append(b.allocator, "-D_POSIX_C_SOURCE=200809L") catch @panic("OOM");
    flags.appendSlice(b.allocator, &.{
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        // Zero used registers on function return and zero-initialize automatic
        // storage to reduce ephemeral stack/register copies. Residual compiler
        // or kernel stack spills remain an honest limit.
        "-fzero-call-used-regs=used-gpr",
        "-ftrivial-auto-var-init=zero",
    }) catch @panic("OOM");
    if (os_tag == .freebsd) {
        flags.append(b.allocator, "-D__BSD_VISIBLE=1") catch @panic("OOM");
    }
}

fn sanitizersSupported(target: std.Build.ResolvedTarget, sanitize: bool) bool {
    return sanitize and builtin.os.tag == .linux and
        target.result.os.tag == .linux and
        target.result.abi == .gnu and
        target.result.cpu.arch == builtin.cpu.arch;
}

fn addSanitizerCFlags(b: *std.Build, flags: *std.ArrayList([]const u8)) void {
    flags.appendSlice(b.allocator, &.{
        "-fsanitize=undefined",
        "-fno-sanitize-trap=undefined",
        "-Xclang",
        "-fsanitize=address",
        "-fno-omit-frame-pointer",
    }) catch @panic("OOM");
}

fn addSanitizerRuntimeObjects(b: *std.Build, module: *std.Build.Module) void {
    // Resolve the sanitizer runtimes only when a sanitized development target
    // is actually built. Plain release `zig build`/`zig build install` do not
    // execute this step and never resolve host compilers from PATH. Zig does
    // not bundle an ASan runtime, so sanitized development builds ask the host
    // C compiler driver (cc/gcc/clang) for the runtime libraries.
    const run = b.addSystemCommand(&.{
        "sh",
        "-c",
        \\set -eu
        \\for spec in "libasan.so:$1" "libubsan.so:$2"; do
        \\  name=${spec%%:*}
        \\  out=${spec#*:}
        \\  found=
        \\  for compiler in cc gcc clang; do
        \\    path=$("$compiler" -print-file-name="$name" 2>/dev/null || true)
        \\    case "$path" in
        \\      /*) found=$path; break ;;
        \\    esac
        \\  done
        \\  if [ -z "$found" ]; then
        \\    echo "error: $name not found; install the GCC or Clang runtime library" >&2
        \\    exit 1
        \\  fi
        \\  cp "$found" "$out"
        \\done
        ,
        "sh",
    });
    module.addObjectFile(run.addOutputFileArg("libasan.so"));
    module.addObjectFile(run.addOutputFileArg("libubsan.so"));
}

fn addVaultCrypto(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
) *std.Build.Step.Compile {
    const crypto_mod = b.createModule(.{
        .root_source_file = b.path("src/crypto_zig.zig"),
        .target = target,
        .optimize = optimize,
        .pic = true,
    });
    return b.addLibrary(.{
        .linkage = .static,
        .name = "cvcrypto",
        .root_module = crypto_mod,
    });
}

fn readBuildZon(b: *std.Build) BuildZon {
    const file = b.root.openFile(b.graph.io, "build.zig.zon", .{}) catch |err| {
        std.debug.print("error: cannot open build.zig.zon: {t}\n", .{err});
        @panic("cannot read build.zig.zon");
    };
    defer file.close(b.graph.io);
    var read_buf: [4096]u8 = undefined;
    var file_reader = file.reader(b.graph.io, &read_buf);
    const source = file_reader.interface.allocRemainingAlignedSentinel(
        b.allocator,
        .limited(1 << 20),
        .of(u8),
        0,
    ) catch |err| {
        std.debug.print("error: cannot read build.zig.zon: {t}\n", .{err});
        @panic("cannot read build.zig.zon");
    };
    var diagnostics: std.zon.parse.Diagnostics = undefined;
    const zon = std.zon.parse.fromSlice(BuildZon, .{
        .gpa = b.allocator,
        .arena = b.allocator,
        .source = source,
        .diagnostics = &diagnostics,
        .ignore_unknown_fields = true,
    }) catch {
        @panic("cannot parse build.zig.zon");
    };
    return .{ .version = zon.version };
}

fn gitVersion(b: *std.Build) []const u8 {
    const head = std.process.run(b.allocator, b.graph.io, .{
        .argv = &.{ "git", "rev-parse", "HEAD" },
        .cwd = .{ .dir = b.root.root_dir.handle },
        .stderr_limit = .limited(4096),
    }) catch return "unknown";
    if (!head.term.success()) return "unknown";
    const full_hash = std.mem.trim(u8, head.stdout, " \t\r\n");
    if (full_hash.len == 0) return "unknown";
    const status = std.process.run(b.allocator, b.graph.io, .{
        .argv = &.{ "git", "status", "--porcelain", "--untracked-files=normal", "--", "." },
        .cwd = .{ .dir = b.root.root_dir.handle },
        .stderr_limit = .limited(4096),
    }) catch return b.fmt("{s}-dirty", .{full_hash});
    if (!status.term.success()) return b.fmt("{s}-dirty", .{full_hash});
    if (std.mem.trim(u8, status.stdout, " \t\r\n").len != 0) {
        return b.fmt("{s}-dirty", .{full_hash});
    }
    return full_hash;
}

fn addVaultExecutable(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
    sanitize: bool,
    debug_symbols: bool,
    version: []const u8,
) *std.Build.Step.Compile {
    const crypto_lib = addVaultCrypto(b, target, optimize);

    var c_flags: std.ArrayList([]const u8) = .empty;
    defer c_flags.deinit(b.allocator);
    const os_tag = target.result.os.tag;
    addVaultCFlags(b, &c_flags, os_tag);
    if (os_tag == .linux or os_tag == .freebsd) {
        c_flags.append(b.allocator, "-fPIE") catch @panic("OOM");
    }
    if (sanitizersSupported(target, sanitize)) {
        addSanitizerCFlags(b, &c_flags);
    }

    var sources: std.ArrayList([]const u8) = .empty;
    defer sources.deinit(b.allocator);
    sources.appendSlice(b.allocator, &.{
        "main.c",
        "credential.c",
        "crypto.c",
        "pathkey.c",
        "age.c",
        "envfile.c",
        "vault.c",
        "platform.c",
        "secure.c",
        "env_block.c",
        "agent_core.c",
        "crypto_zig.c",
    }) catch @panic("OOM");
    if (os_tag == .windows) {
        sources.append(b.allocator, "agent_win.c") catch @panic("OOM");
    } else {
        sources.append(b.allocator, "agent.c") catch @panic("OOM");
    }

    const exe_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .pic = true,
        .strip = !debug_symbols,
    });
    exe_mod.addCSourceFiles(.{
        .root = b.path("src"),
        .files = sources.items,
        .flags = c_flags.items,
    });
    exe_mod.addIncludePath(b.path("src"));
    exe_mod.addCMacro("CV_BUILD_VERSION", b.fmt("\"{s}\"", .{version}));
    exe_mod.linkLibrary(crypto_lib);
    if (sanitizersSupported(target, sanitize)) {
        addSanitizerRuntimeObjects(b, exe_mod);
    }
    if (os_tag == .windows) {
        exe_mod.linkSystemLibrary("bcrypt", .{});
        exe_mod.linkSystemLibrary("advapi32", .{});
    }

    const exe = b.addExecutable(.{
        .name = "valletty",
        .root_module = exe_mod,
    });
    if (os_tag == .linux or os_tag == .freebsd) {
        exe.pie = true;
    }
    return exe;
}

fn addFuzzTests(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
    sanitize: bool,
) *std.Build.Step.Compile {
    const os_tag = target.result.os.tag;
    const crypto_lib = addVaultCrypto(b, target, optimize);

    var c_flags: std.ArrayList([]const u8) = .empty;
    defer c_flags.deinit(b.allocator);
    addVaultCFlags(b, &c_flags, os_tag);
    // Zig's built-in fuzzer expects Zig's PC-table section format, so C
    // sources are kept out of coverage instrumentation. The Zig harness still
    // drives the C parsers with coverage-guided inputs and sanitizers.
    c_flags.append(b.allocator, "-fno-sanitize-coverage=inline-8bit-counters,pc-table,trace-cmp") catch @panic("OOM");
    if (sanitizersSupported(target, sanitize)) {
        addSanitizerCFlags(b, &c_flags);
    }

    const fuzz_mod = b.createModule(.{
        .root_source_file = b.path("tests/fuzz.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .pic = true,
    });
    fuzz_mod.addCSourceFiles(.{
        .root = b.path("."),
        .files = &.{
            "tests/fuzz_shim.c",
            "src/credential.c",
            "src/pathkey.c",
            "src/agent_core.c",
            "src/crypto.c",
            "src/platform.c",
            "src/secure.c",
            "src/crypto_zig.c",
        },
        .flags = c_flags.items,
    });
    fuzz_mod.addIncludePath(b.path("src"));
    fuzz_mod.linkLibrary(crypto_lib);
    if (sanitizersSupported(target, sanitize)) {
        addSanitizerRuntimeObjects(b, fuzz_mod);
    }
    if (os_tag == .windows) {
        fuzz_mod.linkSystemLibrary("bcrypt", .{});
        fuzz_mod.linkSystemLibrary("advapi32", .{});
    }

    return b.addTest(.{ .root_module = fuzz_mod });
}

pub fn build(b: *std.Build) void {
    // The version embeds the full git hash and dirty state, which are not
    // tracked build inputs, so recompute the build configuration each run.
    b.graph.poisonCache();
    const zon = readBuildZon(b);
    const sanitize_option = b.option(
        bool,
        "sanitize",
        "Enable ASan and UBSan on native Linux GNU targets (default: false for the executable and unit tests, true for fuzzing)",
    );
    const debug_symbols = b.option(
        bool,
        "debug_symbols",
        "Keep debug info and symbols in the release executable (default: false)",
    ) orelse false;
    const version_option = b.option(
        []const u8,
        "version",
        "Override the compiled version string (default: v<zon version>-<full git hash>[-dirty])",
    );
    const executable_sanitize = sanitize_option orelse false;
    const test_sanitize = sanitize_option orelse false;
    const dev_sanitize = sanitize_option orelse true;
    var default_query: std.Target.Query = .{};
    if (builtin.os.tag == .linux) {
        default_query.abi = if (executable_sanitize) .gnu else .musl;
    } else if (builtin.os.tag == .windows) {
        default_query.abi = .gnu;
    }
    // Default native builds target the native CPU model. Explicit cross-target
    // builds keep that target's generic CPU baseline.
    default_query.cpu_model = .native;
    const target_query = b.standardTargetOptionsQueryOnly(.{ .default_target = default_query });
    const default_target_selected = target_query.eql(default_query);
    const target = b.resolveTargetQuery(target_query);
    // Development tests and fuzzing use the host GNU-ABI target when the
    // default native production target is selected so sanitizers are
    // available, while the production executable stays static musl.
    const dev_target = if (default_target_selected) b.graph.host else target;
    const optimize = b.option(
        std.builtin.Optimize,
        "optimize",
        "Prioritize performance, safety, or binary size (default: ReleaseSafe)",
    ) orelse .safe;

    const version = version_option orelse b.fmt("v{s}-{s}", .{ zon.version, gitVersion(b) });
    const exe = addVaultExecutable(b, target, optimize, executable_sanitize, debug_symbols, version);
    const install_artifact = b.addInstallArtifact(exe, .{ .pdb_dir = .disabled });
    b.getInstallStep().dependOn(&install_artifact.step);

    // Default `zig build` only copies the executable into the Zig install
    // prefix (zig-out by default). `zig build install` additionally installs
    // into the user-local prefix on a native build.
    const build_step = b.step("build", "Build artifacts into the Zig install prefix");
    build_step.dependOn(&install_artifact.step);
    b.default_step = build_step;

    // Also install into the user-local prefix on `zig build install` for a
    // native build. Explicit --prefix still installs through the normal Zig
    // artifact step.
    const os_tag = target.result.os.tag;
    const exe_name = if (os_tag == .windows)
        "valletty.exe"
    else
        "valletty";
    if (os_tag == builtin.os.tag) {
        if (builtin.os.tag == .windows) {
            // The explicit native install step intentionally uses the host OS
            // shell (powershell.exe) to copy into %USERPROFILE%\.local\bin.
            // Plain `zig build` and cross-target builds never run this step.
            const script =
                "& { param([string]$src,[string]$name) " ++
                "$d = Join-Path $env:USERPROFILE '.local\\bin'; " ++
                "New-Item -ItemType Directory -Force -Path $d | Out-Null; " ++
                "$dest = Join-Path $d $name; " ++
                "Copy-Item -Force -LiteralPath $src -Destination $dest; " ++
                "$shown = $dest.Replace('\\', '/'); " ++
                "Write-Output ('installed ' + $shown); " ++
                "Write-Output 'Configure git with:'; " ++
                "Write-Output ('  git config --global credential.helper ''' + $shown.Replace(\"'\", \"''\") + ''''); " ++
                "Write-Output '  git config --global credential.useHttpPath true' }";
            const install_home = b.addSystemCommand(&.{
                "powershell.exe",
                "-NoProfile",
                "-Command",
                script,
            });
            install_home.addFileArg(exe.getEmittedBin());
            install_home.addArg(exe_name);
            b.getInstallStep().dependOn(&install_home.step);
        } else {
            // The explicit native install step intentionally uses the host OS
            // shell (sh) to copy into ~/.local/bin. Plain `zig build` and
            // cross-target builds never run this step.
            const script =
                \\set -eu; d="$HOME/.local/bin"; mkdir -p "$d"; t="$d/.$2.$$.tmp"; trap 'rm -f "$t"' EXIT HUP INT TERM; cp "$1" "$t"; chmod 755 "$t"; mv -f "$t" "$d/$2"; trap - EXIT HUP INT TERM; esc=$(printf '%s' "$d/$2" | sed "s/'/'\\\\''/g"); printf 'installed %s\nConfigure git with:\n  git config --global credential.helper '\''%s'\''\n  git config --global credential.useHttpPath true\n' "$d/$2" "$esc"
            ;
            const install_home = b.addSystemCommand(&.{
                "sh",
                "-c",
                script,
                "sh",
            });
            install_home.addFileArg(exe.getEmittedBin());
            install_home.addArg(exe_name);
            b.getInstallStep().dependOn(&install_home.step);
        }
    }

    const test_step = b.step("test", "Run the in-process unit test suite");
    const test_sanitize_supported = sanitizersSupported(dev_target, test_sanitize);
    const test_options = b.addOptions();
    test_options.addOption(bool, "sanitized", test_sanitize_supported);
    const test_mod = b.createModule(.{
        .root_source_file = b.path("tests/unit_tests.zig"),
        .target = dev_target,
        .optimize = optimize,
        .link_libc = true,
        .pic = true,
        .imports = &.{.{ .name = "build_options", .module = test_options.createModule() }},
    });
    var test_c_flags: std.ArrayList([]const u8) = .empty;
    defer test_c_flags.deinit(b.allocator);
    addVaultCFlags(b, &test_c_flags, dev_target.result.os.tag);
    test_c_flags.append(b.allocator, "-DCV_TEST_HOOKS=1") catch @panic("OOM");
    if (test_sanitize_supported) {
        addSanitizerCFlags(b, &test_c_flags);
    }
    var test_sources: std.ArrayList([]const u8) = .empty;
    defer test_sources.deinit(b.allocator);
    test_sources.appendSlice(b.allocator, &.{
        "src/env_block.c",
        "src/credential.c",
        "src/pathkey.c",
        "src/age.c",
        "src/envfile.c",
        "src/agent_core.c",
        "src/secure.c",
        "src/crypto.c",
        "src/crypto_zig.c",
        "src/platform.c",
        "tests/secure_test_shim.c",
        "tests/inmemory_test_shim.c",
        "tests/main_test_shim.c",
    }) catch @panic("OOM");
    if (dev_target.result.os.tag == .windows) {
        test_sources.append(b.allocator, "src/agent_win.c") catch @panic("OOM");
    } else {
        test_sources.append(b.allocator, "src/agent.c") catch @panic("OOM");
    }
    test_mod.addCSourceFiles(.{
        .root = b.path("."),
        .files = test_sources.items,
        .flags = test_c_flags.items,
    });
    test_mod.addCMacro("CV_BUILD_VERSION", b.fmt("\"{s}\"", .{version}));
    test_mod.addIncludePath(b.path("src"));
    test_mod.linkLibrary(addVaultCrypto(b, dev_target, optimize));
    if (test_sanitize_supported) {
        addSanitizerRuntimeObjects(b, test_mod);
    }
    if (dev_target.result.os.tag == .windows) {
        test_mod.linkSystemLibrary("bcrypt", .{});
        test_mod.linkSystemLibrary("advapi32", .{});
    }
    const tests = b.addTest(.{ .root_module = test_mod });
    const run_tests = b.addRunArtifact(tests);
    run_tests.setCwd(b.path("."));
    test_step.dependOn(&run_tests.step);

    const crypto_unit_mod = b.createModule(.{
        .root_source_file = b.path("src/crypto_zig.zig"),
        .target = dev_target,
        .optimize = optimize,
        .pic = true,
    });
    const crypto_unit_tests = b.addTest(.{ .root_module = crypto_unit_mod });
    const run_crypto_unit = b.addRunArtifact(crypto_unit_tests);
    test_step.dependOn(&run_crypto_unit.step);

    const test_build_step = b.step("test-build", "Build the test suite for the selected target");
    test_build_step.dependOn(&tests.step);
    test_build_step.dependOn(&crypto_unit_tests.step);

    const fuzz_tests = addFuzzTests(b, dev_target, optimize, dev_sanitize);
    const run_fuzz = b.addRunArtifact(fuzz_tests);
    run_fuzz.setCwd(b.path("."));
    const fuzz_step = b.step("fuzz", "Fuzz parsers with the Zig built-in fuzzer");
    fuzz_step.dependOn(&run_fuzz.step);

    const fuzz_build_step = b.step("fuzz-build", "Build the fuzz suite for the selected target");
    fuzz_build_step.dependOn(&fuzz_tests.step);
}

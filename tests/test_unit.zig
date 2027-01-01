const std = @import("std");
const builtin = @import("builtin");
const c = std.c;
const testing = std.testing;
const build_options = @import("build_options");

extern "c" fn cv_env_block_size(block: [*]const u8) usize;
extern "c" fn cv_env_block_has(block: [*]const u8, name: [*]const u8) c_int;
extern "c" fn cv_env_block_filter_size(block: [*]const u8, name: [*]const u8) usize;
extern "c" fn cv_env_block_filter(block: [*]const u8, name: [*]const u8, out: [*]u8, out_size: usize) c_int;
extern "c" fn cv_env_block_wipe(block: [*]u8) void;

const passphrase_var = "VALLETTY_PASSPHRASE";

test "legacy passphrase environment variable is not read" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const old_name: [:0]const u8 = "GIT_CREDENTIAL_VAULT_PASSPHRASE";
    defer _ = unsetenv(old_name.ptr);
    try testing.expectEqual(@as(c_int, 0), setenv(old_name.ptr, "old-secret", 1));
    try testing.expectEqual(@as(c_int, 0), cv_env_passphrase_explicit());
    var out: [128]u8 = undefined;
    var err: [128]u8 = undefined;
    @memset(&err, 0);
    try testing.expectEqual(@as(c_int, 1), cv_env_take_passphrase(&out, out.len, &err, err.len));
}

test "env block detects passphrase names case-insensitively" {
    const mixed = "PATH=C:\\bin\x00Valletty_Passphrase=secret\x00HOME=C:\\user\x00\x00";
    const absent = "PATH=C:\\bin\x00HOME=C:\\user\x00\x00";
    const prefix = "VALLETTY_PASSPHRASE_OTHER=value\x00\x00";

    try testing.expectEqual(@as(c_int, 1), cv_env_block_has(mixed, passphrase_var));
    try testing.expectEqual(@as(c_int, 0), cv_env_block_has(absent, passphrase_var));
    try testing.expectEqual(@as(c_int, 0), cv_env_block_has(prefix, passphrase_var));
}

test "env block filter omits passphrase entries and preserves the rest" {
    const block = "PATH=C:\\bin\x00VALLETTY_PASSPHRASE=secret\x00" ++
        "valletty_passphrase=other\x00HOME=C:\\user\x00\x00";
    const needed = cv_env_block_filter_size(block, passphrase_var);
    var out: [256]u8 = undefined;

    try testing.expect(needed <= out.len);
    try testing.expectEqual(@as(c_int, 0), cv_env_block_filter(block, passphrase_var, &out, needed));
    try testing.expectEqualStrings(
        "PATH=C:\\bin\x00HOME=C:\\user\x00\x00\x00",
        out[0..needed],
    );
    try testing.expect(std.mem.indexOf(u8, out[0..needed], "secret") == null);
    try testing.expectEqual(@as(c_int, -1), cv_env_block_filter(block, passphrase_var, &out, needed - 1));
}

test "env block wipe clears the full block including the passphrase" {
    var block = [_]u8{
        'P', 'A', 'T', 'H', '=', 'x', 0,
        'G', 'I', 'T', '_', 'C', 'R', 'E',
        'D', 'E', 'N', 'T', 'I', 'A', 'L',
        '_', 'V', 'A', 'U', 'L', 'T', '_',
        'P', 'A', 'S', 'S', 'P', 'H', 'R',
        'A', 'S', 'S', 'E', '=', 's', 'e',
        'c', 'r', 'e', 't', 0,   'H', 'O',
        'M', 'E', '=', 'y', 0,   0,
    };
    try testing.expect(cv_env_block_size(&block) <= block.len);
    cv_env_block_wipe(&block);
    for (block) |b| {
        try testing.expectEqual(@as(u8, 0), b);
    }
}

const Arena = opaque {};

extern "c" fn cv_test_arena_new(limit: usize) ?*Arena;
extern "c" fn cv_test_arena_delete(arena: *Arena) void;
extern "c" fn cv_test_arena_alloc(arena: *Arena, size: usize, out: *?[*]u8, err: [*]u8, err_size: usize) c_int;
extern "c" fn cv_test_arena_alloc_locked(arena: *Arena, size: usize, out: *?[*]u8, err: [*]u8, err_size: usize) c_int;
extern "c" fn cv_test_arena_alloc_fallback(arena: *Arena, size: usize, out: *?[*]u8, err: [*]u8, err_size: usize) c_int;
extern "c" fn cv_test_arena_alloc_ordinary(arena: *Arena, size: usize, out: *?[*]u8, err: [*]u8, err_size: usize) c_int;
extern "c" fn cv_test_arena_free(arena: *Arena, ptr: ?[*]u8) void;
extern "c" fn cv_test_arena_degraded(arena: *Arena) c_int;
extern "c" fn cv_test_arena_release(arena: *Arena) void;
extern "c" fn cv_test_arena_used(arena: *Arena) usize;
extern "c" fn cv_test_arena_observe_reset() void;
extern "c" fn cv_test_arena_observe_clear() void;
extern "c" fn cv_test_arena_wipe_calls() c_int;
extern "c" fn cv_test_arena_wipe_nonzero() c_int;
extern "c" fn cv_test_crypto_failure_wipe() c_int;

test "secret arena allocates page-rounded bounded memory and wipes on release" {
    const arena = cv_test_arena_new(8 * 1024) orelse return error.TestUnexpectedResult;
    defer cv_test_arena_delete(arena);
    cv_test_arena_observe_reset();
    defer cv_test_arena_observe_clear();

    var err: [256]u8 = undefined;
    @memset(&err, 0);
    var p1: ?[*]u8 = null;
    var p2: ?[*]u8 = null;
    try testing.expectEqual(@as(c_int, 0), cv_test_arena_alloc(arena, 64, &p1, &err, err.len));
    try testing.expect(p1 != null);
    try testing.expect(cv_test_arena_used(arena) >= 4096);
    @memset(p1.?[0..64], 0x5a);
    try testing.expectEqual(@as(c_int, 0), cv_test_arena_alloc(arena, 128, &p2, &err, err.len));
    try testing.expect(p2 != null);
    try testing.expect(p1.? != p2.?);
    @memset(p2.?[0..128], 0xa5);

    cv_test_arena_free(arena, p1.?);
    try testing.expect(cv_test_arena_used(arena) >= 4096);
    try testing.expect(cv_test_arena_wipe_calls() >= 1);
    try testing.expectEqual(@as(c_int, 0), cv_test_arena_wipe_nonzero());
    try testing.expectEqual(@as(u8, 0xa5), p2.?[0]);

    var p3: ?[*]u8 = null;
    @memset(&err, 0);
    try testing.expectEqual(@as(c_int, -1), cv_test_arena_alloc(arena, 8192, &p3, &err, err.len));
    try testing.expect(p3 == null);
    try testing.expect(std.mem.indexOf(u8, &err, "limit") != null);

    var p0: ?[*]u8 = null;
    try testing.expectEqual(@as(c_int, -1), cv_test_arena_alloc(arena, 0, &p0, &err, err.len));
    try testing.expect(p0 == null);

    cv_test_arena_release(arena);
    try testing.expectEqual(@as(usize, 0), cv_test_arena_used(arena));
    try testing.expectEqual(@as(c_int, 0), cv_test_arena_wipe_nonzero());
    try testing.expect(cv_test_arena_wipe_calls() >= 2);
}

test "secret arena raises Windows working-set limit for scrypt workspace" {
    if (builtin.os.tag != .windows) return error.SkipZigTest;
    const scrypt_size = 32 * 1024 * 1024;
    const arena = cv_test_arena_new(40 * 1024 * 1024) orelse return error.TestUnexpectedResult;
    defer cv_test_arena_delete(arena);

    var err: [256]u8 = undefined;
    @memset(&err, 0);
    var p: ?[*]u8 = null;
    try testing.expectEqual(@as(c_int, 0), cv_test_arena_alloc_fallback(arena, scrypt_size, &p, &err, err.len));
    try testing.expect(p != null);
    p.?[0] = 0x5a;
    p.?[scrypt_size - 1] = 0xa5;
    try testing.expectEqual(@as(u8, 0x5a), p.?[0]);
    try testing.expectEqual(@as(u8, 0xa5), p.?[scrypt_size - 1]);
    cv_test_arena_free(arena, p);
}

test "small secrets fail closed and only fallback buffers use ordinary memory" {
    if (builtin.os.tag != .linux and builtin.os.tag != .freebsd) return error.SkipZigTest;
    if (build_options.sanitized) return error.SkipZigTest;
    if (c.geteuid() == 0) return error.SkipZigTest;
    var old: std.posix.rlimit = undefined;
    if (c.getrlimit(.MEMLOCK, &old) != 0) return error.SkipZigTest;
    const zero = std.posix.rlimit{ .cur = 0, .max = old.max };
    if (c.setrlimit(.MEMLOCK, &zero) != 0) return error.SkipZigTest;
    defer _ = c.setrlimit(.MEMLOCK, &old);

    const arena = cv_test_arena_new(40 * 1024 * 1024) orelse return error.TestUnexpectedResult;
    defer cv_test_arena_delete(arena);
    cv_test_arena_observe_reset();
    defer cv_test_arena_observe_clear();

    var err: [256]u8 = undefined;
    @memset(&err, 0);
    var small: ?[*]u8 = null;
    try testing.expectEqual(@as(c_int, -1), cv_test_arena_alloc(arena, 64, &small, &err, err.len));
    try testing.expect(small == null);
    try testing.expect(std.mem.indexOf(u8, &err, "RLIMIT_MEMLOCK") != null or
        std.mem.indexOf(u8, &err, "working-set") != null);
    try testing.expectEqual(@as(usize, 0), cv_test_arena_used(arena));

    var locked: ?[*]u8 = null;
    @memset(&err, 0);
    try testing.expectEqual(@as(c_int, -1), cv_test_arena_alloc_locked(arena, 64, &locked, &err, err.len));
    try testing.expect(locked == null);
    try testing.expectEqual(@as(usize, 0), cv_test_arena_used(arena));

    var fallback: ?[*]u8 = null;
    @memset(&err, 0);
    try testing.expectEqual(@as(c_int, 0), cv_test_arena_alloc_fallback(arena, 64, &fallback, &err, err.len));
    try testing.expect(fallback != null);
    try testing.expect(err[0] == 0);
    try testing.expect(cv_test_arena_degraded(arena) != 0);
    @memset(fallback.?[0..64], 0xa5);
    cv_test_arena_free(arena, fallback);
    try testing.expectEqual(@as(usize, 0), cv_test_arena_used(arena));
    try testing.expect(cv_test_arena_wipe_calls() >= 1);
    try testing.expectEqual(@as(c_int, 0), cv_test_arena_wipe_nonzero());

    var ordinary: ?[*]u8 = null;
    @memset(&err, 0);
    try testing.expectEqual(@as(c_int, 0), cv_test_arena_alloc_ordinary(arena, 64, &ordinary, &err, err.len));
    try testing.expect(ordinary != null);
    cv_test_arena_free(arena, ordinary);
    try testing.expectEqual(@as(usize, 0), cv_test_arena_used(arena));
}

test "small secrets share one locked buffer and large fallback is wiped" {
    const arena = cv_test_arena_new(40 * 1024 * 1024) orelse return error.TestUnexpectedResult;
    defer cv_test_arena_delete(arena);
    cv_test_arena_observe_reset();
    defer cv_test_arena_observe_clear();

    var err: [256]u8 = undefined;
    @memset(&err, 0);
    var a: ?[*]u8 = null;
    var b: ?[*]u8 = null;
    try testing.expectEqual(@as(c_int, 0), cv_test_arena_alloc(arena, 32, &a, &err, err.len));
    try testing.expectEqual(@as(c_int, 0), cv_test_arena_alloc(arena, 32, &b, &err, err.len));
    try testing.expect(a != null and b != null);
    try testing.expectEqual(@as(usize, 4096), cv_test_arena_used(arena));
    @memset(a.?[0..32], 0x11);
    @memset(b.?[0..32], 0x22);
    cv_test_arena_free(arena, a);
    try testing.expectEqual(@as(u8, 0x22), b.?[0]);
    cv_test_arena_free(arena, b);
    try testing.expectEqual(@as(usize, 0), cv_test_arena_used(arena));
    try testing.expect(cv_test_arena_wipe_calls() >= 2);
    try testing.expectEqual(@as(c_int, 0), cv_test_arena_wipe_nonzero());

    var large: ?[*]u8 = null;
    const size = 32 * 1024 * 1024;
    @memset(&err, 0);
    try testing.expectEqual(@as(c_int, 0), cv_test_arena_alloc_fallback(arena, size, &large, &err, err.len));
    try testing.expect(large != null);
    @memset(large.?[0..size], 0x5a);
    cv_test_arena_free(arena, large);
    try testing.expectEqual(@as(usize, 0), cv_test_arena_used(arena));
    try testing.expectEqual(@as(c_int, 0), cv_test_arena_wipe_nonzero());
}

test "crypto failure paths wipe arena secrets before release" {
    try testing.expectEqual(@as(c_int, 0), cv_test_crypto_failure_wipe());
}

extern "c" fn cv_env_take_passphrase(out: [*]u8, out_size: usize, err: [*]u8, err_size: usize) c_int;
extern "c" fn cv_env_passphrase_explicit() c_int;
extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
extern "c" fn getenv(name: [*:0]const u8) ?[*:0]const u8;
extern "c" fn unsetenv(name: [*:0]const u8) c_int;

test "secret arena supports many concurrent protocol slots" {
    const arena = cv_test_arena_new(4 * 1024 * 1024) orelse return error.TestUnexpectedResult;
    defer cv_test_arena_delete(arena);
    var ptrs: [96]?[*]u8 = undefined;
    for (&ptrs) |*p| p.* = null;
    var err: [256]u8 = undefined;
    for (&ptrs) |*p| {
        @memset(&err, 0);
        try testing.expectEqual(@as(c_int, 0), cv_test_arena_alloc(arena, 64, p, &err, err.len));
        try testing.expect(p.* != null);
    }
    for (ptrs) |p| cv_test_arena_free(arena, p);
    try testing.expectEqual(@as(usize, 0), cv_test_arena_used(arena));
}

fn testEnvironmentPassphraseScrub() !void {
    const name: [:0]const u8 = "VALLETTY_PASSPHRASE";
    const value: [:0]const u8 = "env-secret-passphrase";
    const arena = cv_test_arena_new(64 * 1024) orelse return error.TestUnexpectedResult;
    defer cv_test_arena_delete(arena);
    defer _ = unsetenv(name.ptr);

    var buf: ?[*]u8 = null;
    var err: [256]u8 = undefined;
    @memset(&err, 0);
    try testing.expectEqual(@as(c_int, 0), cv_test_arena_alloc(arena, 1024, &buf, &err, err.len));
    try testing.expectEqual(@as(c_int, 0), setenv(name.ptr, value.ptr, 1));
    try testing.expectEqual(@as(c_int, 0), cv_env_take_passphrase(buf.?, 1024, &err, err.len));
    try testing.expect(getenv(name.ptr) == null);
    try testing.expectEqualStrings("env-secret-passphrase", std.mem.sliceTo(buf.?[0..1024], 0));

    // Invalid CR/LF/CRLF values still scrub the process environment before failing.
    try testing.expectEqual(@as(c_int, 0), setenv(name.ptr, "bad-value\rlf", 1));
    try testing.expectEqual(@as(c_int, -1), cv_env_take_passphrase(buf.?, 1024, &err, err.len));
    try testing.expect(getenv(name.ptr) == null);
    try testing.expect(std.mem.indexOf(u8, std.mem.sliceTo(&err, 0), "CR or LF") != null);
    try testing.expectEqual(@as(c_int, 0), setenv(name.ptr, "bad-value\nlf", 1));
    try testing.expectEqual(@as(c_int, -1), cv_env_take_passphrase(buf.?, 1024, &err, err.len));
    try testing.expect(getenv(name.ptr) == null);
    try testing.expect(std.mem.indexOf(u8, std.mem.sliceTo(&err, 0), "CR or LF") != null);
    try testing.expectEqual(@as(c_int, 0), setenv(name.ptr, "bad-value\r\ncrlf", 1));
    try testing.expectEqual(@as(c_int, -1), cv_env_take_passphrase(buf.?, 1024, &err, err.len));
    try testing.expect(getenv(name.ptr) == null);
    try testing.expect(std.mem.indexOf(u8, std.mem.sliceTo(&err, 0), "CR or LF") != null);

    // Overlong values also scrub the variable and fail with too long.
    var long_buf: [2049]u8 = undefined;
    @memset(long_buf[0..2048], 'L');
    long_buf[2048] = 0;
    try testing.expectEqual(@as(c_int, 0), setenv(name.ptr, long_buf[0..2048 :0].ptr, 1));
    try testing.expectEqual(@as(c_int, -1), cv_env_take_passphrase(buf.?, 1024, &err, err.len));
    try testing.expect(getenv(name.ptr) == null);
    try testing.expect(std.mem.indexOf(u8, std.mem.sliceTo(&err, 0), "too long") != null);
}

extern "c" fn cv_test_agent_protocol_secret_wipe() c_int;
extern "c" fn cv_test_git_read_fd_arena_secret() c_int;

test "agent protocol request and reply secret buffers wipe on clear" {
    try testing.expectEqual(@as(c_int, 0), cv_test_agent_protocol_secret_wipe());
}

test "helper credential input parses in locked arena and wipes" {
    try testing.expectEqual(@as(c_int, 0), cv_test_git_read_fd_arena_secret());
}

test "environment passphrase is copied to locked memory then unset" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    try testEnvironmentPassphraseScrub();
}

extern "c" fn cv_test_agent_proof_vectors() c_int;
extern "c" fn cv_test_agent_proof_parsing() c_int;

test "agent proof tags use exact framed inputs and key domain separation" {
    try testing.expectEqual(@as(c_int, 0), cv_test_agent_proof_vectors());
}

test "agent proof and grant wire formats parse canonically" {
    try testing.expectEqual(@as(c_int, 0), cv_test_agent_proof_parsing());
}

extern "c" fn cv_test_arena_alloc_map(arena: *Arena, size: usize, out: *?[*]u8, map_size: *usize, err: [*]u8, err_size: usize) c_int;
extern "c" fn cv_test_arena_free_checked(arena: *Arena, ptr: ?[*]u8) c_int;
extern "c" fn cv_test_arena_fail_alloc_after(successful_allocs: c_int) void;
extern "c" fn cv_test_arena_invalid_free_count() c_int;
extern "c" fn cv_test_arena_reset_invalid_free_count() void;
extern "c" fn cv_test_arena_invalid_free_safe() c_int;
extern "c" fn cv_test_agent_buffer_requires_arena() c_int;
extern "c" fn cv_test_proof_alloc_failure() c_int;
extern "c" fn cv_test_protocol_alloc_failure() c_int;

test "secret arena returns map size directly and detects invalid frees" {
    const arena = cv_test_arena_new(8 * 1024) orelse return error.TestUnexpectedResult;
    defer cv_test_arena_delete(arena);
    cv_test_arena_reset_invalid_free_count();

    var err: [256]u8 = undefined;
    @memset(&err, 0);
    var p: ?[*]u8 = null;
    var map_size: usize = 0;
    try testing.expectEqual(@as(c_int, 0), cv_test_arena_alloc_map(arena, 64, &p, &map_size, &err, err.len));
    try testing.expect(p != null);
    try testing.expect(map_size >= 4096);
    try testing.expectEqual(map_size, cv_test_arena_used(arena));
    try testing.expectEqual(@as(c_int, 0), cv_test_arena_free_checked(arena, p));
    try testing.expectEqual(@as(c_int, -1), cv_test_arena_free_checked(arena, p));
    try testing.expectEqual(@as(c_int, 1), cv_test_arena_invalid_free_count());
    try testing.expectEqual(@as(usize, 0), cv_test_arena_used(arena));

    cv_test_arena_fail_alloc_after(0);
    var failed: ?[*]u8 = null;
    try testing.expectEqual(@as(c_int, -1), cv_test_arena_alloc(arena, 64, &failed, &err, err.len));
    cv_test_arena_fail_alloc_after(-1);
    try testing.expect(failed == null);
    try testing.expectEqual(@as(usize, 0), cv_test_arena_used(arena));
}

test "secret arena invalid and double free stay safe under test hooks" {
    try testing.expectEqual(@as(c_int, 0), cv_test_arena_invalid_free_safe());
}

test "agent protocol buffers require locked arena storage" {
    try testing.expectEqual(@as(c_int, 0), cv_test_agent_buffer_requires_arena());
}

test "agent proof allocation failures release all arena slots" {
    try testing.expectEqual(@as(c_int, 0), cv_test_proof_alloc_failure());
}

test "agent protocol allocation failures fail closed and wipe buffers" {
    try testing.expectEqual(@as(c_int, 0), cv_test_protocol_alloc_failure());
}

test "legacy stdio secret parsing paths are removed" {
    const credential_h = try std.Io.Dir.cwd().readFileAlloc(testing.io, "src/credential.h", testing.allocator, .unlimited);
    defer testing.allocator.free(credential_h);
    const credential_c = try std.Io.Dir.cwd().readFileAlloc(testing.io, "src/credential.c", testing.allocator, .unlimited);
    defer testing.allocator.free(credential_c);
    const platform_h = try std.Io.Dir.cwd().readFileAlloc(testing.io, "src/platform.h", testing.allocator, .unlimited);
    defer testing.allocator.free(platform_h);
    const platform_c = try std.Io.Dir.cwd().readFileAlloc(testing.io, "src/platform.c", testing.allocator, .unlimited);
    defer testing.allocator.free(platform_c);
    try testing.expect(std.mem.indexOf(u8, credential_h, "cv_git_read(") == null);
    try testing.expect(std.mem.indexOf(u8, credential_c, "fgetc") == null);
    try testing.expect(std.mem.indexOf(u8, credential_c, "git_read_file_char") == null);
    try testing.expect(std.mem.indexOf(u8, platform_h, "cv_read_line") == null);
    try testing.expect(std.mem.indexOf(u8, platform_c, "cv_read_line") == null);
}

extern "c" fn cv_test_git_read_alloc_failure() c_int;

test "git credential arena parser fails closed on allocation failure" {
    try testing.expectEqual(@as(c_int, 0), cv_test_git_read_alloc_failure());
}


test "build defaults use ReleaseSafe native PIE stripped and version provenance" {
    const build_zig = try std.Io.Dir.cwd().readFileAlloc(testing.io, "build.zig", testing.allocator, .unlimited);
    defer testing.allocator.free(build_zig);
    try testing.expect(std.mem.indexOf(u8, build_zig, "dev_sanitize = sanitize_option orelse true") != null);
    try testing.expect(std.mem.indexOf(u8, build_zig, "default_query.cpu_model = .native") != null);
    try testing.expect(std.mem.indexOf(u8, build_zig, "default to ReleaseSafe") != null or std.mem.indexOf(u8, build_zig, "orelse .safe") != null);
    try testing.expect(std.mem.indexOf(u8, build_zig, ".strip = !debug_symbols") != null);
    try testing.expect(std.mem.indexOf(u8, build_zig, "pdb_dir = .disabled") != null);
    try testing.expect(std.mem.indexOf(u8, build_zig, "poisonCache") != null);
    try testing.expect(std.mem.indexOf(u8, build_zig, "rev-parse") != null);
    try testing.expect(std.mem.indexOf(u8, build_zig, "allow-other-zig") == null);
}

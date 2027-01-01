const std = @import("std");
const testing = std.testing;
const Smith = std.testing.Smith;

const Entry = extern struct {
    protocol: [32]u8,
    host: [256]u8,
    path: [1024]u8,
    username: [256]u8,
    password: [4096]u8,
};

extern "c" fn cv_parse_url(url: [*:0]const u8, out: *Entry, err: [*]u8, err_size: usize) c_int;
extern "c" fn cv_normalize_protocol(in: [*:0]const u8, out: [*]u8, out_size: usize) c_int;
extern "c" fn cv_normalize_host(in: [*:0]const u8, out: [*]u8, out_size: usize) c_int;
extern "c" fn cv_normalize_path(in: [*:0]const u8, out: [*]u8, out_size: usize) c_int;
extern "c" fn cv_field_clean(value: [*:0]const u8) c_int;
extern "c" fn cv_entry_matches(entry: *const Entry, request: *const Entry) c_int;
extern "c" fn cv_fuzz_arena_new() ?*anyopaque;
extern "c" fn cv_fuzz_arena_alloc_entry(handle: *anyopaque) ?*Entry;
extern "c" fn cv_fuzz_git_read(handle: *anyopaque, buf: [*]const u8, len: usize, err: [*]u8, err_size: usize) ?*Entry;
extern "c" fn cv_fuzz_arena_free(handle: *anyopaque) void;
extern "c" fn cv_fuzz_parse_vault(
    text: [*]const u8,
    text_len: usize,
    err: [*]u8,
    err_size: usize,
    entry_count: *usize,
) c_int;
extern "c" fn cv_fuzz_protocol_frame(data: [*]const u8, len: usize, err_code: *u16) c_int;
extern "c" fn cv_fuzz_protocol_state(data: [*]const u8, len: usize) void;

fn corpusSlice(comptime data: []const u8) []const u8 {
    const Storage = struct {
        const bytes = blk: {
            var b: [4 + data.len]u8 = undefined;
            b[0] = @truncate(data.len);
            b[1] = @truncate(data.len >> 8);
            b[2] = @truncate(data.len >> 16);
            b[3] = @truncate(data.len >> 24);
            @memcpy(b[4..], data);
            break :blk b;
        };
    };
    return &Storage.bytes;
}

fn hasNulTerminator(bytes: []const u8) bool {
    return std.mem.indexOfScalar(u8, bytes, 0) != null;
}

fn fieldText(field: []const u8) []const u8 {
    return std.mem.sliceTo(field, 0);
}

fn expectCleanField(field: []const u8) !void {
    try testing.expect(hasNulTerminator(field));
    const value = fieldText(field);
    try testing.expect(value.len < field.len);
    try testing.expectEqual(@as(c_int, 1), cv_field_clean(@ptrCast(field.ptr)));
}

fn fuzzParseUrl(_: void, smith: *Smith) !void {
    var raw: [4096]u8 = undefined;
    const len = smith.slice(raw[0 .. raw.len - 1]);
    raw[len] = 0;
    const url: [:0]const u8 = raw[0..len :0];

    const handle = cv_fuzz_arena_new() orelse return error.OutOfMemory;
    defer cv_fuzz_arena_free(handle);
    const entry = cv_fuzz_arena_alloc_entry(handle) orelse return error.OutOfMemory;
    var err: [256]u8 = undefined;
    @memset(&err, 0);
    const rc = cv_parse_url(url.ptr, entry, &err, err.len);
    try testing.expect(hasNulTerminator(&err));
    if (rc != 0) {
        try testing.expect(err[0] != 0);
        const message = std.mem.sliceTo(&err, 0);
        if (std.mem.indexOf(u8, message, "missing scheme") != null) return;
        if (std.mem.indexOf(u8, message, "whitespace or control") != null) return;
        if (std.mem.indexOf(u8, message, "query or fragment") != null) return;
        if (std.mem.indexOf(u8, message, "protocol") != null) return;
        if (std.mem.indexOf(u8, message, "host") != null) return;
        if (std.mem.indexOf(u8, message, "path") != null) return;
        return;
    }
    try expectCleanField(&entry.protocol);
    try expectCleanField(&entry.host);
    try expectCleanField(&entry.path);
    try expectCleanField(&entry.username);
    try expectCleanField(&entry.password);
    try testing.expect(entry.protocol[0] != 0);
    try testing.expect(entry.host[0] != 0);
    try testing.expectEqual(@as(u8, 0), entry.username[0]);
    try testing.expectEqual(@as(u8, 0), entry.password[0]);

    // A parsed path must remain stable under normalization.
    var normalized: [1024]u8 = undefined;
    const path = fieldText(&entry.path);
    var path_z: [1025]u8 = undefined;
    @memcpy(path_z[0..path.len], path);
    path_z[path.len] = 0;
    const nrc = cv_normalize_path(@ptrCast(&path_z), &normalized, normalized.len);
    try testing.expectEqual(@as(c_int, 0), nrc);
    try testing.expectEqualStrings(path, std.mem.sliceTo(&normalized, 0));
    if (path.len == 0) return;
    if (std.mem.indexOfScalar(u8, path, '/') != null) return;
    if (std.mem.indexOfScalar(u8, path, '%') != null) return;
}

test "fuzz url parsing" {
    try testing.fuzz({}, fuzzParseUrl, .{ .corpus = &.{
        corpusSlice("https://example.com/path"),
        corpusSlice("https://user:pass@host/a/../b"),
        corpusSlice("https://host/%2e%2e/x"),
        corpusSlice("not a url"),
    } });
}

fn checkNormalize(
    comptime func: *const fn ([*:0]const u8, [*]u8, usize) callconv(.c) c_int,
    input: [:0]const u8,
) !void {
    const sizes = [_]usize{ 0, 1, 2, 3, 4, 8, 16, 32, 64, 256, 1024 };
    for (sizes) |out_size| {
        var out: [1024]u8 = undefined;
        @memset(&out, 0xaa);
        const rc = func(input.ptr, &out, out_size);
        if (rc != 0) continue;
        try testing.expect(out_size > 0);
        const normalized = std.mem.sliceTo(out[0..out_size], 0);
        try testing.expect(normalized.len < out_size);

        var again: [1024]u8 = undefined;
        @memset(&again, 0xaa);
        const rc2 = func(out[0..normalized.len :0].ptr, &again, again.len);
        try testing.expectEqual(@as(c_int, 0), rc2);
        try testing.expectEqualStrings(normalized, std.mem.sliceTo(&again, 0));
    }
}

fn fuzzNormalize(_: void, smith: *Smith) !void {
    var raw: [2048]u8 = undefined;
    const len = smith.slice(raw[0 .. raw.len - 1]);
    raw[len] = 0;
    const input: [:0]const u8 = raw[0..len :0];

    try checkNormalize(cv_normalize_protocol, input);
    try checkNormalize(cv_normalize_host, input);
    try checkNormalize(cv_normalize_path, input);
}

test "fuzz credential normalization" {
    try testing.fuzz({}, fuzzNormalize, .{ .corpus = &.{
        corpusSlice("HTTPS"),
        corpusSlice("EXAMPLE.COM"),
        corpusSlice("/vibe//repo/"),
        corpusSlice("a/./b"),
        corpusSlice("a/%2e%2e/b"),
        corpusSlice("a%2fb"),
    } });
}

fn fuzzGitRead(_: void, smith: *Smith) !void {
    var raw: [4096]u8 = undefined;
    const len = smith.slice(&raw);
    if (len == 0) return;
    const handle = cv_fuzz_arena_new() orelse return error.OutOfMemory;
    defer cv_fuzz_arena_free(handle);
    var err: [256]u8 = undefined;
    @memset(&err, 0);
    const entry = cv_fuzz_git_read(handle, &raw, len, &err, err.len) orelse return;
    try expectCleanField(&entry.protocol);
    try expectCleanField(&entry.host);
    try expectCleanField(&entry.path);
    try expectCleanField(&entry.username);
    try expectCleanField(&entry.password);
    try testing.expect(entry.protocol[0] != 0);
    try testing.expect(entry.host[0] != 0);
    try testing.expectEqual(@as(c_int, 1), cv_entry_matches(entry, entry));
    if (entry.path[0] == 0) return;
    if (entry.username[0] == 0) return;
    if (entry.password[0] == 0) return;
}

test "fuzz git credential protocol input" {
    try testing.fuzz({}, fuzzGitRead, .{ .corpus = &.{
        corpusSlice("protocol=https\nhost=example.com\npath=vibe\nusername=alice\npassword=secret\n\n"),
        corpusSlice("protocol=https\nhost=example.com\n\n"),
        corpusSlice("protocol=https\x00\nhost=x\n\n"),
        corpusSlice("unknown=value\nprotocol=https\nhost=example.com\n\n"),
    } });
}

fn fuzzParseVault(_: void, smith: *Smith) !void {
    var raw: [4096]u8 = undefined;
    const len = smith.slice(&raw);
    var err: [256]u8 = undefined;
    @memset(&err, 0);
    var count: usize = 0;
    const rc = cv_fuzz_parse_vault(&raw, len, &err, err.len, &count);
    try testing.expect(hasNulTerminator(&err));
    if (rc == 0) {
        try testing.expect(len >= "vault 1\n".len);
        try testing.expect(count <= 128);
        if (count == 0) return;
        if (count == 1) return;
    } else {
        try testing.expect(err[0] != 0);
        try testing.expectEqual(@as(usize, 0), count);
        const message = std.mem.sliceTo(&err, 0);
        if (std.mem.indexOf(u8, message, "unsupported vault version") != null) return;
        if (std.mem.indexOf(u8, message, "unsafe credential path") != null) return;
        if (std.mem.indexOf(u8, message, "too many entries") != null) return;
        if (std.mem.indexOf(u8, message, "malformed") != null) return;
    }
}

test "fuzz vault plaintext parsing" {
    try testing.fuzz({}, fuzzParseVault, .{ .corpus = &.{
        corpusSlice("vault 1\n"),
        corpusSlice("vault 1\nentry\nprotocol=https\nhost=example.com\npath=vibe\nusername=alice\npassword=secret\n"),
        corpusSlice("vault 1\nentry\nprotocol=https\nhost=example.com\npath=../x\nusername=bob\npassword=p\n"),
        corpusSlice("vault 1\nentry\nprotocol=https\nhost=example.com\npath=vibe\n"),
        corpusSlice("not a vault"),
    } });
}


const proto_frames = struct {
    const ok =
        "\x00\x00\x00\x0cVALLPROT\x00\x04\x80\x00";
    const lock =
        "\x00\x00\x00\x0cVALLPROT\x00\x04\x04\x00";
    const none =
        "\x00\x00\x00\x0cVALLPROT\x00\x04\x82\x00";
    const err =
        "\x00\x00\x00\x10VALLPROT\x00\x04\xe3\x00" ++
        "\x00\x02\x00\x01";
    const grant =
        "\x00\x00\x005VALLPROT\x00\x04\x02\x00" ++
        "\x00\x01\x01\x00\x04\x00\x00\x00<\x00\x0c!\x22#$%" ++
        "&'()*+,\x00\x10ABCDEFG" ++
        "HIJKLMNOP";
    const proof =
        "\x00\x00\x00PVALLPROT\x00\x04\x03\x00" ++
        "\x00 \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++
        "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++
        "\x00\x00\x00 \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++
        "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++
        "\x00\x00\x00\x00";
    const get =
        "\x00\x00\x00-VALLPROT\x00\x04\x01\x00" ++
        "\x00\x05https\x00\x0bexample" ++
        ".com\x00\x04vibe\x00\x05alic" ++
        "e";
    const bad_id =
        "\x00\x00\x00\x0cGCVAPROX\x00\x03\x04\x00";
    const bad_ver =
        "\x00\x00\x00\x0cVALLPROT\x00\x02\x04\x00";
    const bad_flags =
        "\x00\x00\x00\x0cVALLPROT\x00\x04\x04\x01";
    const bad_opcode =
        "\x00\x00\x00\x0cVALLPROT\x00\x04U\x00";
    const short =
        "\x00\x00\x00\x0bVALLPROT\x00\x04\x04";
    const huge =
        "\x00\x00@\x00VALLPROT\x00\x04\x04\x00";
    const old =
        "CV1 LIST 1:/v\x0a";
    const trunc =
        "\x00\x00\x00\x13VALLPROT\x00\x04\x02\x00" ++
        "\x00\x01\x01\x00\x04\x00\x00";
};

const proto_streams = struct {
    const grant_lock =
        "\x00\x00\x005VALLPROT\x00\x04\x02\x00" ++
        "\x00\x01\x01\x00\x04\x00\x00\x00<\x00\x0c!\x22#$%" ++
        "&'()*+,\x00\x10ABCDEFG" ++
        "HIJKLMNOP\x00\x00\x00\x0cVALL" ++
        "PROT\x00\x04\x04\x00";
    const grant_grant =
        "\x00\x00\x005VALLPROT\x00\x04\x02\x00" ++
        "\x00\x01\x01\x00\x04\x00\x00\x00<\x00\x0c!\x22#$%" ++
        "&'()*+,\x00\x10ABCDEFG" ++
        "HIJKLMNOP\x00\x00\x005VALL" ++
        "PROT\x00\x04\x02\x00\x00\x01\x01\x00\x04\x00\x00" ++
        "\x00<\x00\x0c!\x22#$%&'()*+," ++
        "\x00\x10ABCDEFGHIJKLMN" ++
        "OP";
    const grant_proof0 =
        "\x00\x00\x005VALLPROT\x00\x04\x02\x00" ++
        "\x00\x01\x01\x00\x04\x00\x00\x00<\x00\x0c!\x22#$%" ++
        "&'()*+,\x00\x10ABCDEFG" ++
        "HIJKLMNOP\x00\x00\x00PVALL" ++
        "PROT\x00\x04\x03\x00\x00 \x00\x00\x00\x00\x00" ++
        "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++
        "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00 \x00\x00\x00" ++
        "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++
        "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    const lock_lock =
        "\x00\x00\x00\x0cVALLPROT\x00\x04\x04\x00" ++
        "\x00\x00\x00\x0cVALLPROT\x00\x04\x04\x00";
    const err_ok =
        "\x00\x00\x00\x10VALLPROT\x00\x04\xe3\x00" ++
        "\x00\x02\x00\x01\x00\x00\x00\x0cVALLPROT" ++
        "\x00\x04\x80\x00";
    const old_trunc =
        "CV1 LIST 1:/v\x0a\x00\x00" ++
        "\x00\x13VALLPROT\x00\x04\x02\x00\x00\x01" ++
        "\x01\x00\x04\x00\x00";
};

fn fuzzProtocolFrame(_: void, smith: *Smith) !void {
    var raw: [16388]u8 = undefined;
    const len = smith.slice(&raw);
    var err_code: u16 = 0;
    const rc = cv_fuzz_protocol_frame(&raw, len, &err_code);
    try testing.expect(rc == 0 or rc == -1 or rc == -2);
    if (rc == -2) {
        try testing.expectEqual(@as(u16, 2), err_code);
    } else if (rc < 0) {
        try testing.expectEqual(@as(u16, 1), err_code);
    }
}

test "fuzz agent protocol frame parser" {
    try testing.fuzz({}, fuzzProtocolFrame, .{ .corpus = &.{
        corpusSlice(proto_frames.ok),
        corpusSlice(proto_frames.lock),
        corpusSlice(proto_frames.none),
        corpusSlice(proto_frames.err),
        corpusSlice(proto_frames.grant),
        corpusSlice(proto_frames.proof),
        corpusSlice(proto_frames.get),
        corpusSlice(proto_frames.bad_id),
        corpusSlice(proto_frames.bad_ver),
        corpusSlice(proto_frames.bad_flags),
        corpusSlice(proto_frames.bad_opcode),
        corpusSlice(proto_frames.short),
        corpusSlice(proto_frames.huge),
        corpusSlice(proto_frames.old),
        corpusSlice(proto_frames.trunc),
    } });
}

fn fuzzProtocolState(_: void, smith: *Smith) !void {
    var raw: [8192]u8 = undefined;
    const len = smith.slice(&raw);
    cv_fuzz_protocol_state(&raw, len);
}

test "fuzz agent protocol state machine" {
    try testing.fuzz({}, fuzzProtocolState, .{ .corpus = &.{
        corpusSlice(proto_streams.grant_lock),
        corpusSlice(proto_streams.grant_grant),
        corpusSlice(proto_streams.grant_proof0),
        corpusSlice(proto_streams.lock_lock),
        corpusSlice(proto_streams.err_ok),
        corpusSlice(proto_streams.old_trunc),
        corpusSlice(proto_frames.grant),
        corpusSlice(proto_frames.proof),
        corpusSlice(proto_frames.get),
    } });
}

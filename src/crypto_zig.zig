const std = @import("std");
const builtin = @import("builtin");
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const Poly1305 = std.crypto.onetimeauth.Poly1305;

const HmacScratch = struct {
    ctx: HmacSha256 = undefined,
    pad: [512 - @sizeOf(HmacSha256)]u8 = undefined,
};

comptime {
    if (@sizeOf(HmacSha256) > 512) @compileError("HMAC scratch no longer fits the C scratch buffer");
    if (@sizeOf(HmacScratch) != 512) @compileError("HMAC scratch must fill the C scratch buffer");
}

const HkdfScratch = struct {
    prk: [32]u8 = undefined,
    ctx: HmacSha256 = undefined,
    pad: [1024 - 32 - @sizeOf(HmacSha256)]u8 = undefined,

    fn wipe(self: *HkdfScratch) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};

comptime {
    if (@sizeOf(HmacSha256) > 1024 - 32) @compileError("HKDF scratch no longer fits the C scratch buffer");
    if (@sizeOf(HkdfScratch) != 1024) @compileError("HKDF scratch must fill the C scratch buffer");
}

const chacha_scratch_size: usize = 512;

const ChaChaScratchCore = struct {
    key: [32]u8 align(16) = undefined,
    nonce: [12]u8 = undefined,
    block: [64]u8 align(16) = undefined,
    poly_key: [32]u8 align(16) = undefined,
    tag: [16]u8 align(16) = undefined,
    state: [16]u32 = undefined,
    initial: [16]u32 = undefined,
    mac: Poly1305 = undefined,
};

const ChaChaScratch = struct {
    core: ChaChaScratchCore = undefined,
    pad: [chacha_scratch_size - @sizeOf(ChaChaScratchCore)]u8 = undefined,

    fn wipe(self: *ChaChaScratch) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};

comptime {
    if (@sizeOf(ChaChaScratch) != chacha_scratch_size) {
        @compileError("ChaCha scratch must fill the C scratch buffer");
    }
}

// Test-only observation into the exported cleanup paths.
var test_workspace_free_count: usize = 0;
var test_workspace_nonzero_free_count: usize = 0;
var test_workspace_unwiped_free_count: usize = 0;

const WorkspaceAllocator = struct {
    mem: []u8,
    offset: usize = 0,

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        _ = ret_addr;
        const self: *WorkspaceAllocator = @ptrCast(@alignCast(ctx));
        const base = @intFromPtr(self.mem.ptr);
        if (self.offset > self.mem.len) return null;
        const current = base + self.offset;
        const align_mask = alignment.toByteUnits() - 1;
        if (current > std.math.maxInt(usize) - align_mask) return null;
        const aligned_addr = alignment.forward(current);
        if (aligned_addr < base) return null;
        const new_offset = aligned_addr - base;
        if (new_offset > self.mem.len or len > self.mem.len - new_offset) return null;
        self.offset = new_offset + len;
        return @ptrFromInt(aligned_addr);
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        _ = ctx;
        _ = memory;
        _ = alignment;
        _ = new_len;
        _ = ret_addr;
        return false;
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        _ = ctx;
        _ = memory;
        _ = alignment;
        _ = new_len;
        _ = ret_addr;
        return null;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        _ = ctx;
        _ = alignment;
        _ = ret_addr;
        if (builtin.is_test and memory.len != 0) {
            test_workspace_free_count += 1;
            for (memory) |byte| {
                if (byte != 0) {
                    test_workspace_nonzero_free_count += 1;
                    break;
                }
            }
        }
        if (memory.len != 0) {
            std.crypto.secureZero(u8, memory);
        }
        if (builtin.is_test and memory.len != 0) {
            for (memory) |byte| {
                if (byte != 0) {
                    test_workspace_unwiped_free_count += 1;
                    break;
                }
            }
        }
    }

    fn allocator(self: *WorkspaceAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &workspace_vtable };
    }
};

const workspace_vtable: std.mem.Allocator.VTable = .{
    .alloc = WorkspaceAllocator.alloc,
    .resize = WorkspaceAllocator.resize,
    .remap = WorkspaceAllocator.remap,
    .free = WorkspaceAllocator.free,
};

export fn cv_zig_scrypt_log(workspace: [*]u8, workspace_len: usize, pass: [*]const u8, pass_len: usize, salt: [*]const u8, salt_len: usize, out: [*]u8, out_len: usize, ln_in: u32, r: u32, p: u32) c_int {
    if (workspace_len == 0 or ln_in == 0 or ln_in > 63 or r == 0 or p == 0) return -1;
    const params = std.crypto.pwhash.scrypt.Params{
        .ln = @intCast(ln_in),
        .r = @intCast(r),
        .p = @intCast(p),
    };
    var wrapper = WorkspaceAllocator{ .mem = workspace[0..workspace_len] };
    const allocator = wrapper.allocator();
    std.crypto.pwhash.scrypt.kdf(allocator, out[0..out_len], pass[0..pass_len], salt[0..salt_len], params) catch return -1;
    return 0;
}

inline fn chachaRotl(v: u32, comptime n: u5) u32 {
    return (v << n) | (v >> @intCast(32 - @as(u6, n)));
}

fn chachaQuarter(sc: *ChaChaScratch, a: usize, b: usize, c: usize, d: usize) void {
    const st = &sc.core.state;
    st[a] +%= st[b];
    st[d] ^= st[a];
    st[d] = chachaRotl(st[d], 16);
    st[c] +%= st[d];
    st[b] ^= st[c];
    st[b] = chachaRotl(st[b], 12);
    st[a] +%= st[b];
    st[d] ^= st[a];
    st[d] = chachaRotl(st[d], 8);
    st[c] +%= st[d];
    st[b] ^= st[c];
    st[b] = chachaRotl(st[b], 7);
}

fn chachaBlock(sc: *ChaChaScratch, counter: u32) void {
    const c = &sc.core;
    c.initial[0] = 0x61707865;
    c.initial[1] = 0x3320646e;
    c.initial[2] = 0x79622d32;
    c.initial[3] = 0x6b206574;
    for (0..8) |i| {
        c.initial[4 + i] = std.mem.readInt(u32, c.key[i * 4 ..][0..4], .little);
    }
    c.initial[12] = counter;
    for (0..3) |i| {
        c.initial[13 + i] = std.mem.readInt(u32, c.nonce[i * 4 ..][0..4], .little);
    }
    c.state = c.initial;
    for (0..10) |_| {
        chachaQuarter(sc, 0, 4, 8, 12);
        chachaQuarter(sc, 1, 5, 9, 13);
        chachaQuarter(sc, 2, 6, 10, 14);
        chachaQuarter(sc, 3, 7, 11, 15);
        chachaQuarter(sc, 0, 5, 10, 15);
        chachaQuarter(sc, 1, 6, 11, 12);
        chachaQuarter(sc, 2, 7, 8, 13);
        chachaQuarter(sc, 3, 4, 9, 14);
    }
    for (0..16) |i| {
        c.state[i] +%= c.initial[i];
        std.mem.writeInt(u32, c.block[i * 4 ..][0..4], c.state[i], .little);
    }
}

fn chachaXor(sc: *ChaChaScratch, out: []u8, in: []const u8, initial_counter: u32) void {
    var counter = initial_counter;
    var off: usize = 0;
    while (off < in.len) : (off += 64) {
        chachaBlock(sc, counter);
        const chunk = @min(@as(usize, 64), in.len - off);
        for (0..chunk) |i| {
            out[off + i] = in[off + i] ^ sc.core.block[i];
        }
        counter +%= 1;
    }
}

fn chachaPolyTag(sc: *ChaChaScratch, aad: []const u8, cipher: []const u8) void {
    const zeros: [16]u8 = @splat(0);
    sc.core.mac = Poly1305.init(&sc.core.poly_key);
    sc.core.mac.update(aad);
    if (aad.len % 16 != 0) {
        sc.core.mac.update(zeros[0 .. 16 - (aad.len % 16)]);
    }
    sc.core.mac.update(cipher);
    if (cipher.len % 16 != 0) {
        sc.core.mac.update(zeros[0 .. 16 - (cipher.len % 16)]);
    }
    var lens: [16]u8 = undefined;
    std.mem.writeInt(u64, lens[0..8], aad.len, .little);
    std.mem.writeInt(u64, lens[8..16], cipher.len, .little);
    sc.core.mac.update(&lens);
    sc.core.mac.final(&sc.core.tag);
}

export fn cv_zig_chacha20_poly1305_encrypt(scratch_ptr: [*]u8, key: [*]const u8, nonce: [*]const u8, aad: [*]const u8, aad_len: usize, plain: [*]const u8, plain_len: usize, cipher: [*]u8, tag: [*]u8) c_int {
    const sc: *align(16) ChaChaScratch = @ptrCast(@alignCast(scratch_ptr));
    defer sc.wipe();
    @memcpy(sc.core.key[0..32], key[0..32]);
    @memcpy(sc.core.nonce[0..12], nonce[0..12]);
    chachaBlock(sc, 0);
    @memcpy(sc.core.poly_key[0..32], sc.core.block[0..32]);
    chachaXor(sc, cipher[0..plain_len], plain[0..plain_len], 1);
    chachaPolyTag(sc, aad[0..aad_len], cipher[0..plain_len]);
    @memcpy(tag[0..16], sc.core.tag[0..16]);
    return 0;
}

export fn cv_zig_chacha20_poly1305_decrypt(scratch_ptr: [*]u8, key: [*]const u8, nonce: [*]const u8, aad: [*]const u8, aad_len: usize, cipher: [*]const u8, cipher_len: usize, tag: [*]const u8, plain: [*]u8) c_int {
    const sc: *align(16) ChaChaScratch = @ptrCast(@alignCast(scratch_ptr));
    defer sc.wipe();
    @memcpy(sc.core.key[0..32], key[0..32]);
    @memcpy(sc.core.nonce[0..12], nonce[0..12]);
    chachaBlock(sc, 0);
    @memcpy(sc.core.poly_key[0..32], sc.core.block[0..32]);
    chachaPolyTag(sc, aad[0..aad_len], cipher[0..cipher_len]);
    const expected: *const [16]u8 = @ptrCast(tag);
    if (!std.crypto.timing_safe.eql([16]u8, sc.core.tag, expected.*)) {
        return -1;
    }
    chachaXor(sc, plain[0..cipher_len], cipher[0..cipher_len], 1);
    return 0;
}

export fn cv_zig_hmac_sha256(scratch_ptr: [*]u8, key: [*]const u8, key_len: usize, msg: [*]const u8, msg_len: usize, out: [*]u8) c_int {
    const scratch: *align(16) HmacScratch = @ptrCast(@alignCast(scratch_ptr));
    defer std.crypto.secureZero(u8, std.mem.asBytes(scratch));
    scratch.ctx = HmacSha256.init(key[0..key_len]);
    scratch.ctx.update(msg[0..msg_len]);
    const out_ptr: *[32]u8 = @ptrCast(out);
    scratch.ctx.final(out_ptr);
    return 0;
}

export fn cv_zig_hkdf_sha256(scratch_ptr: [*]u8, ikm: [*]const u8, ikm_len: usize, salt: [*]const u8, salt_len: usize, info: [*]const u8, info_len: usize, out: [*]u8) c_int {
    const scratch: *align(16) HkdfScratch = @ptrCast(@alignCast(scratch_ptr));
    defer scratch.wipe();
    scratch.ctx = HmacSha256.init(salt[0..salt_len]);
    scratch.ctx.update(ikm[0..ikm_len]);
    scratch.ctx.final(&scratch.prk);
    scratch.ctx = HmacSha256.init(&scratch.prk);
    scratch.ctx.update(info[0..info_len]);
    const counter = [_]u8{1};
    scratch.ctx.update(&counter);
    const out_ptr: *[32]u8 = @ptrCast(out);
    scratch.ctx.final(out_ptr);
    return 0;
}

test "workspace allocator wipes freed slices and fails closed when exhausted" {
    var backing: [128]u8 = undefined;
    @memset(&backing, 0xee);
    var wrapper = WorkspaceAllocator{ .mem = &backing };
    const alloc = wrapper.allocator();
    const buf = try alloc.alignedAlloc(u8, .@"16", 64);
    try std.testing.expect(@intFromPtr(buf.ptr) % 16 == 0);
    @memset(buf, 0xa5);
    test_workspace_free_count = 0;
    test_workspace_nonzero_free_count = 0;
    test_workspace_unwiped_free_count = 0;
    alloc.free(buf);
    try std.testing.expectEqual(@as(usize, 1), test_workspace_free_count);
    try std.testing.expect(test_workspace_nonzero_free_count > 0);
    try std.testing.expectEqual(@as(usize, 0), test_workspace_unwiped_free_count);
    for (buf) |byte| try std.testing.expectEqual(@as(u8, 0), byte);
    try std.testing.expect(alloc.alignedAlloc(u8, .@"16", 128) == error.OutOfMemory);
}

test "scrypt bridge uses supplied locked workspace and matches RFC 7914 vector" {
    const expected = [_]u8{
        0x77, 0xd6, 0x57, 0x62, 0x38, 0x65, 0x7b, 0x20,
        0x3b, 0x19, 0xca, 0x42, 0xc1, 0x8a, 0x04, 0x97,
        0xf1, 0x6b, 0x48, 0x44, 0xe3, 0x07, 0x4a, 0xe8,
        0xdf, 0xdf, 0xfa, 0x3f, 0xed, 0xe2, 0x14, 0x42,
        0xfc, 0xd0, 0x06, 0x9d, 0xed, 0x09, 0x48, 0xf8,
        0x32, 0x6a, 0x75, 0x3a, 0x0f, 0xc8, 0x1f, 0x17,
        0xe8, 0xd3, 0xe0, 0xfb, 0x2e, 0x0d, 0x36, 0x28,
        0xcf, 0x35, 0xe2, 0x0c, 0x38, 0xd1, 0x89, 0x06,
    };
    const empty = [_]u8{0};
    var out: [64]u8 = undefined;
    var workspace: [4096]u8 align(16) = std.mem.zeroes([4096]u8);
    test_workspace_free_count = 0;
    test_workspace_nonzero_free_count = 0;
    test_workspace_unwiped_free_count = 0;
    try std.testing.expectEqual(
        @as(c_int, 0),
        cv_zig_scrypt_log(workspace[0..].ptr, workspace.len, empty[0..].ptr, 0, empty[0..].ptr, 0, out[0..].ptr, out.len, 4, 1, 1),
    );
    try std.testing.expectEqualSlices(u8, &expected, &out);
    try std.testing.expect(test_workspace_free_count > 0);
    try std.testing.expect(test_workspace_nonzero_free_count > 0);
    try std.testing.expectEqual(@as(usize, 0), test_workspace_unwiped_free_count);
    for (workspace) |byte| try std.testing.expectEqual(@as(u8, 0), byte);

    var tiny: [64]u8 align(16) = undefined;
    test_workspace_free_count = 0;
    try std.testing.expectEqual(
        @as(c_int, -1),
        cv_zig_scrypt_log(tiny[0..].ptr, tiny.len, empty[0..].ptr, 0, empty[0..].ptr, 0, out[0..].ptr, out.len, 4, 1, 1),
    );
    try std.testing.expectEqual(@as(usize, 0), test_workspace_free_count);
    try std.testing.expectEqual(
        @as(c_int, -1),
        cv_zig_scrypt_log(tiny[0..].ptr, 0, empty[0..].ptr, 0, empty[0..].ptr, 0, out[0..].ptr, out.len, 4, 1, 1),
    );
}

test "HMAC-SHA256 bridge matches RFC 4231 and wipes scratch" {
    var key: [20]u8 = undefined;
    @memset(&key, 0x0b);
    const data = "Hi There";
    const expected = [_]u8{
        0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
        0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
        0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
        0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7,
    };
    var out: [32]u8 = undefined;
    var scratch: [512]u8 align(16) = undefined;
    @memset(&scratch, 0xee);
    try std.testing.expectEqual(@as(c_int, 0), cv_zig_hmac_sha256(
        scratch[0..].ptr,
        key[0..].ptr,
        key.len,
        data.ptr,
        data.len,
        out[0..].ptr,
    ));
    try std.testing.expectEqualSlices(u8, &expected, &out);
    for (scratch) |byte| try std.testing.expectEqual(@as(u8, 0), byte);
}

test "HKDF-SHA256 bridge matches RFC 5869 and wipes scratch" {
    var ikm: [22]u8 = undefined;
    @memset(&ikm, 0x0b);
    const salt = [_]u8{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c };
    const info = [_]u8{ 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9 };
    const expected = [_]u8{
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
        0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
        0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c,
        0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
    };
    var out: [32]u8 = undefined;
    var scratch: [1024]u8 align(16) = undefined;
    @memset(&scratch, 0xee);
    try std.testing.expectEqual(@as(c_int, 0), cv_zig_hkdf_sha256(
        scratch[0..].ptr,
        ikm[0..].ptr,
        ikm.len,
        salt[0..].ptr,
        salt.len,
        info[0..].ptr,
        info.len,
        out[0..].ptr,
    ));
    try std.testing.expectEqualSlices(u8, &expected, &out);
    for (scratch) |byte| try std.testing.expectEqual(@as(u8, 0), byte);
}

test "ChaCha20-Poly1305 bridge matches stdlib and wipes locked scratch" {
    var key: [32]u8 = undefined;
    var nonce: [12]u8 = undefined;
    const aad = [_]u8{ 1, 2, 3, 4, 5 };
    const message = "secret message for chacha";
    for (&key, 0..) |*b, i| b.* = @intCast(i + 1);
    for (&nonce, 0..) |*b, i| b.* = @intCast(i + 10);
    var cipher: [message.len]u8 = undefined;
    var tag: [16]u8 = undefined;
    var ref_cipher: [message.len]u8 = undefined;
    var ref_tag: [16]u8 = undefined;
    var plain: [message.len]u8 = undefined;
    var scratch: [chacha_scratch_size]u8 align(16) = undefined;
    @memset(&scratch, 0xee);

    std.crypto.aead.chacha_poly.ChaCha20Poly1305.encrypt(&ref_cipher, &ref_tag, message, aad[0..], nonce, key);
    try std.testing.expectEqual(@as(c_int, 0), cv_zig_chacha20_poly1305_encrypt(
        scratch[0..].ptr,
        key[0..].ptr,
        nonce[0..].ptr,
        aad[0..].ptr,
        aad.len,
        message.ptr,
        message.len,
        cipher[0..].ptr,
        tag[0..].ptr,
    ));
    try std.testing.expectEqualSlices(u8, &ref_cipher, &cipher);
    try std.testing.expectEqualSlices(u8, &ref_tag, &tag);
    for (scratch) |b| try std.testing.expectEqual(@as(u8, 0), b);

    try std.testing.expectEqual(@as(c_int, 0), cv_zig_chacha20_poly1305_decrypt(
        scratch[0..].ptr,
        key[0..].ptr,
        nonce[0..].ptr,
        aad[0..].ptr,
        aad.len,
        cipher[0..].ptr,
        cipher.len,
        tag[0..].ptr,
        plain[0..].ptr,
    ));
    try std.testing.expectEqualStrings(message, &plain);
    for (scratch) |b| try std.testing.expectEqual(@as(u8, 0), b);

    tag[0] ^= 1;
    try std.testing.expectEqual(@as(c_int, -1), cv_zig_chacha20_poly1305_decrypt(
        scratch[0..].ptr,
        key[0..].ptr,
        nonce[0..].ptr,
        aad[0..].ptr,
        aad.len,
        cipher[0..].ptr,
        cipher.len,
        tag[0..].ptr,
        plain[0..].ptr,
    ));
    for (scratch) |b| try std.testing.expectEqual(@as(u8, 0), b);
}

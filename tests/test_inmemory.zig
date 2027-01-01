const std = @import("std");
const testing = std.testing;

extern "c" fn cv_unit_parse_url_and_normalize() c_int;
extern "c" fn cv_unit_matching_and_selection() c_int;
extern "c" fn cv_unit_git_input_parse() c_int;
extern "c" fn cv_unit_helper_state() c_int;
extern "c" fn cv_unit_vault_plaintext_codec() c_int;
extern "c" fn cv_unit_erase_token_selection() c_int;
extern "c" fn cv_unit_vault_write_in_memory(pass: [*:0]const u8) c_int;
extern "c" fn cv_unit_stable_lock() c_int;
extern "c" fn cv_unit_crypto_salt_before_decrypt() c_int;
extern "c" fn cv_unit_secure_lock_range() c_int;
extern "c" fn cv_unit_crypto_v5_format() c_int;
extern "c" fn cv_unit_agent_wire_requests() c_int;
extern "c" fn cv_unit_agent_wire_replies() c_int;
extern "c" fn cv_unit_agent_proof_and_grants() c_int;
extern "c" fn cv_unit_agent_grant_pruning() c_int;
extern "c" fn cv_unit_agent_protocol_state() c_int;
extern "c" fn cv_unit_win_anchor_selection() c_int;
extern "c" fn cv_unit_win_env_unicode() c_int;
extern "c" fn cv_unit_win_process_identity_single_handle() c_int;
extern "c" fn cv_unit_win_overlapped_cleanup() c_int;
extern "c" fn cv_unit_win_file_and_server_identity() c_int;
extern "c" fn cv_unit_cli_error_redaction() c_int;
extern "c" fn cv_unit_cli_env_file_precedence() c_int;
extern "c" fn cv_unit_cli_anchor_capture_failure() c_int;
extern "c" fn cv_unit_build_version_format() c_int;
extern "c" fn cv_unit_rng_fallback_and_failure() c_int;
extern "c" fn cv_unit_cli_legacy_vault_rejected() c_int;
extern "c" fn cv_unit_cli_write_lock_failure() c_int;
extern "c" fn cv_unit_cli_init_scrypt_override() c_int;
extern "c" fn cv_unit_cli_enc_removes_after_store() c_int;
extern "c" fn cv_unit_cli_enc_generated_errors() c_int;
extern "c" fn cv_unit_cli_age_password_prompts() c_int;
extern "c" fn cv_unit_cli_enc_keep_delete_prompt() c_int;
extern "c" fn cv_unit_cli_vault_edit() c_int;
extern "c" fn cv_unit_cli_prompt_retry_commands() c_int;
extern "c" fn cv_unit_cli_request_context_output() c_int;
extern "c" fn cv_unit_cli_posix_stale_socket() c_int;
extern "c" fn cv_unit_cli_posix_file_privacy() c_int;
extern "c" fn cv_unit_vault_default_path() c_int;
extern "c" fn cv_unit_file_path_keys() c_int;
extern "c" fn cv_unit_age_roundtrip() c_int;
extern "c" fn cv_unit_dotenv_parse() c_int;
extern "c" fn cv_unit_vault_file_entry_codec() c_int;
extern "c" fn cv_unit_vault_blob_parse(
    blob: [*]const u8,
    blob_len: usize,
    pass: [*:0]const u8,
    decrypt_rc: *c_int,
    parse_rc: *c_int,
    count_out: *usize,
    path: [*]u8,
    path_size: usize,
    user: [*]u8,
    user_size: usize,
    password: [*]u8,
    password_size: usize,
    err: [*]u8,
    err_size: usize,
) c_int;

const PASSPHRASE: [:0]const u8 = "correct horse battery staple";

const FIXTURES = struct {
    const unsafe_dotdot =
        "VkFMTEVUVFkAAAAFAAAACgAAAAgAAAABAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHAAA" ++
        "AGRhSzDPDw4UlVE+Y/QefWKFTH0li8kkWmLmw67HQogVll568ZZPuLQMSQ1O53W19C4LYfV2" ++
        "a+zd3JSW/dTz0A/JEeEkF93SDWlN63Xs+y819Uw3TPcH+nDq77elczY6N5G5Qe+6mZbY8gU0" ++
        "IBVVSBXun7sj9E8EGwnKuTbwdHuUxrfQ5hvbVCIKhDO1N2ei09toJ+bq";

    const unsafe_dot =
        "VkFMTEVUVFkAAAAFAAAACgAAAAgAAAABAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHAAA" ++
        "AGBhSzDPDw4UlVE+Y/QefWKFTH0li8kkWmLmw67HQogVll568ZZPuLQMSQ1O53W19C4LYfV2" ++
        "a+zd3JXb/seLrwnfBv0rG9WKUWRI4XODgT4n9UgvUeFeo3vxtqCvZGksJviWaNgMH3xp0OMT" ++
        "Fq2LD98DYne0EY+AMdw3dhzCo5Fkqpz/hMsBhpER1HqH7tJxUVw=";

    const unsafe_encoded_dotdot =
        "VkFMTEVUVFkAAAAFAAAACgAAAAgAAAABAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHAAA" ++
        "AGRhSzDPDw4UlVE+Y/QefWKFTH0li8kkWmLmw67HQogVll568ZZPuLQMSQ1O53W19C4LYfV2" ++
        "a+zd14jcuofk9RjbBpk/BdXFXmlM5yvonTY34zUwQvYQsHv3/+6vaXg6N5G5Qe+6lpeoBaWI" ++
        "7Q2YILuBBiF8Pk8YHLiX//g4NknHflXZh5yQgtmWiEtOOKMME8ptGUcx";

    const unsafe_encoded_slash =
        "VkFMTEVUVFkAAAAFAAAACgAAAAgAAAABAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHAAA" ++
        "AGJhSzDPDw4UlVE+Y/QefWKFTH0li8kkWmLmw67HQogVll568ZZPuLQMSQ1O53W19C4LYfV2" ++
        "a+zXwNzb/seLrwnfBv0rG9WKUWRI4XODgT4n9UgvUeFetHjk6LvndH4qIJe/LtTG+ZzH5Yec" ++
        "pRMmzhFwDlUchFkl9xf1i8Hoq8QtNzf1j2f1G4PSrJX7Zv/bD8Q8rg==";

    const unsafe_encoded_backslash =
        "VkFMTEVUVFkAAAAFAAAACgAAAAgAAAABAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHAAA" ++
        "AF9hSzDPDw4UlVE+Y/QefWKFTH0li8kkWmLmw67HQogVll568ZZPuLQMSQ1O53W19C4LYfV2" ++
        "a+zXx9nb/seLrwnfBv0rG9WKUWRI4XODgT4n9UgvUeFepWeo6LapdX49WMfJCA8JK9jZaOCf" ++
        "NIbettZifandBnT4RM45tSJfskaP0FqiZEkpJa4XsPLCrBBndA==";

    const unsafe_literal_backslash =
        "VkFMTEVUVFkAAAAFAAAACgAAAAgAAAABAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHAAA" ++
        "AF5hSzDPDw4UlVE+Y/QefWKFTH0li8kkWmLmw67HQogVll568ZZPuLQMSQ1O53W19C4LYfV2" ++
        "a+yukNvLlcDyvwjUFf4vS9HbWWtEiGbogiwj6U0kHukKszn2/rC4Ym9D0y3ryzqKcQvRyDRa" ++
        "4oVKSqFSVVpCZHFBkpdQmrrv/GGj7bgAcChtLSqEQ1EGzXAY";

    const normalized_leading_slash =
        "VkFMTEVUVFkAAAAFAAAACgAAAAgAAAABAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHAAA" ++
        "AGJhSzDPDw4UlVE+Y/QefWKFTH0li8kkWmLmw67HQogVll568ZZPuLQMSQ1O53W19C4LYfU/" ++
        "Yuyd+M/K+sfvuxffSfImH9PSOnhA8WX+ni0wu0slUPFOsXXw96fndH4qIJe/LsGCsr2bnAZG" ++
        "8XkvhDgPfaI1uueDpFrRXpDOmYN2a/YZrQRVi+O3/uHijhbFErXSKA==";

    const normalized_trailing_slash =
        "VkFMTEVUVFkAAAAFAAAACgAAAAgAAAABAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHAAA" ++
        "AGJhSzDPDw4UlVE+Y/QefWKFTH0li8kkWmLmw67HQogVll568ZZPuLQMSQ1O53W19C4LYfV2" ++
        "a+zd+M/K+sfvuxffSfImH9PSOnhA8WX+ni0wu0slUPFOsXXw96fndH4qIJe/LruF3uUYl2qu" ++
        "dHqygbWLu6WbB87j2nZqm86yFv7emtjQ8GbSUhZAzlovMtudAAbveQ==";

    const normalized_duplicate =
        "VkFMTEVUVFkAAAAFAAAACgAAAAgAAAABAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHAAA" ++
        "ALRhSzDPDw4UlVE+Y/QefWKFTH0li8kkWmLmw67HQogVll568ZZPuLQMSQ1O53W19C4LYfV2" ++
        "a+z4h8nc7dvgtx+HFf8jFdW9QGlS8WHmgztp4kowDvYGpGbg7/6laX5DN5y/VuK6qkzi6LA0" ++
        "vYutNODJC1jKxPEV+nJID9MJnORQ5kSpMEY9eymSbSGuyFQGgdUu8jqn9P4kQYj2gjR/gFAK" ++
        "mR6CbwG4YTJxs/6GGaJHVOXm5WEfVclZG3amB46R3IxpR0ZIQalJ7uUTUOigbV8DxeIixtJ9" ++
        "A9DQ28gD8I+lOermWkE=";

    const legacy_v2 =
        "R0NWQVVMVDIAAAACCgsMDQ4PEBESExQVFhcYGYqLjI2Oj5CRkpOUlQAAAGPlKIAYpxa3zW0o" ++
        "a8/fIRqSMxOKlveXTksg7DYsgCpdBOG4TYITo5bujNACr4zk1up4DYK41VMDrEzIZijyAuyH" ++
        "yWFTq/fco825BLJsVF1NkxOuD2TG92GOGq+FVxettlSD5i2ObNaXuJ2/or5pVszCf2nD";
    const v3_sample =
        "R0NWQVVMVDMAAAADCwwNDg8QERITFBUWFxgZGouMjY6PkJGSk5SVlgAAAGEGdy0jEnjrFCme" ++
        "RyXWTyn9O1Of84oPYHXAZYMz00I8pQzaCsSnkOzVrP/N7Qw2qMKJPQspZwJ5W+gEqmcQQRoj" ++
        "tIK+OxyjQWXWZaMMGkW5sP+9auIe3zcq0Hhk9gfDCL/5shpHhTkOquzpe5gsh/MHJdhBDvWX" ++
        "ipX99KcteuWh4OdR8LJ/EpRaHKcqXEzLbT/B";
};

const ParsedFixture = struct {
    decrypt_rc: c_int,
    parse_rc: c_int,
    count: usize,
    path_buf: [1024]u8,
    path_len: usize,
    user_buf: [256]u8,
    user_len: usize,
    password_buf: [4096]u8,
    password_len: usize,
    err_buf: [512]u8,
    err_len: usize,

    fn path(self: *const ParsedFixture) []const u8 {
        return self.path_buf[0..self.path_len];
    }

    fn user(self: *const ParsedFixture) []const u8 {
        return self.user_buf[0..self.user_len];
    }

    fn password(self: *const ParsedFixture) []const u8 {
        return self.password_buf[0..self.password_len];
    }

    fn err(self: *const ParsedFixture) []const u8 {
        return self.err_buf[0..self.err_len];
    }
};

fn memlockFailure(decrypt_rc: c_int, err: []const u8) bool {
    return decrypt_rc == -1 and
        (std.mem.indexOf(u8, err, "RLIMIT_MEMLOCK") != null or
            std.mem.indexOf(u8, err, "working-set") != null or
            std.mem.indexOf(u8, err, "mlock") != null or
            std.mem.indexOf(u8, err, "VirtualLock") != null);
}

fn parseFixture(alloc: std.mem.Allocator, fixture: []const u8, pass: [:0]const u8, tamper: ?usize) !ParsedFixture {
    const size = try std.base64.standard.Decoder.calcSizeForSlice(fixture);
    var blob = try alloc.alloc(u8, size);
    defer alloc.free(blob);
    try std.base64.standard.Decoder.decode(blob, fixture);
    if (tamper) |index| blob[index] ^= 0x01;

    var result = ParsedFixture{
        .decrypt_rc = 0,
        .parse_rc = 0,
        .count = 0,
        .path_buf = undefined,
        .path_len = 0,
        .user_buf = undefined,
        .user_len = 0,
        .password_buf = undefined,
        .password_len = 0,
        .err_buf = undefined,
        .err_len = 0,
    };
    @memset(&result.err_buf, 0);
    const rc = cv_unit_vault_blob_parse(
        blob.ptr,
        blob.len,
        pass.ptr,
        &result.decrypt_rc,
        &result.parse_rc,
        &result.count,
        &result.path_buf,
        result.path_buf.len,
        &result.user_buf,
        result.user_buf.len,
        &result.password_buf,
        result.password_buf.len,
        &result.err_buf,
        result.err_buf.len,
    );
    try testing.expectEqual(@as(c_int, 0), rc);
    result.path_len = std.mem.indexOfScalar(u8, &result.path_buf, 0) orelse result.path_buf.len;
    result.user_len = std.mem.indexOfScalar(u8, &result.user_buf, 0) orelse result.user_buf.len;
    result.password_len = std.mem.indexOfScalar(u8, &result.password_buf, 0) orelse result.password_buf.len;
    result.err_len = std.mem.indexOfScalar(u8, &result.err_buf, 0) orelse result.err_buf.len;
    return result;
}

test "in-process url parsing and field normalization" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_parse_url_and_normalize());
}

test "in-process credential matching and vault selection" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_matching_and_selection());
}

test "in-process git credential input parsing" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_git_input_parse());
}

test "in-process helper state input and token validation" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_helper_state());
}

test "in-process matched erase token selects exact credential identity" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_erase_token_selection());
}

test "in-process vault plaintext serialize and parse" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_vault_plaintext_codec());
}

test "in-process vault write serializes encrypts and rekeys in memory" {
    const rc = cv_unit_vault_write_in_memory(PASSPHRASE.ptr);
    if (rc == 2) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), rc);
}

test "in-process vault fixtures decrypt and parse by entry" {
    const alloc = testing.allocator;
    const probe = try parseFixture(alloc, FIXTURES.normalized_leading_slash, PASSPHRASE, null);
    if (memlockFailure(probe.decrypt_rc, probe.err())) return error.SkipZigTest;
    const unsafe = [_][]const u8{
        FIXTURES.unsafe_dotdot,
        FIXTURES.unsafe_dot,
        FIXTURES.unsafe_encoded_dotdot,
        FIXTURES.unsafe_encoded_slash,
        FIXTURES.unsafe_encoded_backslash,
        FIXTURES.unsafe_literal_backslash,
    };
    for (unsafe) |fixture| {
        const result = try parseFixture(alloc, fixture, PASSPHRASE, null);
        try testing.expectEqual(@as(c_int, 0), result.decrypt_rc);
        try testing.expect(result.parse_rc != 0);
        try testing.expect(std.mem.indexOf(u8, result.err(), "path") != null);
        try testing.expect(std.mem.indexOf(u8, result.err(), "test-vault-secret") == null);
        try testing.expectEqual(@as(usize, 0), result.count);
    }
    const normalized = [_][]const u8{
        FIXTURES.normalized_leading_slash,
        FIXTURES.normalized_trailing_slash,
    };
    for (normalized) |fixture| {
        const result = try parseFixture(alloc, fixture, PASSPHRASE, null);
        try testing.expectEqual(@as(c_int, 0), result.decrypt_rc);
        try testing.expectEqual(@as(c_int, 0), result.parse_rc);
        try testing.expectEqual(@as(usize, 1), result.count);
        try testing.expectEqualStrings("foo", result.path());
        try testing.expectEqualStrings("alice", result.user());
        try testing.expectEqualStrings("test-vault-secret", result.password());
    }
    const duplicate = try parseFixture(alloc, FIXTURES.normalized_duplicate, PASSPHRASE, null);
    try testing.expectEqual(@as(c_int, 0), duplicate.decrypt_rc);
    try testing.expect(duplicate.parse_rc != 0);
    try testing.expect(std.mem.indexOf(u8, duplicate.err(), "malformed") != null);
    try testing.expect(std.mem.indexOf(u8, duplicate.err(), "dup-secret-one") == null);
    try testing.expect(std.mem.indexOf(u8, duplicate.err(), "dup-secret-two") == null);

    const wrong = try parseFixture(alloc, FIXTURES.normalized_leading_slash, "wrong passphrase", null);
    try testing.expectEqual(@as(c_int, -3), wrong.decrypt_rc);
    try testing.expect(wrong.parse_rc != 0);
    const tampered_tag = try parseFixture(alloc, FIXTURES.normalized_leading_slash, PASSPHRASE, blk: {
        const bytes = try std.base64.standard.Decoder.calcSizeForSlice(FIXTURES.normalized_leading_slash);
        break :blk bytes - 1;
    });
    try testing.expectEqual(@as(c_int, -3), tampered_tag.decrypt_rc);
    const tampered_magic = try parseFixture(alloc, FIXTURES.normalized_leading_slash, PASSPHRASE, 0);
    try testing.expectEqual(@as(c_int, -2), tampered_magic.decrypt_rc);
}

test "in-process unsupported fixture vaults are rejected" {
    const alloc = testing.allocator;
    const legacy = [_][]const u8{ FIXTURES.legacy_v2, FIXTURES.v3_sample };
    for (legacy) |fixture| {
        const result = try parseFixture(alloc, fixture, PASSPHRASE, null);
        try testing.expectEqual(@as(c_int, -2), result.decrypt_rc);
        try testing.expect(result.parse_rc != 0);
        try testing.expectEqual(@as(usize, 0), result.count);
        try testing.expect(std.mem.indexOf(u8, result.err(), "test-vault-secret") == null);
    }
}

test "in-process v5 key decrypt checks salt before ChaCha20-Poly1305" {
    const rc = cv_unit_crypto_salt_before_decrypt();
    if (rc == 2) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), rc);
}

test "in-process secure lock range locks inherited memory" {
    const rc = cv_unit_secure_lock_range();
    if (rc == 2) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), rc);
}

test "in-process v5 ChaCha format and scrypt parameters" {
    const rc = cv_unit_crypto_v5_format();
    if (rc == 2) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), rc);
}

test "in-process stable lock prefix is version-independent" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_stable_lock());
}

test "in-process agent wire request framing and bounds" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_agent_wire_requests());
}

test "in-process agent wire reply framing and parsing" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_agent_wire_replies());
}

test "in-process agent proof challenge and grant parsing" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_agent_proof_and_grants());
}

test "in-process agent grant pruning and independence" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_agent_grant_pruning());
}

test "in-process agent protocol state machine and challenge lifecycle" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_agent_protocol_state());
}

test "in-process Windows shell anchor skips transient MSYS proxy shells" {
    if (@import("builtin").os.tag != .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_win_anchor_selection());
}

test "in-process Windows environment Unicode filtering and no OS block mutation" {
    if (@import("builtin").os.tag != .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_win_env_unicode());
}

test "in-process Windows process identity uses one handle and fails closed" {
    if (@import("builtin").os.tag != .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_win_process_identity_single_handle());
}

test "in-process CLI errors redact raw arguments and validate output fields" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_cli_error_redaction());
}

test "in-process passphrase file takes precedence over invalid environment" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_cli_env_file_precedence());
}

test "in-process CLI anchor capture rejects missing output" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_cli_anchor_capture_failure());
}

test "in-process unsupported vaults are rejected unchanged by unlock and list" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_cli_legacy_vault_rejected());
}

test "in-process write commands fail before commit when agent lock fails" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_cli_write_lock_failure());
}

test "in-process init --scrypt-log-n stores requested parameters" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_cli_init_scrypt_override());
}

test "in-process enc generates and stores a random age password" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_cli_enc_removes_after_store());
}

test "in-process enc generated password failures leave safe state" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_cli_enc_generated_errors());
}

test "in-process dec env edit prompt once for an age password" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_cli_age_password_prompts());
}

test "in-process enc --manual-password prompts keep or delete when no key was stored" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_cli_enc_keep_delete_prompt());
}

test "in-process CLI retries wrong vault passphrase at interactive prompts" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_cli_prompt_retry_commands());
}

test "in-process CLI prints request context without secrets" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_cli_request_context_output());
}

test "in-process edit --vault writes validated plaintext" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_cli_vault_edit());
}

test "in-process Windows overlapped I/O cleanup cancels and drains" {
    if (@import("builtin").os.tag != .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_win_overlapped_cleanup());
}

test "in-process POSIX lock recovers verified stale socket" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_cli_posix_stale_socket());
}

test "in-process POSIX file privacy checks owner mode parent and ACL" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_cli_posix_file_privacy());
}

test "in-process build version uses full hash and dirty marker" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_build_version_format());
}

test "in-process RNG uses getrandom with fail-closed urandom fallback" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_rng_fallback_and_failure());
}

test "in-process Windows file DACL and pipe server identity checks" {
    if (@import("builtin").os.tag != .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_win_file_and_server_identity());
}

test "in-process vault default path resolution" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    try testing.expectEqual(@as(c_int, 0), cv_unit_vault_default_path());
}

test "in-process encrypted env file path, age, dotenv, and vault entry" {
    try testing.expectEqual(@as(c_int, 0), cv_unit_file_path_keys());
    try testing.expectEqual(@as(c_int, 0), cv_unit_age_roundtrip());
    try testing.expectEqual(@as(c_int, 0), cv_unit_dotenv_parse());
    try testing.expectEqual(@as(c_int, 0), cv_unit_vault_file_entry_codec());
}

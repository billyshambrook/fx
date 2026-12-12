const std = @import("std");
const builtin = @import("builtin");
const debug_trace = @import("../shared/debug_trace.zig");
const host = @import("../hosts/host.zig");
const host_target = @import("../hosts/target.zig");
const io_mod = @import("../shared/io.zig");
const native_keychain = @import("../hosts/native_keychain.zig");
const profile_paths = @import("../shared/profile_paths.zig");
const secret = @import("secret.zig");

const Allocator = std.mem.Allocator;

const profile_key = @import("profile_key.zig");
const profile = profile_key.ProfileKey(profile_paths.gemini_api_key_file_name);
pub const max_key_file_bytes = profile_key.max_key_file_bytes;

fn usesKeychain() bool {
    if (comptime host_target.is_wasm) return false;
    if (comptime builtin.is_test) return false;
    return native_keychain.mayUseKeychain();
}

fn selectUsesKeychain(os_tag: std.Target.Os.Tag, disable_switch: ?[]const u8) bool {
    return native_keychain.mayUseKeychainFor(os_tag, disable_switch);
}

pub const keychain_label = "macOS Keychain";
const profile_label = "profile file";

/// Names the store that `save` writes to, for the success line.
pub fn backendLabel() []const u8 {
    return selectBackendLabel(usesKeychain());
}

fn selectBackendLabel(uses_keychain: bool) []const u8 {
    return if (uses_keychain) keychain_label else profile_label;
}

/// Lets the Keychain prompt for the key in its own process, so fx never holds
/// it. Returns false, without prompting, where `save` writes the profile file;
/// the caller then reads the key itself.
pub fn storeInteractive() host.SecretStoreWriteError!bool {
    if (comptime host_target.is_wasm) return false;
    if (!usesKeychain()) return false;
    native_keychain.storeGeminiApiKeyInteractive() catch |err| return writeFailed("keychain_interactive", err);
    return true;
}

pub fn presence() host.SecretStorePresence {
    if (comptime host_target.is_wasm) return .missing;
    if (usesKeychain()) {
        return native_keychain.geminiApiKeyPresence() catch .unavailable;
    }
    return profile.presence();
}

/// Caller owns the returned slice and must zero and free it with `secret.zeroAndFree`.
pub fn load(alloc: Allocator) host.SecretStoreLoadError!?[]u8 {
    if (comptime host_target.is_wasm) return null;
    if (usesKeychain()) {
        return native_keychain.loadGeminiApiKey(alloc) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.KeychainItemNotFound => null,
            else => error.StoredKeyUnreadable,
        };
    }
    return profile.load(alloc);
}

pub fn save(alloc: Allocator, value: []const u8) host.SecretStoreWriteError!void {
    if (comptime host_target.is_wasm) return error.StoredKeyWriteFailed;
    // A pasted key often carries a newline or spaces; loads trim the same way,
    // so a key that is only whitespace would save but never load.
    const key = std.mem.trim(u8, value, " \t\r\n");
    if (key.len == 0 or key.len > max_key_file_bytes) return error.StoredKeyWriteFailed;
    if (usesKeychain()) {
        native_keychain.storeGeminiApiKey(key) catch |err| return switch (err) {
            error.KeychainValueUnsupported => writeUnsupported("keychain", err),
            else => writeFailed("keychain", err),
        };
        return;
    }
    return profile.save(alloc, key);
}

pub fn delete(alloc: Allocator) host.SecretStoreWriteError!bool {
    if (comptime host_target.is_wasm) return false;
    if (usesKeychain()) {
        return native_keychain.deleteGeminiApiKey(alloc) catch |err| return writeFailed("keychain_delete", err);
    }
    return profile.delete();
}

fn writeFailed(step: []const u8, err: anyerror) host.SecretStoreWriteError {
    debug_trace.logf("gemini_api_key", "store failed step={s} err={s}", .{ step, @errorName(err) });
    return error.StoredKeyWriteFailed;
}

fn writeUnsupported(step: []const u8, err: anyerror) host.SecretStoreWriteError {
    debug_trace.logf("gemini_api_key", "store refused step={s} err={s}", .{ step, @errorName(err) });
    return error.StoredKeyUnsupportedForKeychain;
}

const TestEnv = struct {
    alloc: Allocator,
    map: std.process.Environ.Map,

    fn install(alloc: Allocator, home: []const u8) !*TestEnv {
        const self = try alloc.create(TestEnv);
        errdefer alloc.destroy(self);
        self.* = .{
            .alloc = alloc,
            .map = std.process.Environ.Map.init(alloc),
        };
        errdefer self.map.deinit();
        try self.map.put("FX_DISABLE_KEYCHAIN", "1");
        try self.map.put("HOME", home);
        io_mod.setEnvironMap(&self.map);
        return self;
    }

    fn deinit(self: *TestEnv) void {
        io_mod.resetEnvironForTest();
        self.map.deinit();
        const alloc = self.alloc;
        alloc.destroy(self);
    }
};

test "gemini key saves, loads, checks presence, and deletes with FX_DISABLE_KEYCHAIN=1" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const home = try io_mod.dirRealpathAlloc(alloc, tmp.dir, "");
    defer alloc.free(home);
    const env = try TestEnv.install(alloc, home);
    defer env.deinit();

    try std.testing.expectEqual(host.SecretStorePresence.missing, presence());
    try std.testing.expect((try load(alloc)) == null);
    try std.testing.expect(!(try delete(alloc)));

    const written = "AIza-gemini-test-key";
    try save(alloc, written);

    try std.testing.expectEqual(host.SecretStorePresence.present, presence());
    const stat = try tmp.dir.statFile(std.testing.io, ".fx/" ++ profile_paths.gemini_api_key_file_name, .{});
    try std.testing.expect(stat.permissions.toMode() & 0o777 == 0o600);

    const read_back = (try load(alloc)) orelse return error.TestUnexpectedMissingGeminiKey;
    defer secret.zeroAndFree(alloc, read_back);
    try std.testing.expectEqualStrings(written, read_back);

    try std.testing.expect(try delete(alloc));
    try std.testing.expectEqual(host.SecretStorePresence.missing, presence());
    try std.testing.expect((try load(alloc)) == null);
    try std.testing.expect(!(try delete(alloc)));
}

test "gemini key file refusal stays distinguishable from absence" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const home = try io_mod.dirRealpathAlloc(alloc, tmp.dir, "");
    defer alloc.free(home);
    const env = try TestEnv.install(alloc, home);
    defer env.deinit();

    try std.testing.expect((try load(alloc)) == null);

    try save(alloc, "AIza-gemini-secret-value");
    for ([_]std.posix.mode_t{ 0o640, 0o604, 0o644 }) |mode| {
        var file = try tmp.dir.openFile(std.testing.io, ".fx/" ++ profile_paths.gemini_api_key_file_name, .{ .mode = .read_write });
        try file.setPermissions(std.testing.io, std.Io.File.Permissions.fromMode(mode));
        file.close(std.testing.io);

        try std.testing.expectEqual(host.SecretStorePresence.unavailable, presence());
        try std.testing.expectError(error.StoredKeyInsecure, load(alloc));
    }

    try std.testing.expect(try delete(alloc));
    try std.testing.expect((try load(alloc)) == null);
}

test "gemini key save trims the key and refuses an empty or whitespace-only value" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const home = try io_mod.dirRealpathAlloc(alloc, tmp.dir, "");
    defer alloc.free(home);
    const env = try TestEnv.install(alloc, home);
    defer env.deinit();

    try save(alloc, "  hand-edited-gemini-key\n");
    const file_bytes = try tmp.dir.readFileAlloc(std.testing.io, ".fx/" ++ profile_paths.gemini_api_key_file_name, alloc, .limited(256));
    defer alloc.free(file_bytes);
    try std.testing.expectEqualStrings("hand-edited-gemini-key", file_bytes);

    try std.testing.expectError(error.StoredKeyWriteFailed, save(alloc, ""));
    try std.testing.expectError(error.StoredKeyWriteFailed, save(alloc, "   "));
    try std.testing.expectError(error.StoredKeyWriteFailed, save(alloc, "\n\n"));

    // A refused paste keeps the key that was already saved.
    const read_back = (try load(alloc)) orelse return error.TestUnexpectedMissingGeminiKey;
    defer secret.zeroAndFree(alloc, read_back);
    try std.testing.expectEqualStrings("hand-edited-gemini-key", read_back);
}

test "gemini key backend selection uses keychain on macos only when enabled" {
    try std.testing.expect(selectUsesKeychain(.macos, null));
    try std.testing.expect(selectUsesKeychain(.macos, "0"));
    try std.testing.expect(!selectUsesKeychain(.macos, "1"));
    try std.testing.expect(!selectUsesKeychain(.macos, "true"));
    try std.testing.expect(!selectUsesKeychain(.linux, null));
    try std.testing.expect(!selectUsesKeychain(.linux, "1"));
}

test "gemini key backend label names the store that keeps the key" {
    try std.testing.expectEqualStrings("macOS Keychain", selectBackendLabel(true));
    try std.testing.expectEqualStrings("profile file", selectBackendLabel(false));
}

test "gemini key interactive store prompts only where save uses the Keychain" {
    // Test builds never use the Keychain, so this returns before any prompt.
    try std.testing.expect(!(try storeInteractive()));
}

test "gemini key presence treats whitespace-only and newline-only files as missing" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const home = try io_mod.dirRealpathAlloc(alloc, tmp.dir, "");
    defer alloc.free(home);
    const env = try TestEnv.install(alloc, home);
    defer env.deinit();

    // `save` refuses these values, so write the file as a hand edit would.
    for ([_][]const u8{ "\n\n", "  \t \r\n " }) |blank| {
        try profile.save(alloc, blank);
        try std.testing.expectEqual(host.SecretStorePresence.missing, presence());
        try std.testing.expect((try load(alloc)) == null);
    }
}

extern "c" fn mkfifo(path: [*:0]const u8, mode: std.c.mode_t) c_int;

test "FXC-2597: gemini key presence reads each chunk edge exactly" {
    if (comptime builtin.target.os.tag == .windows or builtin.target.os.tag == .wasi) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, ".fx");
    const home = try io_mod.dirRealpathAlloc(alloc, tmp.dir, "");
    defer alloc.free(home);
    const env = try TestEnv.install(alloc, home);
    defer env.deinit();

    const rel = try alloc.print(".fx/{s}", .{profile_paths.gemini_api_key_file_name});
    defer alloc.free(rel);
    const key = try alloc.alloc(u8, 257);
    defer alloc.free(key);
    @memset(key, 'k');

    const sizes = [_]usize{ 0, 255, 256, 257 };
    for (sizes) |size| {
        var file = try tmp.dir.createFile(std.testing.io, rel, .{
            .truncate = true,
            .permissions = std.Io.File.Permissions.fromMode(0o600),
        });
        try file.writeStreamingAll(std.testing.io, key[0..size]);
        file.close(std.testing.io);
        const expected: host.SecretStorePresence = if (size == 0) .missing else .present;
        try std.testing.expectEqual(expected, presence());
    }
}

test "gemini key presence and load refuse a fifo without blocking" {
    if (comptime builtin.target.os.tag == .windows or builtin.target.os.tag == .wasi) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, ".fx");
    const home = try io_mod.dirRealpathAlloc(alloc, tmp.dir, "");
    defer alloc.free(home);
    const env = try TestEnv.install(alloc, home);
    defer env.deinit();

    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const fifo = try std.mem.printSentinel(&path_buf, "{s}/.fx/{s}", .{ home, profile_paths.gemini_api_key_file_name }, 0);
    if (mkfifo(fifo, 0o600) != 0) return error.SkipZigTest;

    try std.testing.expectEqual(host.SecretStorePresence.unavailable, presence());
    try std.testing.expectError(error.StoredKeyUnreadable, load(alloc));
}

test "gemini key accepts and loads an exact max_key_file_bytes 0600 key file" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const home = try io_mod.dirRealpathAlloc(alloc, tmp.dir, "");
    defer alloc.free(home);
    const env = try TestEnv.install(alloc, home);
    defer env.deinit();

    const max_key = try alloc.alloc(u8, max_key_file_bytes);
    defer alloc.free(max_key);
    @memset(max_key, 'k');

    try save(alloc, max_key);
    try std.testing.expectEqual(host.SecretStorePresence.present, presence());

    const loaded = (try load(alloc)) orelse return error.TestUnexpectedMissingGeminiKey;
    defer secret.zeroAndFree(alloc, loaded);
    try std.testing.expectEqualStrings(max_key, loaded);

    const over_key = try alloc.alloc(u8, max_key_file_bytes + 1);
    defer alloc.free(over_key);
    @memset(over_key, 'x');
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".fx/" ++ profile_paths.gemini_api_key_file_name,
        .data = over_key,
        .flags = .{ .permissions = .fromMode(0o600) },
    });
    try std.testing.expectEqual(host.SecretStorePresence.unavailable, presence());
    try std.testing.expectError(error.StoredKeyUnreadable, load(alloc));
}

test "loading the Gemini key file gives back no block that still holds the key, also when the file is too large" {
    const testing_allocator = @import("../shared/testing_allocator.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const key = "SECRET_MARK" ++ @as([max_key_file_bytes - 64]u8, @splat('k'));
    // A key as saved, and one with the spaces a hand edit leaves, which the
    // load trims into a copy.
    for ([_][]const u8{ key, "  " ++ key ++ "\n" }) |text| {
        try tmp.dir.writeFile(std.testing.io, .{ .sub_path = profile_paths.gemini_api_key_file_name, .data = text, .flags = .{ .permissions = .fromMode(0o600) } });
        var scan: testing_allocator.ReleaseScan = .{ .needle = "SECRET_MARK" };
        const alloc = scan.allocator();
        const loaded = (try profile.loadFromDir(alloc, &tmp.dir)) orelse return error.TestUnexpectedMissingGeminiKey;
        try std.testing.expectEqualStrings(key, loaded);
        secret.zeroAndFree(alloc, loaded);
        try scan.expectWiped();
    }

    const over = key ++ @as([128]u8, @splat('k'));
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = profile_paths.gemini_api_key_file_name, .data = over, .flags = .{ .permissions = .fromMode(0o600) } });
    var scan: testing_allocator.ReleaseScan = .{ .needle = "SECRET_MARK" };
    try std.testing.expectError(error.StoredKeyUnreadable, profile.loadFromDir(scan.allocator(), &tmp.dir));
    try scan.expectWiped();
}

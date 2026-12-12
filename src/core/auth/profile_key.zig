const std = @import("std");
const debug_trace = @import("../shared/debug_trace.zig");
const host = @import("../hosts/host.zig");
const io_mod = @import("../shared/io.zig");
const profile_paths = @import("../shared/profile_paths.zig");
const secret = @import("secret.zig");
const session_presence = @import("session_presence.zig");

const Allocator = std.mem.Allocator;

pub const max_key_file_bytes: usize = 8 * 1024;

pub fn ProfileKey(comptime file_name: []const u8) type {
    return struct {
        pub fn presence() host.SecretStorePresence {
            const home = io_mod.homeDir() orelse return .unavailable;
            var home_dir = std.Io.Dir.openDirAbsolute(io_mod.getIo(), profile_paths.rootParent(home), .{}) catch
                return .unavailable;
            defer home_dir.close(io_mod.getIo());
            var fx_dir = home_dir.openDir(io_mod.getIo(), profile_paths.rootName(), .{
                .follow_symlinks = false,
            }) catch |err| return if (err == error.FileNotFound) .missing else .unavailable;
            defer fx_dir.close(io_mod.getIo());
            var current = (session_presence.openCurrent(fx_dir, file_name) catch
                return .unavailable) orelse return .missing;
            defer current.file.close(io_mod.getIo());

            const stat = current.stat;
            if (stat.kind != .file or stat.permissions.toMode() & 0o077 != 0) return .unavailable;

            var read_buf: [512]u8 = undefined;
            defer std.crypto.secureZero(u8, &read_buf);
            var r = current.file.reader(io_mod.getIo(), &read_buf);
            var total_bytes: usize = 0;
            var has_non_whitespace = false;
            while (true) {
                var chunk: [256]u8 = undefined;
                defer std.crypto.secureZero(u8, &chunk);
                const n = r.interface.readSliceShort(&chunk) catch return .unavailable;
                total_bytes += n;
                if (total_bytes > max_key_file_bytes) return .unavailable;
                if (!has_non_whitespace and std.mem.trim(u8, chunk[0..n], " \t\r\n").len > 0) {
                    has_non_whitespace = true;
                }
                if (n < chunk.len) break;
            }
            return if (has_non_whitespace) .present else .missing;
        }

        pub fn load(alloc: Allocator) host.SecretStoreLoadError!?[]u8 {
            const home = io_mod.homeDir() orelse {
                debug_trace.logf("profile_key", "load failed step=home err=HomeNotSet", .{});
                return error.StoredKeyUnreadable;
            };
            var home_dir = std.Io.Dir.openDirAbsolute(io_mod.getIo(), profile_paths.rootParent(home), .{ .iterate = true }) catch |err| {
                debug_trace.logf("profile_key", "load failed step=open_home err={t}", .{err});
                return error.StoredKeyUnreadable;
            };
            defer home_dir.close(io_mod.getIo());

            var fx_dir = home_dir.openDir(io_mod.getIo(), profile_paths.rootName(), .{
                .iterate = true,
                .follow_symlinks = false,
            }) catch |err| switch (err) {
                error.FileNotFound => return null,
                else => {
                    debug_trace.logf("profile_key", "load failed step=open_profile err={t}", .{err});
                    return error.StoredKeyUnreadable;
                },
            };
            defer fx_dir.close(io_mod.getIo());

            return loadFromDir(alloc, &fx_dir);
        }

        pub fn loadFromDir(alloc: Allocator, fx_dir: *std.Io.Dir) host.SecretStoreLoadError!?[]u8 {
            var current = (session_presence.openCurrent(fx_dir.*, file_name) catch |err| {
                debug_trace.logf("profile_key", "load failed step=open_file err={t}", .{err});
                return error.StoredKeyUnreadable;
            }) orelse return null;
            defer current.file.close(io_mod.getIo());

            const stat = current.stat;
            if (stat.kind != .file or stat.permissions.toMode() & 0o077 != 0) {
                debug_trace.logf("profile_key", "load failed step=permissions err=StoredKeyInsecure", .{});
                return error.StoredKeyInsecure;
            }

            // The read buffer shrinks around the key, and is freed when the file is
            // too large. Its result comes straight from `alloc`.
            var wiping: secret.Wiping = .init(alloc);
            const bytes = io_mod.readFileToEnd(wiping.allocator(), &current.file, max_key_file_bytes + 1) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    debug_trace.logf("profile_key", "load failed step=read err={t}", .{err});
                    return error.StoredKeyUnreadable;
                },
            };
            var borrowed = false;
            defer if (!borrowed) secret.zeroAndFree(alloc, bytes);

            const trimmed = std.mem.trim(u8, bytes, " \t\r\n");
            if (trimmed.len == 0) return null;
            if (trimmed.len == bytes.len) {
                borrowed = true;
                return bytes;
            }
            return try alloc.dupe(u8, trimmed);
        }

        pub fn save(alloc: Allocator, value: []const u8) host.SecretStoreWriteError!void {
            const home = io_mod.homeDir() orelse return writeFailed("home", error.HomeNotSet);
            var home_dir = io_mod.VerifiedDir{
                .dir = std.Io.Dir.openDirAbsolute(io_mod.getIo(), profile_paths.rootParent(home), .{ .iterate = true }) catch |err| {
                    return writeFailed("open_home", err);
                },
            };
            defer home_dir.close();

            var fx_dir = io_mod.openOrCreateVerifiedPrivateDir(&home_dir, profile_paths.rootName()) catch |err| {
                return writeFailed("open_profile", err);
            };
            defer fx_dir.close();

            return storeInDir(alloc, &fx_dir, value);
        }

        fn storeInDir(alloc: Allocator, fx_dir: *io_mod.VerifiedDir, value: []const u8) host.SecretStoreWriteError!void {
            io_mod.durableReplaceVerified(alloc, fx_dir, file_name, value) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return writeFailed("replace", err),
            };
        }

        pub fn delete() host.SecretStoreWriteError!bool {
            const home = io_mod.homeDir() orelse return writeFailed("home", error.HomeNotSet);
            var home_dir = std.Io.Dir.openDirAbsolute(io_mod.getIo(), profile_paths.rootParent(home), .{}) catch |err| switch (err) {
                error.FileNotFound => return false,
                else => return writeFailed("open_home", err),
            };
            defer home_dir.close(io_mod.getIo());

            var fx_dir = home_dir.openDir(io_mod.getIo(), profile_paths.rootName(), .{
                .follow_symlinks = false,
            }) catch |err| switch (err) {
                error.FileNotFound => return false,
                else => return writeFailed("open_profile", err),
            };
            defer fx_dir.close(io_mod.getIo());

            fx_dir.deleteFile(io_mod.getIo(), file_name) catch |err| switch (err) {
                error.FileNotFound => return false,
                else => return writeFailed("delete", err),
            };
            const durable: io_mod.DurableOps = .{};
            durable.sync_dir(durable.ctx, fx_dir) catch |err| {
                debug_trace.logf("profile_key", "delete sync_dir failed err={s}", .{@errorName(err)});
            };
            return true;
        }

        fn writeFailed(step: []const u8, err: anyerror) host.SecretStoreWriteError {
            debug_trace.logf("profile_key", "store failed step={s} err={s}", .{ step, @errorName(err) });
            return error.StoredKeyWriteFailed;
        }
    };
}

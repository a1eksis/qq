const std = @import("std");
const pc = @import("pcre2");
const Io = std.Io;
const mem = std.mem;
const alloc = std.heap.c_allocator;
const Bytes = std.ArrayList(u8);

extern "c" fn memmem(haystack: [*]const u8, hay_len: usize, needle: [*]const u8, needle_len: usize) ?[*]const u8;

fn findSlow(data: []const u8, needle: []const u8) ?usize {
    const at = memmem(data.ptr, data.len, needle.ptr, needle.len) orelse return null;
    return @intFromPtr(at) - @intFromPtr(data.ptr);
}

fn findLiteral(data: []const u8, needle: []const u8) ?usize {
    if (needle.len == 1) return mem.findScalar(u8, data, needle[0]);
    if (needle.len > data.len) return null;
    const V = @Vector(32, u8);
    const first: V = @splat(needle[0]);
    const last: V = @splat(needle[needle.len - 1]);
    const limit = data.len - needle.len + 1;
    var i: usize = 0;
    var checked: usize = 0;
    // Filter both ends of 32 candidate positions. Bound verification work on
    // repetitive inputs by switching to libc when the filter is ineffective.
    while (limit - i >= 32) : (i += 32) {
        const a: V = data[i..][0..32].*;
        const b: V = data[i + needle.len - 1 ..][0..32].*;
        var mask = @as(u32, @bitCast(a == first)) & @as(u32, @bitCast(b == last));
        while (mask != 0) : (mask &= mask - 1) {
            const pos = i + @ctz(mask);
            if (mem.eql(u8, data[pos..][0..needle.len], needle)) return pos;
            checked += needle.len;
            if (checked >= i + 32) return pos + (findSlow(data[pos..], needle) orelse return null);
        }
    }
    return i + (findSlow(data[i..], needle) orelse return null);
}

const Query = struct {
    needle: []const u8,
    code: ?*pc.pcre2_code_8 = null,

    // A plain prefix is mandatory only without alternatives or option groups.
    // A quantifier can make the final literal in that prefix optional.
    fn prefix(pattern: []const u8) []const u8 {
        if (mem.findScalar(u8, pattern, '|') != null or mem.find(u8, pattern, "(?") != null or mem.find(u8, pattern, "(*") != null) return "";
        const n = mem.findAny(u8, pattern, ".^$?*+()[]{}\\") orelse return pattern;
        const optional = n > 0 and mem.findScalar(u8, "*?{", pattern[n]) != null;
        return pattern[0 .. n - @intFromBool(optional)];
    }

    fn init(mode: []const u8, pattern: []const u8) !Query {
        if (pattern.len == 0 or mem.findScalar(u8, pattern, '\n') != null) return error.InvalidArgument;
        if (mem.eql(u8, mode, "fixed")) return .{ .needle = pattern };
        if (!mem.eql(u8, mode, "regex")) return error.InvalidArgument;
        var err: c_int = 0;
        var offset: usize = 0;
        const code = pc.pcre2_compile_8(pattern.ptr, pattern.len, 0, &err, &offset, null) orelse return error.InvalidRegex;
        // pcre2_match uses the JIT when supported and falls back for other expressions.
        _ = pc.pcre2_jit_compile_8(code, pc.PCRE2_JIT_COMPLETE);
        return .{ .needle = prefix(pattern), .code = code };
    }

    fn count(q: Query, scratch: ?*pc.pcre2_match_data_8, data: []const u8) !usize {
        var hits: usize = 0;
        var lines = data;
        while (lines.len > 0) {
            // A required literal cannot cross LF. The regex still sees the whole line.
            const at = if (q.needle.len != 0) findLiteral(lines, q.needle) orelse break else 0;
            const end = mem.findScalarPos(u8, lines, at + q.needle.len, '\n') orelse lines.len;
            if (q.code) |code| {
                const begin = if (mem.findScalarLast(u8, lines[0..at], '\n')) |prev| prev + 1 else 0;
                const line = lines[begin..end];
                var rc = pc.pcre2_match_8(code, line.ptr, line.len, 0, 0, scratch, null);
                if (rc == pc.PCRE2_ERROR_JIT_STACKLIMIT)
                    rc = pc.pcre2_match_8(code, line.ptr, line.len, 0, pc.PCRE2_NO_JIT, scratch, null);
                if (rc >= 0) hits += 1 else if (rc != pc.PCRE2_ERROR_NOMATCH) return error.MatchFailed;
            } else {
                hits += 1;
            }
            if (end == lines.len) break;
            lines = lines[end + 1 ..];
        }
        return hits;
    }
};

const Work = struct {
    io: Io,
    mutex: Io.Mutex = .init,
    ready: Io.Condition = .init,
    dirs: std.ArrayList([]const u8) = .empty,
    active: usize = 0,
    failed: bool = false,

    fn deinit(w: *Work) void {
        for (w.dirs.items) |path| alloc.free(path);
        w.dirs.deinit(alloc);
    }

    fn push(w: *Work, path: []const u8) !void {
        const owned = try alloc.dupe(u8, path);
        errdefer alloc.free(owned);
        w.mutex.lockUncancelable(w.io);
        defer w.mutex.unlock(w.io);
        if (w.failed) return error.Canceled;
        try w.dirs.append(alloc, owned);
        w.ready.signal(w.io);
    }

    fn take(w: *Work) ?[]const u8 {
        w.mutex.lockUncancelable(w.io);
        defer w.mutex.unlock(w.io);
        while (w.dirs.items.len == 0 and w.active != 0 and !w.failed)
            w.ready.waitUncancelable(w.io, &w.mutex);
        if (w.failed) return null;
        const path = w.dirs.pop() orelse return null;
        w.active += 1;
        return path;
    }

    fn done(w: *Work) void {
        w.mutex.lockUncancelable(w.io);
        defer w.mutex.unlock(w.io);
        w.active -= 1;
        if (w.active == 0 and w.dirs.items.len == 0) w.ready.broadcast(w.io);
    }

    fn stop(w: *Work) void {
        w.mutex.lockUncancelable(w.io);
        defer w.mutex.unlock(w.io);
        w.failed = true;
        w.ready.broadcast(w.io);
    }
};

const Worker = struct {
    work: *Work,
    query: Query,
    scratch: ?*pc.pcre2_match_data_8 = null,
    block: Bytes = .empty,
    output: Bytes = .empty,

    fn scan(w: *Worker, dir: Io.Dir, name: []const u8, path: []const u8) !void {
        const io = w.work.io;
        const file = try dir.openFile(io, name, .{ .follow_symlinks = false });
        defer file.close(io);
        var hits: usize = 0;
        var used: usize = 0;
        while (true) {
            // Only unfinished lines survive a read. Delay output until EOF,
            // since a NUL in any block excludes the whole file.
            if (used == w.block.items.len) try w.block.resize(alloc, used * 2);
            const data = w.block.items;
            const n = file.readStreaming(io, &.{data[used..]}) catch |err| switch (err) {
                error.EndOfStream => break,
                else => return err,
            };
            if (n == 0) break;
            const fresh = data[used..][0..n];
            if (mem.findScalar(u8, fresh, 0) != null) return;
            if (mem.findScalarLast(u8, fresh, '\n')) |last| {
                hits += try w.query.count(w.scratch, data[0 .. used + last + 1]);
                const tail = fresh[last + 1 ..];
                mem.copyForwards(u8, data[0..tail.len], tail);
                used = tail.len;
            } else {
                used += n;
            }
        }
        hits += try w.query.count(w.scratch, w.block.items[0..used]);
        if (hits != 0) try w.output.print(alloc, "{s}\x00{d}\n", .{ path, hits });
    }

    fn visit(w: *Worker, prefix: []const u8) !void {
        const io = w.work.io;
        const dir = try Io.Dir.cwd().openDir(io, prefix, .{ .iterate = true, .follow_symlinks = false });
        defer dir.close(io);
        var path: Bytes = .empty;
        defer path.deinit(alloc);
        try path.appendSlice(alloc, prefix);
        try path.append(alloc, '/');
        const base = path.items.len;
        var iter = dir.iterateAssumeFirstIteration();
        while (try iter.next(io)) |entry| {
            if (entry.name.len == 0 or entry.name[0] == '.') continue;
            const kind = if (entry.kind == .unknown)
                (try dir.statFile(io, entry.name, .{ .follow_symlinks = false })).kind
            else
                entry.kind;
            path.items.len = base;
            try path.appendSlice(alloc, entry.name);
            switch (kind) {
                .directory => try w.work.push(path.items),
                .file => try w.scan(dir, entry.name, path.items),
                else => {},
            }
        }
    }

    fn run(w: *Worker) void {
        defer w.block.deinit(alloc);
        w.block.resize(alloc, 65536) catch return w.work.stop();
        if (w.query.code) |code|
            w.scratch = pc.pcre2_match_data_create_from_pattern_8(code, null) orelse return w.work.stop();
        defer if (w.scratch) |scratch| pc.pcre2_match_data_free_8(scratch);
        while (w.work.take()) |dir| {
            defer alloc.free(dir);
            defer w.work.done();
            w.visit(dir) catch return w.work.stop();
        }
    }
};

pub fn main(init: std.process.Init) !u8 {
    const args = init.minimal.args.vector;
    if (args.len != 4) return 2;
    const text = mem.span(args[1]);
    if (mem.findNone(u8, text, "0123456789") != null) return 2;
    const n = std.fmt.parseInt(usize, text, 10) catch return 2;
    if (n == 0 or n > 64) return 2;
    const query = Query.init(mem.span(args[2]), mem.span(args[3])) catch return 2;
    defer if (query.code) |code| pc.pcre2_code_free_8(code);

    var work = Work{ .io = init.io };
    defer work.deinit();
    try work.push(".");
    var workers: [64]Worker = undefined;
    var threads: [64]std.Thread = undefined;
    var started: usize = 0;
    while (started < n) : (started += 1) {
        workers[started] = .{ .work = &work, .query = query };
        threads[started] = std.Thread.spawn(.{}, Worker.run, .{&workers[started]}) catch {
            work.stop();
            break;
        };
    }
    for (threads[0..started]) |thread| thread.join();
    defer for (workers[0..started]) |*w| w.output.deinit(alloc);
    if (work.failed) return 1;
    for (workers[0..started]) |w| try Io.File.stdout().writeStreamingAll(init.io, w.output.items);
    return 0;
}

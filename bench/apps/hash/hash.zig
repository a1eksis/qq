const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
const Path = []const u8;
const max_workers = 64;

fn trimRootSlashes(path: Path) Path {
    var len = path.len;
    while (len > 1 and path[len - 1] == '/') : (len -= 1) {}
    return path[0..len];
}

fn less(_: void, a: Path, b: Path) bool {
    return std.mem.lessThan(u8, a, b);
}

fn enumerate(io: Io, arena: Allocator, root: Io.Dir) ![]const Path {
    var paths: std.ArrayList(Path) = .empty;
    var walker = try root.walkSelectively(arena);
    defer walker.deinit();
    while (try walker.next(io)) |item| {
        var entry = item;
        if (entry.kind == .unknown) {
            const stat = try entry.dir.statFile(io, entry.basename, .{ .follow_symlinks = false });
            entry.kind = stat.kind;
        }
        switch (entry.kind) {
            .directory => try walker.enter(io, entry),
            .file => try paths.append(arena, try arena.dupe(u8, entry.path)),
            else => {},
        }
    }
    std.mem.sortUnstable(Path, paths.items, {}, less);
    return paths.items;
}

const Digest = struct {
    size: u64,
    sha: [32]u8,
    crc: u32,
};

fn digest(io: Io, root: Io.Dir, path: Path, buf: []u8) !Digest {
    const file = try root.openFile(io, path, .{ .follow_symlinks = false });
    defer file.close(io);
    var sha = Sha256.init(.{});
    var crc = std.hash.Crc32.init();
    var size: u64 = 0;
    while (true) {
        const n = file.readStreaming(io, &.{buf}) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        const bytes = buf[0..n];
        sha.update(bytes);
        crc.update(bytes);
        size += n;
    }
    return .{ .size = size, .sha = sha.finalResult(), .crc = crc.final() };
}

const Queue = struct {
    io: Io,
    root: Io.Dir,
    paths: []const Path,
    results: []Digest,
    next: std.atomic.Value(usize) = .init(0),

    fn work(q: *Queue) anyerror!void {
        var buf: [128 * 1024]u8 = undefined;
        while (true) {
            const i = q.next.fetchAdd(1, .monotonic);
            if (i >= q.paths.len) return;
            q.results[i] = try digest(q.io, q.root, q.paths[i], &buf);
        }
    }

    fn run(q: *Queue, workers: usize) !void {
        const count = @min(workers, q.paths.len);
        if (count <= 1) return q.work();
        var futures: [max_workers - 1]Io.Future(anyerror!void) = undefined;
        var active: usize = 0;
        errdefer for (futures[0..active]) |*task| task.cancel(q.io) catch {};
        while (active < count - 1) : (active += 1) {
            futures[active] = try q.io.concurrent(work, .{q});
        }
        try q.work();
        for (futures[0..active]) |*task| try task.await(q.io);
    }
};

fn syncParent(io: Io, dir: Io.Dir) !void {
    var readable = try dir.openFile(io, ".", .{ .mode = .read_only, .allow_directory = true });
    defer readable.close(io);
    try readable.sync(io);
}

fn publish(io: Io, arena: Allocator, out: Path, paths: []const Path, results: []const Digest, durable: bool) !void {
    var len: usize = 12 + 32;
    for (paths) |path| len += 48 + path.len;
    var w = Io.Writer.fixed(try arena.alloc(u8, len));
    try w.writeAll("QHASH001");
    try w.writeInt(u32, @intCast(paths.len), .little);
    for (paths, results) |path, result| {
        try w.writeInt(u32, @intCast(path.len), .little);
        try w.writeAll(path);
        try w.writeInt(u64, result.size, .little);
        try w.writeAll(&result.sha);
        try w.writeInt(u32, result.crc, .little);
    }
    var mac: [Hmac.mac_length]u8 = undefined;
    Hmac.create(&mac, w.buffered(), "qq-hash benchmark key");
    try w.writeAll(&mac);
    // Split the raw path so a trailing slash always leaves an empty name.
    const split = if (std.mem.findScalarLast(u8, out, '/')) |i| i + 1 else 0;
    const parent = if (split == 0) "." else out[0..split];
    const name = out[split..];
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, ".."))
        return error.InvalidOutputPath;
    var dir = if (std.fs.path.isAbsolute(parent))
        try Io.Dir.openDirAbsolute(io, parent, .{})
    else
        try Io.Dir.cwd().openDir(io, parent, .{});
    defer dir.close(io);
    var file = try dir.createFileAtomic(io, name, .{ .replace = true });
    defer file.deinit(io);
    try file.file.writeStreamingAll(io, w.buffered());
    if (durable) try file.file.sync(io);
    try file.replace(io);
    if (durable) try syncParent(io, dir);
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 5) return error.InvalidArguments;
    for (args[3]) |ch| if (!std.ascii.isDigit(ch)) return error.InvalidWorkerCount;
    const workers = try std.fmt.parseUnsigned(usize, args[3], 10);
    if (workers == 0 or workers > max_workers) return error.InvalidWorkerCount;
    const durable = if (std.mem.eql(u8, args[4], "--durable")) true else if (std.mem.eql(u8, args[4], "--no-fsync"))
        false
    else
        return error.InvalidMode;

    const io = init.io;
    const root_path = trimRootSlashes(args[1]);
    const root = try Io.Dir.cwd().openDir(io, root_path, .{ .iterate = true, .follow_symlinks = false });
    defer root.close(io);
    const paths = try enumerate(io, arena, root);
    const results = try arena.alloc(Digest, paths.len);
    var queue: Queue = .{ .io = io, .root = root, .paths = paths, .results = results };
    try queue.run(workers);
    try publish(io, arena, args[2], paths, results, durable);
}

const std = @import("std");
const mem = std.mem;
const Io = std.Io;
const alloc = std.heap.c_allocator;
const Text = []const u8;
const header = "service,region,status,latency_ms,bytes,note";
const block_size = 65536;
const limit = 8192;

fn validText(s: Text) bool {
    var bits: u8 = 0;
    for (s) |c| {
        if (c < 32) return false;
        bits |= c;
    }
    return bits < 128 or std.unicode.utf8ValidateSlice(s);
}

// Stop at the first non-digit. The largest number in any field is one billion.
fn digits(input: anytype, leading_zeroes: bool) !u64 {
    const s = input.*;
    var n: u64 = 0;
    var len: usize = 0;
    while (len < s.len) : (len += 1) {
        const digit = s[len] -% '0';
        if (digit > 9) break;
        n = n * 10 + digit;
        if (n > 1_000_000_000) return error.Invalid;
    }
    if (len == 0 or (!leading_zeroes and len > 1 and s[0] == '0')) return error.Invalid;
    input.* = s[len..];
    return n;
}

fn decimal(s: Text) !u64 {
    var rest = s;
    const n = try digits(&rest, false);
    if (rest.len != 0) return error.Invalid;
    return n;
}

fn literal(value: Text) !Text {
    if (value.len < 3 or value.len > 130 or value[0] != '\'' or value[value.len - 1] != '\'') return error.Invalid;
    const s = value[1 .. value.len - 1];
    if (mem.findAny(u8, s, "'\t") != null) return error.Invalid;
    return s;
}

const Policy = struct {
    title: Text,
    region: Text,
    min_status: u64,
    slow_ms: u64,
    include_slow: bool,

    fn parse(src: Text) !Policy {
        if (src.len > 4096 or !std.unicode.utf8ValidateSlice(src)) return error.Invalid;
        const names = @typeInfo(Policy).@"struct".field_names;
        var policy: Policy = undefined;
        var seen: u8 = 0;
        var lines = mem.splitScalar(u8, src, '\n');
        while (lines.next()) |raw| {
            const no_cr = if (lines.index != null and mem.endsWith(u8, raw, "\r")) raw[0 .. raw.len - 1] else raw;
            for (no_cr) |c| if ((c < 32 and c != '\t') or c == 127) return error.Invalid;
            const line = mem.trim(u8, no_cr, " \t");
            if (line.len == 0 or line[0] == '#') continue;
            const eq = mem.findScalar(u8, line, '=') orelse return error.Invalid;
            const key = mem.trimEnd(u8, line[0..eq], " \t");
            const value = mem.trimStart(u8, line[eq + 1 ..], " \t");
            inline for (names, 0..) |field, i| {
                if (mem.eql(u8, key, field)) {
                    const bit = 1 << i;
                    if (seen & bit != 0) return error.Invalid;
                    seen |= bit;
                    @field(policy, field) = switch (@FieldType(Policy, field)) {
                        Text => try literal(value),
                        u64 => try decimal(value),
                        bool => if (mem.eql(u8, value, "true")) true else if (mem.eql(u8, value, "false")) false else return error.Invalid,
                        else => unreachable,
                    };
                    break;
                }
            } else return error.Invalid;
        }
        if (seen != (1 << names.len) - 1) return error.Invalid;
        if (policy.min_status < 100 or policy.min_status > 599 or policy.slow_ms > 86_400_000) return error.Invalid;
        return policy;
    }
};

const Event = struct {
    service: u64,
    region: Text,
    status: u64,
    latency_ms: u64,
    bytes: u64,
    note: Text,

    fn valid(e: Event) bool {
        return e.service != 0 and e.status >= 100 and e.status <= 599 and e.latency_ms <= 86_400_000 and
            e.region.len != 0 and e.region.len <= 32 and e.note.len <= 256 and validText(e.region) and validText(e.note);
    }

    fn csv(line: []u8) !Event {
        var fields = Csv{ .rest = line };
        return .{
            .service = try fields.number(),
            .region = try fields.text(false),
            .status = try fields.number(),
            .latency_ms = try fields.number(),
            .bytes = try fields.number(),
            .note = try fields.text(true),
        };
    }

    fn json(line: Text, scratch: []u8) !Event {
        var fixed = std.heap.FixedBufferAllocator.init(scratch);
        var j = Json{ .rest = line, .arena = fixed.allocator() };
        const names = @typeInfo(Event).@"struct".field_names;
        var event: Event = undefined;
        var seen: u8 = 0;
        for (0..names.len) |n| {
            try j.expect(if (n == 0) '{' else ',');
            const idx = try j.fieldIndex();
            try j.expect(':');
            inline for (names, 0..) |field, i| {
                if (idx == i) {
                    const bit = 1 << i;
                    if (seen & bit != 0) return error.Invalid;
                    seen |= bit;
                    @field(event, field) = if (@FieldType(Event, field) == Text)
                        try j.string(256)
                    else
                        try j.number();
                    break;
                }
            } else return error.Invalid;
        }
        try j.expect('}');
        j.skip();
        if (j.rest.len != 0) return error.Invalid;
        return event;
    }
};

// Only the six-field object is accepted. Use the standard JSON decoder for escapes.
const Json = struct {
    rest: Text,
    arena: mem.Allocator,

    fn skip(j: *Json) void {
        j.rest = mem.trimStart(u8, j.rest, " \t\r\n");
    }

    fn expect(j: *Json, c: u8) !void {
        j.skip();
        if (j.rest.len == 0 or j.rest[0] != c) return error.Invalid;
        j.rest = j.rest[1..];
    }

    fn fieldIndex(j: *Json) !usize {
        const names = @typeInfo(Event).@"struct".field_names;
        j.skip();
        inline for (names, 0..) |field, i| {
            const quoted = "\"" ++ field ++ "\"";
            if (mem.startsWith(u8, j.rest, quoted)) {
                j.rest = j.rest[quoted.len..];
                return i;
            }
        }
        const key = try j.string(10);
        inline for (names, 0..) |field, i| {
            if (mem.eql(u8, key, field)) return i;
        }
        return error.Invalid;
    }

    fn number(j: *Json) !u64 {
        j.skip();
        return digits(&j.rest, false);
    }

    fn string(j: *Json, max: usize) !Text {
        j.skip();
        const s = j.rest;
        if (s.len == 0 or s[0] != '"') return error.Invalid;
        const end = mem.findAnyPos(u8, s, 1, "\"\\") orelse return error.Invalid;
        if (s[end] == '"') {
            if (end - 1 > max) return error.Invalid;
            j.rest = s[end + 1 ..];
            return s[1..end];
        }
        var scanner = std.json.Scanner.initCompleteInput(j.arena, s);
        defer scanner.deinit();
        const decoded = try scanner.nextAllocMax(j.arena, .alloc_if_needed, max);
        j.rest = s[scanner.cursor..];
        return switch (decoded) {
            .string => |v| v,
            .allocated_string => |v| v,
            else => return error.Invalid,
        };
    }
};

const Csv = struct {
    rest: []u8,

    fn number(c: *Csv) !u64 {
        var s = c.rest;
        const quoted = s.len > 0 and s[0] == '"';
        if (quoted) s = s[1..];
        const n = try digits(&s, true);
        if (quoted) {
            if (s.len == 0 or s[0] != '"') return error.Invalid;
            s = s[1..];
        }
        if (s.len == 0 or s[0] != ',') return error.Invalid;
        c.rest = s[1..];
        return n;
    }

    // Double quotes collapse in the portion of the line already consumed.
    fn text(c: *Csv, comptime last: bool) !Text {
        const s = c.rest;
        if (s.len == 0 or s[0] != '"') {
            const comma = mem.findScalar(u8, s, ',');
            if ((comma == null) != last) return error.Invalid;
            const end = comma orelse s.len;
            if (mem.findScalar(u8, s[0..end], '"') != null) return error.Invalid;
            if (!last) c.rest = s[end + 1 ..];
            return s[0..end];
        }
        var from: usize = 1;
        var used: usize = 1;
        while (true) {
            const q = mem.findScalarPos(u8, s, from, '"') orelse return error.Invalid;
            const n = q - from;
            if (used != from) mem.copyForwards(u8, s[used..][0..n], s[from..q]);
            used += n;
            from = q + 1;
            if (from == s.len or s[from] != '"') break;
            s[used] = '"';
            used += 1;
            from += 1;
        }
        if (last) {
            if (from != s.len) return error.Invalid;
        } else {
            if (from == s.len or s[from] != ',') return error.Invalid;
            c.rest = s[from + 1 ..];
        }
        return s[1..used];
    }
};

const Keyed = struct {
    secret: [16]u8,

    pub fn hash(ctx: Keyed, id: u64) u64 {
        var le: [8]u8 = undefined;
        mem.writeInt(u64, &le, id, .little);
        return std.hash.SipHash64(1, 3).toInt(&le, &ctx.secret);
    }

    pub fn eql(_: Keyed, a: u64, b: u64) bool {
        return a == b;
    }
};

const Service = struct {
    service: u64,
    hits: u64 = 0,
    bytes: u64 = 0,
    worst_ms: u64 = 0,
    note: Text,

    fn less(_: void, a: Service, b: Service) bool {
        return a.service < b.service;
    }
};

const Index = std.HashMap(u64, usize, Keyed, 80);
const Report = struct {
    index: Index,
    groups: std.ArrayList(Service) = .empty,
    rows: u64 = 0,
    invalid: u64 = 0,
    selected: u64 = 0,

    fn deinit(r: *Report) void {
        for (r.groups.items) |g| alloc.free(g.note);
        r.groups.deinit(alloc);
        r.index.deinit();
    }

    fn add(r: *Report, p: Policy, e: Event) !void {
        if (!e.valid()) {
            r.invalid += 1;
            return;
        }
        if (!mem.eql(u8, e.region, p.region)) return;
        if (e.status < p.min_status and !(p.include_slow and e.latency_ms >= p.slow_ms)) return;
        r.selected += 1;
        const entry = try r.index.getOrPut(e.service);
        if (!entry.found_existing) {
            // Only the first selected note must survive a buffer refill.
            const note = try alloc.dupe(u8, e.note);
            errdefer alloc.free(note);
            entry.value_ptr.* = r.groups.items.len;
            try r.groups.append(alloc, .{ .service = e.service, .note = note });
        }
        const g = &r.groups.items[entry.value_ptr.*];
        g.hits += 1;
        g.bytes += e.bytes;
        g.worst_ms = @max(g.worst_ms, e.latency_ms);
    }

    fn read(r: *Report, io: Io, p: Policy, path: Text, comptime csv: bool) !void {
        const file = try Io.Dir.cwd().openFile(io, path, .{});
        defer file.close(io);
        var buffer: [block_size]u8 = undefined;
        // Scratch holds at most six decoded keys, a region and a note, plus allocator slack.
        var scratch: [1024]u8 = undefined;
        var reader = file.readerStreaming(io, &buffer);
        const in = &reader.interface;
        if (csv) {
            const first = (try nextLine(in)) orelse return error.InvalidHeader;
            if (!mem.eql(u8, first, header)) return error.InvalidHeader;
        }
        while (try nextLine(in)) |line| {
            r.rows += 1;
            if (line.len == 0 or line.len > limit) {
                r.invalid += 1;
                continue;
            }
            const e = (if (csv) Event.csv(line) else Event.json(line, &scratch)) catch {
                r.invalid += 1;
                continue;
            };
            try r.add(p, e);
        }
    }

    fn render(r: *Report, io: Io, title: Text) !void {
        mem.sortUnstable(Service, r.groups.items, {}, Service.less);
        var buffer: [block_size]u8 = undefined;
        var output = Io.File.stdout().writerStreaming(io, &buffer);
        const out = &output.interface;
        try std.json.Stringify.value(.{
            .title = title,
            .rows = r.rows,
            .invalid = r.invalid,
            .selected = r.selected,
            .services = r.groups.items,
        }, .{}, out);
        try out.writeAll("\n<table><caption>");
        try html(out, title);
        try out.writeAll("</caption>");
        for (r.groups.items) |g| {
            try out.print("<tr><td>{d}</td><td>{d}</td><td>{d}</td><td>{d}</td><td>", .{ g.service, g.hits, g.bytes, g.worst_ms });
            try html(out, g.note);
            try out.writeAll("</td></tr>");
        }
        try out.writeAll("</table>\n");
        try out.flush();
    }
};

// Only remove CR when an LF actually follows it.
fn nextLine(in: *Io.Reader) !?[]u8 {
    const raw = in.takeDelimiterInclusive('\n') catch |err| switch (err) {
        // An oversized record is invalid like an empty line. Consume it exactly once.
        error.StreamTooLong => {
            _ = in.discardDelimiterInclusive('\n') catch |discard| switch (discard) {
                error.EndOfStream => 0,
                else => return discard,
            };
            return in.buffer[0..0];
        },
        error.EndOfStream => {
            const tail = in.buffered();
            if (tail.len == 0) return null;
            in.tossBuffered();
            return tail;
        },
        else => return err,
    };
    const n = raw.len - 1;
    return raw[0..if (n > 0 and raw[n - 1] == '\r') n - 1 else n];
}

fn html(out: *Io.Writer, s: Text) !void {
    var start: usize = 0;
    for (s, 0..) |b, i| {
        const entity: Text = switch (b) {
            '&' => "&amp;",
            '"' => "&quot;",
            '\'' => "&#39;",
            '<' => "&lt;",
            '>' => "&gt;",
            else => continue,
        };
        try out.writeAll(s[start..i]);
        try out.writeAll(entity);
        start = i + 1;
    }
    try out.writeAll(s[start..]);
}

pub fn main(init: std.process.Init) !u8 {
    const args = init.minimal.args.vector;
    if (args.len != 5 or !mem.eql(u8, mem.span(args[1]), "keyed")) return 2;
    const io = init.io;
    var buf: [4097]u8 = undefined;
    const src = try Io.Dir.cwd().readFile(io, mem.span(args[2]), &buf);
    const policy = Policy.parse(src) catch return 1;
    var ctx: Keyed = undefined;
    try io.randomSecure(&ctx.secret);
    var report = Report{ .index = Index.initContext(alloc, ctx) };
    defer report.deinit();
    try report.read(io, policy, mem.span(args[3]), true);
    try report.read(io, policy, mem.span(args[4]), false);
    try report.render(io, policy.title);
    return 0;
}

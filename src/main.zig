const std = @import("std");
pub const chacha = @import("chacha20.zig");
pub const poly = @import("poly1305.zig");
pub const aead = @import("aead.zig");
pub const curve = @import("curve25519.zig");
pub const wireguard = @import("wireguard.zig");
pub const blake2s = @import("blake2s.zig");
pub const replay = @import("replay.zig");
pub const noise = @import("noise.zig");
pub const session = @import("session.zig");
pub const selftest = @import("selftest.zig");
pub const pqpsk = @import("pqpsk.zig");

pub const VERSION = "0.3.2";

const Writer = std.Io.Writer;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var out_buf: [4096]u8 = undefined;
    var stdout_file = std.Io.File.stdout().writerStreaming(io, &out_buf);
    const out = &stdout_file.interface;
    var err_buf: [1024]u8 = undefined;
    var stderr_file = std.Io.File.stderr().writerStreaming(io, &err_buf);
    const err = &stderr_file.interface;
    var in_buf: [4096]u8 = undefined;
    var stdin_file = std.Io.File.stdin().readerStreaming(io, &in_buf);

    var arg_it = try init.minimal.args.iterateAllocator(init.gpa);
    defer arg_it.deinit();
    var args_list = std.ArrayList([]const u8).empty;
    defer args_list.deinit(init.gpa);
    _ = arg_it.next(); // skip prog name
    while (arg_it.next()) |a| try args_list.append(init.gpa, a);

    const code = run(io, args_list.items, &stdin_file.interface, out, err) catch |e| blk: {
        err.print("pyrope: {s}\n", .{if (e == error.WriteFailed) "cannot write the output" else @errorName(e)}) catch {};
        if (e == error.WriteFailed) out.end = 0;
        break :blk 1;
    };
    out.flush() catch {
        err.writeAll("pyrope: cannot write the output\n") catch {};
        err.flush() catch {};
        std.process.exit(1);
    };
    err.flush() catch {};
    // Keys passed through both buffers.
    std.crypto.secureZero(u8, &out_buf);
    std.crypto.secureZero(u8, &in_buf);
    if (code != 0) std.process.exit(code);
}

const Args = struct {
    items: []const []const u8,

    fn next(self: *Args) ?[]const u8 {
        if (self.items.len == 0) return null;
        defer self.items = self.items[1..];
        return self.items[0];
    }
};

fn run(io: std.Io, arg_items: []const []const u8, in: *std.Io.Reader, out: *Writer, err: *Writer) !u8 {
    var args = Args{ .items = arg_items };

    const cmd = args.next() orelse {
        try printUsage(out);
        return 0;
    };

    if (eql(cmd, "--help") or eql(cmd, "-h") or eql(cmd, "help")) {
        try printUsage(out);
        return 0;
    }

    if (eql(cmd, "--version") or eql(cmd, "-v")) {
        try out.print("Pyrope v{s} (Constant-Time WireGuard / ChaCha20-Poly1305 Tunnel)\n", .{VERSION});
        return 0;
    }

    for ([_][]const u8{ "keygen", "genkey", "pubkey", "genpsk", "pq-genkey", "pq-pubkey", "pq-encap", "pq-decap" }) |name| {
        const allowed: usize = if (eql(name, "pq-decap")) 1 else 0;
        if (eql(cmd, name) and args.items.len > allowed) {
            try err.print("pyrope: {s}: unexpected argument '{s}'\n", .{ cmd, args.items[allowed] });
            return 2;
        }
    }

    if (eql(cmd, "bench")) {
        var megabytes: usize = 10;
        var json = false;
        while (args.next()) |a| {
            if (eql(a, "--json")) {
                json = true;
            } else {
                megabytes = std.fmt.parseInt(usize, a, 10) catch {
                    try err.print("pyrope: bench expects a size in megabytes, got '{s}'\n", .{a});
                    return 2;
                };
                if (megabytes == 0 or megabytes > 1 << 20) {
                    try err.print("pyrope: bench size must be between 1 and 1048576 MB\n", .{});
                    return 2;
                }
            }
        }
        try runBenchmark(io, out, megabytes, json);
        return 0;
    }

    if (eql(cmd, "keygen")) {
        var priv = try randomPrivateKey(io);
        defer std.crypto.secureZero(u8, &priv);
        var pub_key: [32]u8 = undefined;
        curve.Curve25519.getPublicKey(&priv, &pub_key);
        const priv_hex = std.fmt.bytesToHex(priv, .lower);
        const pub_hex = std.fmt.bytesToHex(pub_key, .lower);
        try out.print("Curve25519 Keypair Generated:\nPrivate: {s}\nPublic:  {s}\n", .{ &priv_hex, &pub_hex });
        return 0;
    }

    if (eql(cmd, "genkey")) {
        var priv = try randomPrivateKey(io);
        defer std.crypto.secureZero(u8, &priv);
        try writeBase64Key(out, &priv);
        return 0;
    }

    if (eql(cmd, "pubkey")) {
        const line = (in.takeDelimiter('\n') catch null) orelse "";
        var priv = decodeBase64Key(line) catch {
            try err.print("pyrope: pubkey expects a base64 X25519 private key (44 characters) on stdin\n", .{});
            return 1;
        };
        defer std.crypto.secureZero(u8, &priv);
        var pub_key: [32]u8 = undefined;
        curve.Curve25519.getPublicKey(&priv, &pub_key);
        try writeBase64Key(out, &pub_key);
        return 0;
    }

    if (eql(cmd, "genpsk")) {
        var psk: [32]u8 = undefined;
        try io.randomSecure(&psk);
        defer std.crypto.secureZero(u8, &psk);
        try writeBase64Key(out, &psk);
        return 0;
    }

    if (eql(cmd, "pq-genkey")) {
        var seed: [pqpsk.seed_length]u8 = undefined;
        try io.randomSecure(&seed);
        defer std.crypto.secureZero(u8, &seed);
        try writeBase64(out, &seed);
        return 0;
    }

    if (eql(cmd, "pq-pubkey")) {
        const line = (in.takeDelimiter('\n') catch null) orelse "";
        var seed = pqpsk.decodeBase64(pqpsk.seed_length, line) catch {
            try err.print("pyrope: pq-pubkey expects a base64 ML-KEM-768 seed (from pq-genkey) on stdin\n", .{});
            return 1;
        };
        defer std.crypto.secureZero(u8, &seed);
        const pk = pqpsk.publicKeyBytes(&seed) catch {
            try err.print("pyrope: invalid ML-KEM-768 seed\n", .{});
            return 1;
        };
        try writeBase64(out, &pk);
        return 0;
    }

    if (eql(cmd, "pq-encap")) {
        const line = (in.takeDelimiter('\n') catch null) orelse "";
        const pk = pqpsk.decodeBase64(pqpsk.public_key_length, line) catch {
            try err.print("pyrope: pq-encap expects the peer's base64 ML-KEM-768 public key (from pq-pubkey) on stdin\n", .{});
            return 1;
        };
        var rnd: [pqpsk.encaps_seed_length]u8 = undefined;
        try io.randomSecure(&rnd);
        defer std.crypto.secureZero(u8, &rnd);
        var e = pqpsk.encapsulate(&pk, &rnd) catch {
            try err.print("pyrope: invalid ML-KEM-768 public key\n", .{});
            return 1;
        };
        defer std.crypto.secureZero(u8, &e.psk);
        try writeBase64(out, &e.ciphertext);
        try writeBase64Key(out, &e.psk);
        return 0;
    }

    if (eql(cmd, "pq-decap")) {
        const ct_text = args.next() orelse {
            try err.print("pyrope: pq-decap expects the ciphertext (from the peer's pq-encap) as its argument\n", .{});
            return 2;
        };
        const ct = pqpsk.decodeBase64(pqpsk.ciphertext_length, ct_text) catch {
            try err.print("pyrope: the ciphertext is not {d} bytes of base64\n", .{pqpsk.ciphertext_length});
            return 1;
        };
        const line = (in.takeDelimiter('\n') catch null) orelse "";
        var seed = pqpsk.decodeBase64(pqpsk.seed_length, line) catch {
            try err.print("pyrope: pq-decap expects your base64 ML-KEM-768 seed (from pq-genkey) on stdin\n", .{});
            return 1;
        };
        defer std.crypto.secureZero(u8, &seed);
        var psk = pqpsk.decapsulate(&seed, &ct) catch {
            try err.print("pyrope: invalid ML-KEM-768 seed or ciphertext\n", .{});
            return 1;
        };
        defer std.crypto.secureZero(u8, &psk);
        try writeBase64Key(out, &psk);
        return 0;
    }

    if (eql(cmd, "selftest")) {
        var json = false;
        while (args.next()) |a| {
            if (eql(a, "--json")) json = true else {
                try err.print("pyrope: unknown selftest option '{s}'\n", .{a});
                return 2;
            }
        }
        var seed: [32]u8 = undefined;
        try io.randomSecure(&seed);
        var csprng = std.Random.DefaultCsprng.init(seed);
        std.crypto.secureZero(u8, &seed);
        const wall = std.Io.Clock.real.now(io).nanoseconds;
        const report = selftest.run(csprng.random(), @intCast(@max(wall, 0)));
        try printSelftest(out, &report, json);
        return if (report.passed()) 0 else 1;
    }

    try err.print("pyrope: unknown command '{s}'\n", .{cmd});
    try printUsage(err);
    return 2;
}

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn printUsage(out: *Writer) !void {
    try out.writeAll(
        \\Pyrope: Constant-Time WireGuard / ChaCha20-Poly1305 Tunnel
        \\Usage: pyrope <command> [options]
        \\
        \\Commands:
        \\  genkey                     Print a new base64 X25519 private key
        \\  pubkey                     Read a base64 private key on stdin, print its public key
        \\  keygen                     Print a new keypair in hex
        \\  genpsk                     Print a new random base64 pre-shared key (as wg genpsk)
        \\
        \\Post-quantum pre-shared key (ML-KEM-768), for the PresharedKey of both peers:
        \\  pq-genkey                  Print a new base64 ML-KEM-768 seed (secret; keep it like a private key)
        \\  pq-pubkey                  Read a seed on stdin, print its ML-KEM-768 public key (send it to the peer)
        \\  pq-encap                   Read the peer's public key on stdin; print a ciphertext (send it back)
        \\                             on the first line and the PSK on the second
        \\  pq-decap CIPHERTEXT        Read your seed on stdin, print the PSK
        \\
        \\  selftest [--json]          Run a loopback handshake, cookie and transport self-test
        \\  bench [megabytes] [--json] Benchmark AEAD throughput and handshake rate
        \\  --version, -v              Print version
        \\  --help, -h                 Print this help message
        \\
    );
}

fn randomPrivateKey(io: std.Io) ![32]u8 {
    var raw: [32]u8 = undefined;
    try io.randomSecure(&raw);
    var priv: [32]u8 = undefined;
    curve.Curve25519.clampScalar(&raw, &priv);
    std.crypto.secureZero(u8, &raw);
    return priv;
}

fn writeBase64(out: *Writer, data: []const u8) !void {
    var buf: [2048]u8 = undefined;
    const enc = std.base64.standard.Encoder.encode(buf[0..std.base64.standard.Encoder.calcSize(data.len)], data);
    try out.print("{s}\n", .{enc});
    std.crypto.secureZero(u8, &buf);
}

fn writeBase64Key(out: *Writer, key: *const [32]u8) !void {
    var buf: [44]u8 = undefined;
    const enc = std.base64.standard.Encoder.encode(&buf, key);
    try out.print("{s}\n", .{enc});
    std.crypto.secureZero(u8, &buf);
}

pub fn decodeBase64Key(text: []const u8) ![32]u8 {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    if (trimmed.len != 44) return error.InvalidKey;
    const dec = std.base64.standard.Decoder;
    if ((dec.calcSizeForSlice(trimmed) catch return error.InvalidKey) != 32) return error.InvalidKey;
    var key: [32]u8 = undefined;
    dec.decode(&key, trimmed) catch return error.InvalidKey;
    return key;
}

fn printSelftest(out: *Writer, report: *const selftest.Report, json: bool) !void {
    const ipub = std.fmt.bytesToHex(report.initiator_public, .lower);
    const rpub = std.fmt.bytesToHex(report.responder_public, .lower);
    if (json) {
        try out.print("{{\"version\":\"{s}\",\"passed\":{},\"initiator_public\":\"{s}\",\"responder_public\":\"{s}\",\"steps\":[", .{ VERSION, report.passed(), &ipub, &rpub });
        for (report.items(), 0..) |s, i| {
            if (i > 0) try out.writeAll(",");
            try out.print("{{\"name\":\"{s}\",\"ok\":{}}}", .{ s.name, s.ok });
        }
        try out.writeAll("]}\n");
        return;
    }
    try out.print("Loopback self-test (initiator {s}..., responder {s}...)\n", .{ ipub[0..8], rpub[0..8] });
    for (report.items()) |s| {
        try out.print("  [{s}] {s}\n", .{ if (s.ok) "ok" else "FAIL", s.name });
    }
    try out.print("{s}\n", .{if (report.passed()) "PASS" else "FAIL"});
}

const BenchResult = struct {
    name: []const u8,
    bytes: u64,
    ns: u64,

    fn mbPerSec(self: BenchResult) f64 {
        if (self.ns == 0) return 0;
        return (@as(f64, @floatFromInt(self.bytes)) / (1024.0 * 1024.0)) / (@as(f64, @floatFromInt(self.ns)) / 1e9);
    }
};

fn nowNs(io: std.Io) i96 {
    return std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds;
}

fn elapsed(io: std.Io, t0: i96) u64 {
    return @intCast(@max(nowNs(io) - t0, 1));
}

fn runBenchmark(io: std.Io, out: *Writer, megabytes: usize, json: bool) !void {
    var key: [32]u8 = @splat(0x55);
    const nonce: [12]u8 = @splat(0x11);
    const xnonce: [24]u8 = @splat(0x22);
    var chunk: [65536]u8 = @splat(0xA5);
    var ct: [65536]u8 = undefined;
    var tag: [16]u8 = undefined;

    const iterations = @max((megabytes * 1024 * 1024) / chunk.len, 1);
    const total: u64 = iterations * chunk.len;

    var results: [4]BenchResult = undefined;

    var t0 = nowNs(io);
    for (0..iterations) |_| {
        aead.ChaCha20Poly1305.encrypt(&key, &nonce, "bench_aad", &chunk, &ct, &tag);
        key[0] ^= tag[0]; // keep the work observable
    }
    results[0] = .{ .name = "chacha20poly1305_seal", .bytes = total, .ns = elapsed(io, t0) };

    aead.ChaCha20Poly1305.encrypt(&key, &nonce, "bench_aad", &chunk, &ct, &tag);
    t0 = nowNs(io);
    for (0..iterations) |_| {
        try aead.ChaCha20Poly1305.decrypt(&key, &nonce, "bench_aad", &ct, &tag, &chunk);
    }
    results[1] = .{ .name = "chacha20poly1305_open", .bytes = total, .ns = elapsed(io, t0) };

    t0 = nowNs(io);
    for (0..iterations) |_| {
        aead.XChaCha20Poly1305.encrypt(&key, &xnonce, "bench_aad", &chunk, &ct, &tag);
        key[1] ^= tag[0];
    }
    results[2] = .{ .name = "xchacha20poly1305_seal", .bytes = total, .ns = elapsed(io, t0) };

    // Transport path: 1420-byte packets through a Session (padding + framing).
    var keys = noise.SessionKeys{ .send_key = key, .recv_key = key, .local_index = 1, .remote_index = 1, .is_initiator = true };
    var s = session.Session.init(keys, 0);
    var pkt: [session.paddedLength(1420, 0) + wireguard.TRANSPORT_OVERHEAD]u8 = undefined;
    const pkts: usize = @intCast(@max(total / 1420, 1));
    t0 = nowNs(io);
    for (0..pkts) |_| {
        _ = try s.encrypt(chunk[0..1420], &pkt, 0);
    }
    results[3] = .{ .name = "transport_encrypt_1420", .bytes = pkts * 1420, .ns = elapsed(io, t0) };
    keys.send_key = @splat(0);

    // Full handshakes per second (initiation + response + key derivation).
    var prng = std.Random.DefaultPrng.init(1);
    const rnd = prng.random();
    var ka: [32]u8 = undefined;
    var kb: [32]u8 = undefined;
    rnd.bytes(&ka);
    rnd.bytes(&kb);
    const a = noise.LocalIdentity.init(&ka);
    const b = noise.LocalIdentity.init(&kb);
    var ap = [_]noise.Peer{noise.Peer.init(&a, &b.public_key, null)};
    var bp = [_]noise.Peer{noise.Peer.init(&b, &a.public_key, null)};
    const handshakes: u64 = 200;
    t0 = nowNs(io);
    var i: u64 = 0;
    while (i < handshakes) : (i += 1) {
        var e: [32]u8 = undefined;
        rnd.bytes(&e);
        const now = (i + 1) * noise.NS_PER_SEC;
        const m1 = try noise.createInitiation(&a, &ap[0], &e, &noise.tai64n(i + 1, 0), @intCast(i), now);
        const rp = try noise.consumeInitiation(&b, &bp, &m1, now);
        rnd.bytes(&e);
        const m2 = try noise.createResponse(&b, rp, &e, @intCast(i), now);
        const ip = try noise.consumeResponse(&a, &ap, &m2, now);
        _ = try noise.deriveKeys(ip);
        _ = try noise.deriveKeys(rp);
    }
    const hs_ns = elapsed(io, t0);
    const hs_per_sec = @as(f64, @floatFromInt(handshakes)) / (@as(f64, @floatFromInt(hs_ns)) / 1e9);

    if (json) {
        try out.print("{{\"version\":\"{s}\",\"megabytes\":{d},\"results\":[", .{ VERSION, megabytes });
        for (results, 0..) |r, idx| {
            if (idx > 0) try out.writeAll(",");
            try out.print("{{\"name\":\"{s}\",\"bytes\":{d},\"ns\":{d},\"mb_per_s\":{d:.1}}}", .{ r.name, r.bytes, r.ns, r.mbPerSec() });
        }
        try out.print("],\"handshakes\":{{\"count\":{d},\"ns\":{d},\"per_s\":{d:.1}}}}}\n", .{ handshakes, hs_ns, hs_per_sec });
        return;
    }
    try out.print("AEAD throughput ({d} MB per run):\n", .{megabytes});
    for (results) |r| {
        try out.print("  {s:<24} {d:>10.1} MB/s\n", .{ r.name, r.mbPerSec() });
    }
    try out.print("Full handshakes: {d} in {d:.3} s ({d:.1}/s)\n", .{ handshakes, @as(f64, @floatFromInt(hs_ns)) / 1e9, hs_per_sec });
}

// C-ABI Export Symbols. Data pointers may be NULL when their length is 0.
fn slice(ptr: ?[*]const u8, len: usize) []const u8 {
    return if (len == 0) &.{} else ptr.?[0..len];
}

fn sliceMut(ptr: ?[*]u8, len: usize) []u8 {
    return if (len == 0) &.{} else ptr.?[0..len];
}

pub export fn pyrope_x25519(scalar: [*]const u8, point: [*]const u8, out: [*]u8) void {
    const s: *const [32]u8 = @ptrCast(scalar);
    const p: *const [32]u8 = @ptrCast(point);
    const o: *[32]u8 = @ptrCast(out);
    curve.Curve25519.scalarMult(s, p, o);
}

pub export fn pyrope_aead_encrypt(
    key: [*]const u8,
    nonce: [*]const u8,
    aad_ptr: ?[*]const u8,
    aad_len: usize,
    pt_ptr: ?[*]const u8,
    pt_len: usize,
    out_ct: ?[*]u8,
    out_tag: [*]u8,
) void {
    const k: *const [32]u8 = @ptrCast(key);
    const n: *const [12]u8 = @ptrCast(nonce);
    const t: *[16]u8 = @ptrCast(out_tag);
    aead.ChaCha20Poly1305.encrypt(k, n, slice(aad_ptr, aad_len), slice(pt_ptr, pt_len), sliceMut(out_ct, pt_len), t);
}

pub export fn pyrope_aead_decrypt(
    key: [*]const u8,
    nonce: [*]const u8,
    aad_ptr: ?[*]const u8,
    aad_len: usize,
    ct_ptr: ?[*]const u8,
    ct_len: usize,
    tag: [*]const u8,
    out_pt: ?[*]u8,
) i32 {
    const k: *const [32]u8 = @ptrCast(key);
    const n: *const [12]u8 = @ptrCast(nonce);
    const t: *const [16]u8 = @ptrCast(tag);
    aead.ChaCha20Poly1305.decrypt(k, n, slice(aad_ptr, aad_len), slice(ct_ptr, ct_len), t, sliceMut(out_pt, ct_len)) catch {
        return -1; // Auth failure
    };
    return 0; // Success
}

/// XChaCha20-Poly1305 with a 24-byte nonce (draft-irtf-cfrg-xchacha).
pub export fn pyrope_xaead_encrypt(
    key: [*]const u8,
    nonce: [*]const u8,
    aad_ptr: ?[*]const u8,
    aad_len: usize,
    pt_ptr: ?[*]const u8,
    pt_len: usize,
    out_ct: ?[*]u8,
    out_tag: [*]u8,
) void {
    const k: *const [32]u8 = @ptrCast(key);
    const n: *const [24]u8 = @ptrCast(nonce);
    const t: *[16]u8 = @ptrCast(out_tag);
    aead.XChaCha20Poly1305.encrypt(k, n, slice(aad_ptr, aad_len), slice(pt_ptr, pt_len), sliceMut(out_ct, pt_len), t);
}

/// Returns 0 on success, -1 when authentication fails (nothing is written).
pub export fn pyrope_xaead_decrypt(
    key: [*]const u8,
    nonce: [*]const u8,
    aad_ptr: ?[*]const u8,
    aad_len: usize,
    ct_ptr: ?[*]const u8,
    ct_len: usize,
    tag: [*]const u8,
    out_pt: ?[*]u8,
) i32 {
    const k: *const [32]u8 = @ptrCast(key);
    const n: *const [24]u8 = @ptrCast(nonce);
    const t: *const [16]u8 = @ptrCast(tag);
    aead.XChaCha20Poly1305.decrypt(k, n, slice(aad_ptr, aad_len), slice(ct_ptr, ct_len), t, sliceMut(out_pt, ct_len)) catch return -1;
    return 0;
}

/// Derives the X25519 public key for a private key. Returns 0.
pub export fn pyrope_x25519_public_key(private_key: [*]const u8, out_public: [*]u8) i32 {
    const p: *const [32]u8 = @ptrCast(private_key);
    const o: *[32]u8 = @ptrCast(out_public);
    curve.Curve25519.getPublicKey(p, o);
    return 0;
}

test "base64 key decoding accepts wg-style keys and rejects malformed input" {
    const k = try decodeBase64Key("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\n");
    try std.testing.expectEqual(@as(u8, 0x77), k[0]);
    try std.testing.expectEqual(@as(u8, 0x2a), k[31]);
    try std.testing.expectError(error.InvalidKey, decodeBase64Key(""));
    try std.testing.expectError(error.InvalidKey, decodeBase64Key("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LC=="));
    try std.testing.expectError(error.InvalidKey, decodeBase64Key("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo"));
    try std.testing.expectError(error.InvalidKey, decodeBase64Key("!wdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="));
}

test "C-ABI exports round trip" {
    const key: [32]u8 = @splat(7);
    const nonce: [24]u8 = @splat(9);
    const msg = "c-abi xchacha";
    var ct: [msg.len]u8 = undefined;
    var tag: [16]u8 = undefined;
    pyrope_xaead_encrypt(&key, &nonce, "ad", 2, msg, msg.len, &ct, &tag);
    var pt: [msg.len]u8 = undefined;
    try std.testing.expectEqual(@as(i32, 0), pyrope_xaead_decrypt(&key, &nonce, "ad", 2, &ct, ct.len, &tag, &pt));
    try std.testing.expectEqualStrings(msg, &pt);
    tag[3] ^= 1;
    try std.testing.expectEqual(@as(i32, -1), pyrope_xaead_decrypt(&key, &nonce, "ad", 2, &ct, ct.len, &tag, &pt));

    // No additional data and an empty message: NULL pointers.
    pyrope_aead_encrypt(&key, &nonce, null, 0, null, 0, null, &tag);
    try std.testing.expectEqual(@as(i32, 0), pyrope_aead_decrypt(&key, &nonce, null, 0, null, 0, &tag, null));

    var p1: [32]u8 = undefined;
    var p2: [32]u8 = undefined;
    _ = pyrope_x25519_public_key(&key, &p1);
    pyrope_x25519(&key, &curve.Curve25519.BASE_POINT, &p2);
    try std.testing.expectEqualSlices(u8, &p1, &p2);
}

fn runForTest(args: []const []const u8, input: []const u8, out: *Writer, err: *Writer) !u8 {
    var in: std.Io.Reader = .fixed(input);
    return run(std.testing.io, args, &in, out, err);
}

test "command line: usage errors leave stdout empty, extra arguments are refused" {
    var out_buf: [8192]u8 = undefined;
    var err_buf: [8192]u8 = undefined;
    const cases = [_][]const []const u8{
        &.{"genky"},            &.{ "genkey", "x" },    &.{ "pubkey", "--hex" },
        &.{ "genpsk", "1" },    &.{ "pq-genkey", "x" }, &.{ "pq-decap", "a", "b" },
        &.{ "bench", "--jsn" }, &.{ "bench", "0" },     &.{ "selftest", "-x" },
        &.{"pq-decap"},
    };
    for (cases) |args| {
        var out: Writer = .fixed(&out_buf);
        var err: Writer = .fixed(&err_buf);
        try std.testing.expectEqual(2, try runForTest(args, "", &out, &err));
        try std.testing.expectEqualStrings("", out.buffered());
        try std.testing.expect(err.buffered().len > 0);
    }
}

test "command line: key commands agree with each other and reject damaged input" {
    var bufs: [5][4096]u8 = undefined;
    var err_buf: [1024]u8 = undefined;
    var err: Writer = .fixed(&err_buf);
    var seed: Writer = .fixed(&bufs[0]);
    try std.testing.expectEqual(0, try runForTest(&.{"pq-genkey"}, "", &seed, &err));
    var pk: Writer = .fixed(&bufs[1]);
    try std.testing.expectEqual(0, try runForTest(&.{"pq-pubkey"}, seed.buffered(), &pk, &err));
    var encap: Writer = .fixed(&bufs[2]);
    try std.testing.expectEqual(0, try runForTest(&.{"pq-encap"}, pk.buffered(), &encap, &err));
    var lines = std.mem.splitScalar(u8, encap.buffered(), '\n');
    const ciphertext = lines.next().?;
    var psk: Writer = .fixed(&bufs[3]);
    // Without the final newline, as `printf` or an editor may leave it.
    const seed_text = std.mem.trimEnd(u8, seed.buffered(), "\n");
    try std.testing.expectEqual(0, try runForTest(&.{ "pq-decap", ciphertext }, seed_text, &psk, &err));
    try std.testing.expectEqualStrings(lines.next().?, std.mem.trimEnd(u8, psk.buffered(), "\n"));

    var none: Writer = .fixed(&bufs[4]);
    for ([_][]const u8{ "", "\n", "AAAA", seed_text }) |bad| {
        err.end = 0;
        try std.testing.expectEqual(1, try runForTest(&.{"pubkey"}, bad, &none, &err));
        try std.testing.expectEqual(1, try runForTest(&.{"pq-encap"}, bad, &none, &err));
        try std.testing.expectEqual(0, none.buffered().len);
    }
}

test {
    _ = @import("chacha20.zig");
    _ = @import("poly1305.zig");
    _ = @import("aead.zig");
    _ = @import("curve25519.zig");
    _ = @import("wireguard.zig");
    _ = @import("blake2s.zig");
    _ = @import("replay.zig");
    _ = @import("noise.zig");
    _ = @import("session.zig");
    _ = @import("selftest.zig");
    _ = @import("pqpsk.zig");
}

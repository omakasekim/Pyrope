//! Post-quantum pre-shared keys for the WireGuard handshake.
//!
//! WireGuard's Noise_IKpsk2 handshake gets its secrecy from X25519, which a quantum computer breaks: traffic
//! recorded today could be decrypted later. The protocol has one slot for that, the 32-byte pre-shared key mixed
//! into the key schedule. If an attacker does not know the PSK, recorded handshakes stay secret even after X25519
//! falls. This module agrees on such a PSK with ML-KEM-768 (FIPS 203), so the two peers exchange only public
//! values, as they already do with WireGuard public keys, and the result works with any WireGuard
//! implementation (it goes in `PresharedKey`).
//!
//! As with WireGuard public keys, the ML-KEM public key and the ciphertext must reach the other side
//! authentically (over the channel you trust for exchanging WireGuard keys).
//!
//! The PSK is BLAKE2s-256, keyed with the ML-KEM shared secret, over a label, the public key and the ciphertext,
//! so it is bound to this exact exchange.

const std = @import("std");
const blake2s = @import("blake2s.zig");

pub const MLKem768 = std.crypto.kem.ml_kem.MLKem768;

pub const seed_length = MLKem768.seed_length; // 64: d || z
pub const public_key_length = MLKem768.PublicKey.encoded_length; // 1184
pub const ciphertext_length = MLKem768.ciphertext_length; // 1088
pub const encaps_seed_length = MLKem768.encaps_seed_length; // 32
pub const psk_length = 32;

const LABEL = "pyrope ML-KEM-768 WireGuard PSK v1";

pub const Error = error{ InvalidSeed, InvalidPublicKey, InvalidCiphertext, InvalidEncoding };

/// The ML-KEM-768 key pair a 64-byte seed stands for.
pub fn keyPair(seed: *const [seed_length]u8) Error!MLKem768.KeyPair {
    return MLKem768.KeyPair.generateDeterministic(seed.*) catch Error.InvalidSeed;
}

pub fn publicKeyBytes(seed: *const [seed_length]u8) Error![public_key_length]u8 {
    const kp = try keyPair(seed);
    return kp.public_key.toBytes();
}

fn derive(shared: *const [32]u8, pk: *const [public_key_length]u8, ct: *const [ciphertext_length]u8) [psk_length]u8 {
    var h = blake2s.Blake2s.init(psk_length, shared);
    h.update(LABEL);
    h.update(pk);
    h.update(ct);
    var out: [psk_length]u8 = undefined;
    h.final(&out);
    return out;
}

pub const Encapsulated = struct {
    ciphertext: [ciphertext_length]u8,
    psk: [psk_length]u8,
};

/// For the peer that received the other's ML-KEM public key: a ciphertext to send back, and the PSK.
/// `seed` is 32 bytes of fresh randomness.
pub fn encapsulate(peer_public: *const [public_key_length]u8, seed: *const [encaps_seed_length]u8) Error!Encapsulated {
    const pk = MLKem768.PublicKey.fromBytes(peer_public) catch return Error.InvalidPublicKey;
    var es = pk.encapsDeterministic(seed);
    defer std.crypto.secureZero(u8, &es.shared_secret);
    return .{ .ciphertext = es.ciphertext, .psk = derive(&es.shared_secret, peer_public, &es.ciphertext) };
}

/// For the peer that published the public key: the PSK from the ciphertext it got back.
pub fn decapsulate(seed: *const [seed_length]u8, ciphertext: *const [ciphertext_length]u8) Error![psk_length]u8 {
    const kp = try keyPair(seed);
    var shared = kp.secret_key.decaps(ciphertext) catch return Error.InvalidCiphertext;
    defer std.crypto.secureZero(u8, &shared);
    const pk = kp.public_key.toBytes();
    return derive(&shared, &pk, ciphertext);
}

/// Decodes standard base64 of exactly `n` bytes, ignoring surrounding whitespace.
pub fn decodeBase64(comptime n: usize, text: []const u8) Error![n]u8 {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    const dec = std.base64.standard.Decoder;
    const size = dec.calcSizeForSlice(trimmed) catch return Error.InvalidEncoding;
    if (size != n) return Error.InvalidEncoding;
    var out: [n]u8 = undefined;
    dec.decode(&out, trimmed) catch return Error.InvalidEncoding;
    return out;
}

pub fn base64Length(n: usize) usize {
    return std.base64.standard.Encoder.calcSize(n);
}

test "both sides derive the same PSK, bound to the exchange" {
    var seed: [seed_length]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @intCast(i);
    const pk = try publicKeyBytes(&seed);
    const seven: [encaps_seed_length]u8 = @splat(7);
    const eight: [encaps_seed_length]u8 = @splat(8);
    const e1 = try encapsulate(&pk, &seven);
    const psk = try decapsulate(&seed, &e1.ciphertext);
    try std.testing.expectEqualSlices(u8, &e1.psk, &psk);

    // Fresh randomness gives a different ciphertext and PSK.
    const e2 = try encapsulate(&pk, &eight);
    try std.testing.expect(!std.mem.eql(u8, &e1.psk, &e2.psk));

    // A tampered ciphertext gives a different PSK (ML-KEM rejects implicitly), so the handshake fails.
    var bad = e1.ciphertext;
    bad[100] ^= 1;
    const wrong = try decapsulate(&seed, &bad);
    try std.testing.expect(!std.mem.eql(u8, &wrong, &e1.psk));

    // Another key pair cannot recover it.
    var other: [seed_length]u8 = seed;
    other[0] ^= 0xff;
    const stolen = try decapsulate(&other, &e1.ciphertext);
    try std.testing.expect(!std.mem.eql(u8, &stolen, &e1.psk));
}

test "base64 sizes are checked exactly" {
    var seed: [seed_length]u8 = @splat(3);
    var buf: [base64Length(seed_length)]u8 = undefined;
    const enc = std.base64.standard.Encoder.encode(&buf, &seed);
    const back = try decodeBase64(seed_length, enc);
    try std.testing.expectEqualSlices(u8, &seed, &back);
    try std.testing.expectError(Error.InvalidEncoding, decodeBase64(seed_length, enc[0..40]));
    try std.testing.expectError(Error.InvalidEncoding, decodeBase64(32, "not base64!"));
    seed[0] = 0;
}

test "a malformed public key is refused" {
    var pk: [public_key_length]u8 = @splat(0xff);
    const one: [encaps_seed_length]u8 = @splat(1);
    try std.testing.expectError(Error.InvalidPublicKey, encapsulate(&pk, &one));
    pk[0] = 0;
}

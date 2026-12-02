//! JWS compact signing with Ed25519 and ECDSA P-256 keys (RFC 7515, RFC 7518, RFC 8037).

const std = @import("std");
const jwk = @import("jwk.zig");
const oidc = @import("oidc.zig");

const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;

pub const SigningKey = union(enum) {
    ed25519: Ed25519.KeyPair,
    es256: EcdsaP256.KeyPair,

    pub fn alg(self: SigningKey) jwk.Alg {
        return switch (self) {
            .ed25519 => .EdDSA,
            .es256 => .ES256,
        };
    }
};

pub const NamedKey = struct {
    kid: []const u8,
    key: SigningKey,
};

const encoder = std.base64.url_safe_no_pad.Encoder;

/// Returns `header.payload.signature`. The caller owns the result.
/// ES256 signatures are the raw r and s values joined, as RFC 7518 requires.
pub const SignError = Allocator.Error || error{InvalidKey};

pub fn sign(gpa: Allocator, key: SigningKey, kid: []const u8, payload_json: []const u8) SignError![]u8 {
    const header_json = try std.json.Stringify.valueAlloc(gpa, .{
        .alg = @tagName(key.alg()),
        .typ = "JWT",
        .kid = kid,
    }, .{});
    defer gpa.free(header_json);

    const signed_len = encoder.calcSize(header_json.len) + 1 + encoder.calcSize(payload_json.len);
    const signature_len = 64;
    comptime std.debug.assert(Ed25519.Signature.encoded_length == signature_len);
    comptime std.debug.assert(EcdsaP256.Signature.encoded_length == signature_len);
    const out = try gpa.alloc(u8, signed_len + 1 + encoder.calcSize(signature_len));
    errdefer gpa.free(out);

    var at: usize = 0;
    at += encoder.encode(out[at..], header_json).len;
    out[at] = '.';
    at += 1;
    at += encoder.encode(out[at..], payload_json).len;
    std.debug.assert(at == signed_len);

    var raw: [signature_len]u8 = undefined;
    raw = switch (key) {
        .ed25519 => |pair| (pair.sign(out[0..signed_len], null) catch return error.InvalidKey).toBytes(),
        .es256 => |pair| (pair.sign(out[0..signed_len], null) catch return error.InvalidKey).toBytes(),
    };
    out[at] = '.';
    at += 1;
    at += encoder.encode(out[at..], &raw).len;
    std.debug.assert(at == out.len);
    return out;
}

const testing = std.testing;

fn expectRoundTrip(key: SigningKey, algs: []const jwk.Alg) !void {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const kid = jwk.thumbprintKid(key);
    const token = try sign(gpa, key, &kid,
        \\{"iss":"https://p.example","aud":"c1","sub":"u1","nonce":"n","iat":100,"exp":400}
    );
    defer gpa.free(token);
    const jwks = try jwk.jwksJson(gpa, &.{.{ .kid = &kid, .key = key }});
    defer gpa.free(jwks);
    const verified = try oidc.verifyIdToken(arena.allocator(), token, jwks, .{
        .issuer = "https://p.example",
        .client_id = "c1",
        .nonce = "n",
        .now = 200,
        .algs = algs,
    });
    try testing.expectEqualStrings("u1", verified.subject);
}

test "an EdDSA token signed here passes verifyIdToken" {
    const pair = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(7)) catch unreachable;
    try expectRoundTrip(.{ .ed25519 = pair }, &.{.EdDSA});
}

test "an ES256 token signed here passes verifyIdToken" {
    const pair = EcdsaP256.KeyPair.generateDeterministic(@splat(7)) catch unreachable;
    try expectRoundTrip(.{ .es256 = pair }, &.{.ES256});
}

test "a changed payload byte gives BadSignature" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const key: SigningKey = .{ .ed25519 = Ed25519.KeyPair.generateDeterministic(@splat(7)) catch unreachable };
    const kid = jwk.thumbprintKid(key);
    const token = try sign(gpa, key, &kid,
        \\{"iss":"https://p.example","aud":"c1","sub":"u1","nonce":"n","iat":100,"exp":400}
    );
    defer gpa.free(token);
    const jwks = try jwk.jwksJson(gpa, &.{.{ .kid = &kid, .key = key }});
    defer gpa.free(jwks);
    const first_dot = std.mem.indexOfScalar(u8, token, '.').?;
    token[first_dot + 5] = if (token[first_dot + 5] == 'A') 'B' else 'A';
    try testing.expectError(error.BadSignature, oidc.verifyIdToken(arena.allocator(), token, jwks, .{
        .issuer = "https://p.example",
        .client_id = "c1",
        .nonce = "n",
        .now = 200,
    }));
}

test "the header carries alg, typ and kid" {
    const gpa = testing.allocator;
    const key: SigningKey = .{ .es256 = EcdsaP256.KeyPair.generateDeterministic(@splat(3)) catch unreachable };
    const token = try sign(gpa, key, "k\"1", "{}");
    defer gpa.free(token);
    const header_text = token[0..std.mem.indexOfScalar(u8, token, '.').?];
    var header: [64]u8 = undefined;
    try std.base64.url_safe_no_pad.Decoder.decode(&header, header_text);
    const size = try std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(header_text);
    try testing.expectEqualStrings("{\"alg\":\"ES256\",\"typ\":\"JWT\",\"kid\":\"k\\\"1\"}", header[0..size]);
}

test "a key pair with a mismatched public key gives InvalidKey" {
    const good = Ed25519.KeyPair.generateDeterministic(@splat(1)) catch unreachable;
    const other = Ed25519.KeyPair.generateDeterministic(@splat(2)) catch unreachable;
    const bad: SigningKey = .{ .ed25519 = .{ .public_key = other.public_key, .secret_key = good.secret_key } };
    try testing.expectError(error.InvalidKey, sign(testing.allocator, bad, "k", "{}"));
}

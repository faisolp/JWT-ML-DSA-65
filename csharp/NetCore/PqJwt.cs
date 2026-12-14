// Post-Quantum JWT (C# / .NET 10)
// ลายเซ็น: ML-DSA-65 (FIPS 204) ด้วยคลาส System.Security.Cryptography.MLDsa ที่มีมาในตัว
// header.alg = "ML-DSA-65" ตาม draft-ietf-cose-dilithium (JOSE)
//
// ไม่ต้องติดตั้ง NuGet เพิ่ม แต่ระบบปฏิบัติการต้องรองรับ ML-DSA (เช็กด้วย MLDsa.IsSupported):
//   - Windows: รุ่นที่มี ML-DSA ใน CNG (Windows 11 / Server 2025 ที่อัปเดตล่าสุด)
//   - Linux:   OpenSSL 3.5 ขึ้นไป
//   - macOS:   ยังไม่รองรับในตัว
// ถ้าใช้ .NET 6/8 หรือเครื่องที่ไม่รองรับ ให้ใช้เวอร์ชัน BouncyCastle (โฟลเดอร์ NetFramework48)

using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace PqJwtDemo;

public sealed class JwtException(string message) : Exception(message);

public sealed record VerifyOptions(string? Issuer = null, string? Audience = null, int LeewaySeconds = 30);

public static class PqJwt
{
    public const string Alg = "ML-DSA-65";
    private static readonly MLDsaAlgorithm Algorithm = MLDsaAlgorithm.MLDsa65;

    private static long Now() => DateTimeOffset.UtcNow.ToUnixTimeSeconds();

    private static byte[] FromB64u(string s)
    {
        try { return Base64Url.DecodeFromChars(s); }
        catch (FormatException) { throw new JwtException("invalid base64url"); }
    }

    // ---------- keys ----------
    /// <summary>สร้าง keypair ใหม่ (ต้อง Dispose ตัวที่คืนมา)</summary>
    public static MLDsa GenerateKey()
    {
        if (!MLDsa.IsSupported)
            throw new PlatformNotSupportedException("ML-DSA is not supported on this OS (needs OpenSSL 3.5+ or Windows with ML-DSA CNG)");
        return MLDsa.GenerateKey(Algorithm);
    }

    // การเก็บ/โหลดกุญแจ:
    //   key.ExportMLDsaPrivateSeed()             -> seed 32 ไบต์ (เก็บใน vault/KMS)
    //   MLDsa.ImportMLDsaPrivateSeed(alg, seed)  -> โหลด secret key กลับ
    //   key.ExportMLDsaPublicKey()               -> public key ดิบ 1,952 ไบต์ (แจกให้ service ที่ตรวจ token)
    //   MLDsa.ImportMLDsaPublicKey(alg, bytes)   -> โหลด public key สำหรับตรวจ token
    // ถ้าต้องแลกกุญแจกับเวอร์ชัน BouncyCastle (ซึ่งใช้ SPKI / PKCS#8) ให้ใช้
    //   ExportSubjectPublicKeyInfo / ImportSubjectPublicKeyInfo / ExportPkcs8PrivateKey / ImportPkcs8PrivateKey
    // ใน .NET 10 เมธอดกลุ่มนี้ยังเป็น experimental ต้องใส่ #pragma warning disable SYSLIB5006

    // ---------- sign ----------
    public static string Sign(
        IDictionary<string, object?> claims,
        MLDsa privateKey,
        int? expiresInSeconds = null,
        string? kid = null)
    {
        long now = Now();
        var payload = new JsonObject
        {
            ["iat"] = now,
            ["jti"] = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)),
        };
        foreach (var (k, v) in claims)
            payload[k] = JsonSerializer.SerializeToNode(v);
        if (expiresInSeconds is int ttl)
            payload["exp"] = now + ttl;

        var header = new JsonObject { ["alg"] = Alg, ["typ"] = "JWT" };
        if (!string.IsNullOrEmpty(kid)) header["kid"] = kid;

        string signingInput =
            $"{Base64Url.EncodeToString(Encoding.UTF8.GetBytes(header.ToJsonString()))}." +
            $"{Base64Url.EncodeToString(Encoding.UTF8.GetBytes(payload.ToJsonString()))}";

        if (privateKey.Algorithm != Algorithm) throw new JwtException("key is not ML-DSA-65");
        byte[] sig = privateKey.SignData(Encoding.ASCII.GetBytes(signingInput)); // context ว่าง เหมือนภาษาอื่น
        return $"{signingInput}.{Base64Url.EncodeToString(sig)}";
    }

    // ---------- verify ----------
    public static JsonObject Verify(string token, MLDsa publicKey, VerifyOptions? opts = null)
    {
        opts ??= new VerifyOptions();
        string[] parts = token.Split('.');
        if (parts.Length != 3) throw new JwtException("malformed token");
        var (h, p, s) = (parts[0], parts[1], parts[2]);

        JsonObject header;
        try { header = JsonNode.Parse(FromB64u(h)) as JsonObject ?? throw new JwtException("bad header"); }
        catch (JsonException) { throw new JwtException("bad header"); }

        // ล็อก alg ไว้ตายตัว — กัน alg confusion / "none"
        string? alg = header["alg"] is JsonValue v && v.TryGetValue(out string? a) ? a : null;
        if (alg != Alg) throw new JwtException($"unexpected alg: {alg ?? "null"}");

        if (publicKey.Algorithm != Algorithm) throw new JwtException("key is not ML-DSA-65");
        byte[] sig = FromB64u(s);
        if (sig.Length != Algorithm.SignatureSizeInBytes ||
            !publicKey.VerifyData(Encoding.ASCII.GetBytes($"{h}.{p}"), sig))
            throw new JwtException("invalid signature");

        JsonObject claims;
        try { claims = JsonNode.Parse(FromB64u(p)) as JsonObject ?? throw new JwtException("bad payload"); }
        catch (JsonException) { throw new JwtException("bad payload"); }

        long now = Now();
        if (TryNumber(claims["exp"], out double exp) && now > exp + opts.LeewaySeconds)
            throw new JwtException("token expired");
        if (TryNumber(claims["nbf"], out double nbf) && now + opts.LeewaySeconds < nbf)
            throw new JwtException("token not yet valid");
        if (opts.Issuer is not null && GetString(claims["iss"]) != opts.Issuer)
            throw new JwtException("bad issuer");
        if (opts.Audience is not null && !AudienceMatches(claims["aud"], opts.Audience))
            throw new JwtException("bad audience");
        return claims;
    }

    private static bool TryNumber(JsonNode? n, out double value)
    {
        value = 0;
        return n is JsonValue v && v.GetValueKind() == JsonValueKind.Number && v.TryGetValue(out value);
    }

    private static string? GetString(JsonNode? n) =>
        n is JsonValue v && v.GetValueKind() == JsonValueKind.String ? v.GetValue<string>() : null;

    private static bool AudienceMatches(JsonNode? aud, string expected) => aud switch
    {
        JsonArray arr => arr.Any(x => GetString(x) == expected),
        _ => GetString(aud) == expected,
    };
}

// ---------- demo ----------
internal static class Program
{
    private static void Main()
    {
        Console.OutputEncoding = Encoding.UTF8;
        if (!MLDsa.IsSupported)
        {
            Console.WriteLine("ML-DSA ไม่รองรับบนเครื่องนี้ (ต้องมี OpenSSL 3.5+ หรือ Windows ที่มี ML-DSA ใน CNG)");
            return;
        }

        using MLDsa key = PqJwt.GenerateKey();
        byte[] publicKey = key.ExportMLDsaPublicKey();
        Console.WriteLine($"public key: {publicKey.Length} B, seed: {key.ExportMLDsaPrivateSeed().Length} B");

        var claims = new Dictionary<string, object?>
        {
            ["sub"] = "user-123", ["iss"] = "auth.example.com", ["aud"] = "api", ["role"] = "admin",
        };
        string token = PqJwt.Sign(claims, key, expiresInSeconds: 3600, kid: "pq-key-1");
        Console.WriteLine($"token length: {token.Length} chars");

        // จำลองฝั่ง server ที่มีแค่ public key
        using MLDsa verifier = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, publicKey);
        var verified = PqJwt.Verify(token, verifier, new VerifyOptions("auth.example.com", "api"));
        Console.WriteLine($"verified: {verified.ToJsonString()}");

        // แก้ payload แต่ใช้ลายเซ็นเดิม → ต้องไม่ผ่าน
        string[] parts = token.Split('.');
        string forgedPayload = Base64Url.EncodeToString("""{"sub":"user-123","role":"superadmin"}"""u8);
        try
        {
            PqJwt.Verify($"{parts[0]}.{forgedPayload}.{parts[2]}", verifier);
            Console.WriteLine("❌ forged accepted");
        }
        catch (JwtException e)
        {
            Console.WriteLine($"✅ forged rejected: {e.Message}");
        }
    }
}

// Post-Quantum JWT (C# / .NET Framework 4.8)
// ลายเซ็น: ML-DSA-65 (FIPS 204) ผ่าน BouncyCastle
// header.alg = "ML-DSA-65" ตาม draft-ietf-cose-dilithium (JOSE)
//
// NuGet:
//   BouncyCastle.Cryptography  (2.5.0 ขึ้นไป รองรับ ML-DSA)
//   Newtonsoft.Json
//
// เขียนด้วย C# 7.3 (ค่าเริ่มต้นของ .NET Framework 4.8)
// ไฟล์นี้ใช้ได้กับ .NET Core 3.1 / .NET 6 / .NET 8 ด้วย เพราะ BouncyCastle รองรับ netstandard2.0

using System;
using System.Collections.Generic;
using System.Text;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace PqJwtDemo
{
    public class JwtException : Exception
    {
        public JwtException(string message) : base(message) { }
    }

    public class VerifyOptions
    {
        public string Issuer { get; set; }
        public string Audience { get; set; }
        public int LeewaySeconds { get; set; } = 30;
    }

    public static class PqJwt
    {
        public const string Alg = "ML-DSA-65";
        private static readonly MLDsaParameters Params = MLDsaParameters.ml_dsa_65;
        private static readonly SecureRandom Random = new SecureRandom();
        private static readonly JsonSerializerSettings JsonIn = new JsonSerializerSettings
        {
            DateParseHandling = DateParseHandling.None // ไม่ให้แปลง string วันที่เป็น DateTime เอง
        };

        // ---------- base64url ----------
        private static string B64u(byte[] data)
        {
            return Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        private static byte[] FromB64u(string s)
        {
            foreach (char c in s)
                if (!(char.IsLetterOrDigit(c) && c < 128) && c != '-' && c != '_')
                    throw new JwtException("invalid base64url");
            string b = s.Replace('-', '+').Replace('_', '/');
            switch (b.Length % 4)
            {
                case 2: b += "=="; break;
                case 3: b += "="; break;
                case 1: throw new JwtException("invalid base64url");
            }
            return Convert.FromBase64String(b);
        }

        private static long Now()
        {
            return DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        }

        // ---------- keys ----------
        /// <summary>
        /// สร้าง keypair ใหม่ คืนค่าเป็น bytes มาตรฐาน:
        /// publicKey = SubjectPublicKeyInfo (DER), privateKey = PKCS#8 (DER)
        /// ใช้ร่วมกับ .NET 10 ได้ (MLDsa.ImportSubjectPublicKeyInfo / ImportPkcs8PrivateKey)
        /// </summary>
        public static void GenerateKeyPair(out byte[] publicKey, out byte[] privateKey)
        {
            var gen = new MLDsaKeyPairGenerator();
            gen.Init(new MLDsaKeyGenerationParameters(Random, Params));
            AsymmetricCipherKeyPair kp = gen.GenerateKeyPair();

            publicKey = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(kp.Public).GetEncoded();
            privateKey = PrivateKeyInfoFactory.CreatePrivateKeyInfo(kp.Private).GetEncoded();
        }

        // ---------- sign ----------
        public static string Sign(
            IDictionary<string, object> claims,
            byte[] privateKey,
            int? expiresInSeconds = null,
            string kid = null)
        {
            long now = Now();
            var payload = new JObject
            {
                ["iat"] = now,
                ["jti"] = B64u(SecureRandom.GetNextBytes(Random, 16))
            };
            foreach (var kv in claims)
                payload[kv.Key] = kv.Value == null ? JValue.CreateNull() : JToken.FromObject(kv.Value);
            if (expiresInSeconds.HasValue)
                payload["exp"] = now + expiresInSeconds.Value;

            var header = new JObject { ["alg"] = Alg, ["typ"] = "JWT" };
            if (!string.IsNullOrEmpty(kid)) header["kid"] = kid;

            string signingInput =
                B64u(Encoding.UTF8.GetBytes(header.ToString(Formatting.None))) + "." +
                B64u(Encoding.UTF8.GetBytes(payload.ToString(Formatting.None)));

            var sk = PrivateKeyFactory.CreateKey(privateKey) as MLDsaPrivateKeyParameters;
            if (sk == null) throw new JwtException("private key is not ML-DSA");

            var signer = new MLDsaSigner(Params, false); // false = hedged (สุ่ม) ตามที่ FIPS 204 แนะนำ
            signer.Init(true, new ParametersWithRandom(sk, Random));
            byte[] msg = Encoding.ASCII.GetBytes(signingInput);
            signer.BlockUpdate(msg, 0, msg.Length);
            byte[] sig = signer.GenerateSignature();

            return signingInput + "." + B64u(sig);
        }

        // ---------- verify ----------
        public static JObject Verify(string token, byte[] publicKey, VerifyOptions opts = null)
        {
            opts = opts ?? new VerifyOptions();
            string[] parts = token.Split('.');
            if (parts.Length != 3) throw new JwtException("malformed token");
            string h = parts[0], p = parts[1], s = parts[2];

            JObject header;
            try { header = JsonConvert.DeserializeObject<JObject>(Encoding.UTF8.GetString(FromB64u(h)), JsonIn); }
            catch (JsonException) { throw new JwtException("bad header"); }
            // ล็อก alg ไว้ตายตัว — กัน alg confusion / "none"
            string alg = header?["alg"]?.Type == JTokenType.String ? (string)header["alg"] : null;
            if (alg != Alg) throw new JwtException("unexpected alg: " + (alg ?? "null"));

            var pk = PublicKeyFactory.CreateKey(publicKey) as MLDsaPublicKeyParameters;
            if (pk == null) throw new JwtException("public key is not ML-DSA");

            var verifier = new MLDsaSigner(Params, false);
            verifier.Init(false, pk);
            byte[] msg = Encoding.ASCII.GetBytes(h + "." + p);
            verifier.BlockUpdate(msg, 0, msg.Length);
            if (!verifier.VerifySignature(FromB64u(s)))
                throw new JwtException("invalid signature");

            JObject claims;
            try { claims = JsonConvert.DeserializeObject<JObject>(Encoding.UTF8.GetString(FromB64u(p)), JsonIn); }
            catch (JsonException) { throw new JwtException("bad payload"); }
            if (claims == null) throw new JwtException("bad payload");

            long t = Now();
            JToken exp = claims["exp"], nbf = claims["nbf"];
            if (IsNumber(exp) && t > (double)exp + opts.LeewaySeconds)
                throw new JwtException("token expired");
            if (IsNumber(nbf) && t + opts.LeewaySeconds < (double)nbf)
                throw new JwtException("token not yet valid");
            if (opts.Issuer != null && (string)(claims["iss"] as JValue) != opts.Issuer)
                throw new JwtException("bad issuer");
            if (opts.Audience != null && !AudienceMatches(claims["aud"], opts.Audience))
                throw new JwtException("bad audience");
            return claims;
        }

        private static bool IsNumber(JToken t)
        {
            return t != null && (t.Type == JTokenType.Integer || t.Type == JTokenType.Float);
        }

        private static bool AudienceMatches(JToken aud, string expected)
        {
            if (aud == null) return false;
            if (aud.Type == JTokenType.String) return (string)aud == expected;
            if (aud.Type == JTokenType.Array)
                foreach (JToken a in aud)
                    if (a.Type == JTokenType.String && (string)a == expected) return true;
            return false;
        }
    }

    // ---------- demo ----------
    internal static class Program
    {
        private static void Main()
        {
            Console.OutputEncoding = Encoding.UTF8;

            byte[] pub, priv;
            PqJwt.GenerateKeyPair(out pub, out priv);
            Console.WriteLine("public key (SPKI): " + pub.Length + " B, private key (PKCS#8): " + priv.Length + " B");

            var claims = new Dictionary<string, object>
            {
                { "sub", "user-123" }, { "iss", "auth.example.com" }, { "aud", "api" }, { "role", "admin" }
            };
            string token = PqJwt.Sign(claims, priv, 3600, "pq-key-1");
            Console.WriteLine("token length: " + token.Length + " chars");

            JObject verified = PqJwt.Verify(token, pub, new VerifyOptions { Issuer = "auth.example.com", Audience = "api" });
            Console.WriteLine("verified: " + verified.ToString(Formatting.None));

            // แก้ payload แต่ใช้ลายเซ็นเดิม → ต้องไม่ผ่าน
            string[] parts = token.Split('.');
            string forgedPayload = Convert.ToBase64String(Encoding.UTF8.GetBytes("{\"sub\":\"user-123\",\"role\":\"superadmin\"}"))
                .TrimEnd('=').Replace('+', '-').Replace('/', '_');
            string forged = parts[0] + "." + forgedPayload + "." + parts[2];
            try
            {
                PqJwt.Verify(forged, pub);
                Console.WriteLine("❌ forged accepted");
            }
            catch (JwtException e)
            {
                Console.WriteLine("✅ forged rejected: " + e.Message);
            }
        }
    }
}

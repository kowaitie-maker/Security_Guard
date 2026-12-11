using System;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace SecurityGuard.Common
{
    public static class CryptoUtil
    {
        static readonly RandomNumberGenerator Rng = RandomNumberGenerator.Create();

        public static byte[] RandomBytes(int n)
        {
            var b = new byte[n];
            lock (Rng) Rng.GetBytes(b);
            return b;
        }

        public static string RandomHex(int bytes) { return ToHex(RandomBytes(bytes)); }

        /// <summary>Uniform random index in [0, max) using rejection sampling (no modulo bias).</summary>
        public static int RandomIndex(int max)
        {
            if (max <= 0 || max > 256) throw new ArgumentOutOfRangeException("max");
            int limit = 256 - (256 % max);
            while (true)
            {
                int v = RandomBytes(1)[0];
                if (v < limit) return v % max;
            }
        }

        public static string ToHex(byte[] b)
        {
            var sb = new StringBuilder(b.Length * 2);
            foreach (var x in b) sb.Append(x.ToString("x2", CultureInfo.InvariantCulture));
            return sb.ToString();
        }

        public static byte[] FromHex(string hex)
        {
            if (hex == null || hex.Length % 2 != 0) throw new FormatException("hex");
            var b = new byte[hex.Length / 2];
            for (int i = 0; i < b.Length; i++) b[i] = byte.Parse(hex.Substring(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            return b;
        }

        public static byte[] Sha256(byte[] data)
        {
            using (var s = SHA256.Create()) return s.ComputeHash(data);
        }

        public static byte[] Sha256(params byte[][] parts)
        {
            using (var s = SHA256.Create())
            {
                foreach (var p in parts) s.TransformBlock(p, 0, p.Length, null, 0);
                s.TransformFinalBlock(new byte[0], 0, 0);
                return s.Hash;
            }
        }

        public static byte[] Utf8(string s) { return Encoding.UTF8.GetBytes(s ?? ""); }

        public static bool ConstantTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null) return false;
            int diff = a.Length ^ b.Length;
            for (int i = 0; i < a.Length && i < b.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }

        /// <summary>Short human-comparable fingerprint, e.g. "3F9A-1C22-B07E-55D1".</summary>
        public static string Fingerprint(byte[] data)
        {
            byte[] h = Sha256(data);
            string hex = ToHex(h).ToUpperInvariant();
            return hex.Substring(0, 4) + "-" + hex.Substring(4, 4) + "-" + hex.Substring(8, 4) + "-" + hex.Substring(12, 4);
        }
    }

    public class PinHash
    {
        public string Algorithm { get; set; }
        public int Iterations { get; set; }
        public string Salt { get; set; }
        public string Hash { get; set; }
        public string CreatedUtc { get; set; }
    }

    /// <summary>PBKDF2-HMAC-SHA256 with a random 16-byte salt.</summary>
    public static class PinHasher
    {
        public const int DefaultIterations = 600000;
        public const string AlgorithmName = "PBKDF2-HMAC-SHA256";

        public static bool IsValidPinFormat(string pin)
        {
            if (pin == null || pin.Length != 6) return false;
            foreach (char c in pin) if (c < '0' || c > '9') return false;
            return true;
        }

        /// <summary>Rejects trivially guessable PINs and the public recovery number.</summary>
        public static string WeakPinReasonAr(string pin)
        {
            if (!IsValidPinFormat(pin)) return ArabicMessages.For(ErrorCodes.PinFormat);
            if (pin == AppInfo.DefaultRecoveryCode) return "لا تستخدم رقم الاستعادة كرمز إدارة.";
            bool allSame = true;
            for (int i = 1; i < 6; i++) if (pin[i] != pin[0]) allSame = false;
            if (allSame) return "الرمز ضعيف جدًا (أرقام متكررة).";
            bool asc = true, desc = true;
            for (int i = 1; i < 6; i++)
            {
                if (pin[i] - pin[i - 1] != 1) asc = false;
                if (pin[i - 1] - pin[i] != 1) desc = false;
            }
            if (asc || desc) return "الرمز ضعيف جدًا (أرقام متسلسلة).";
            return null;
        }

        public static PinHash Create(string secret, int iterations)
        {
            byte[] salt = CryptoUtil.RandomBytes(16);
            byte[] hash = Derive(secret, salt, iterations);
            return new PinHash
            {
                Algorithm = AlgorithmName,
                Iterations = iterations,
                Salt = Convert.ToBase64String(salt),
                Hash = Convert.ToBase64String(hash),
                CreatedUtc = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture)
            };
        }

        public static PinHash Create(string secret) { return Create(secret, DefaultIterations); }

        public static bool Verify(string secret, PinHash stored)
        {
            if (stored == null || string.IsNullOrEmpty(stored.Salt) || string.IsNullOrEmpty(stored.Hash) || secret == null) return false;
            if (stored.Algorithm != AlgorithmName || stored.Iterations < 1000) return false;
            byte[] expected;
            byte[] salt;
            try { expected = Convert.FromBase64String(stored.Hash); salt = Convert.FromBase64String(stored.Salt); }
            catch { return false; }
            byte[] actual = Derive(secret, salt, stored.Iterations);
            return CryptoUtil.ConstantTimeEquals(expected, actual);
        }

        static byte[] Derive(string secret, byte[] salt, int iterations)
        {
            using (var kdf = new Rfc2898DeriveBytes(CryptoUtil.Utf8(secret), salt, iterations, HashAlgorithmName.SHA256))
                return kdf.GetBytes(32);
        }
    }

    /// <summary>
    /// Progressive delay after failed attempts. Never a permanent lock-out: the longest wait is MaxDelaySeconds,
    /// and the elevated recovery path is always available.
    /// </summary>
    public static class AttemptThrottle
    {
        public const int FreeAttempts = 4;
        public const int BaseDelaySeconds = 30;
        public const int MaxDelaySeconds = 15 * 60;

        public static int DelayAfterFailures(int failedCount)
        {
            if (failedCount <= FreeAttempts) return 0;
            int exp = failedCount - FreeAttempts - 1;
            if (exp > 10) return MaxDelaySeconds;
            long d = (long)BaseDelaySeconds << exp;
            return (int)Math.Min(d, MaxDelaySeconds);
        }
    }

    /// <summary>
    /// SRP-6a (RFC 5054 2048-bit group, SHA-256). Used only to authenticate the one-time pairing code
    /// without ever exposing it to offline guessing. Confirmation messages are bound to the TLS
    /// certificate hash seen by the client (defeats a TLS man-in-the-middle) and the parent's public key.
    /// </summary>
    public static class Srp
    {
        public const string Identity = "securityguard-pairing";

        public static readonly BigInteger N = FromHexUnsigned(
            "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050A37329CBB4A099ED8193E0757767A13DD52312AB4B03310D" +
            "CD7F48A9DA04FD50E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B855F97993EC975EEAA80D740ADBF4FF74" +
            "7359D041D5C33EA71D281E446B14773BCA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748544523B524B0D57D" +
            "5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6" +
            "94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73");
        public static readonly BigInteger G = new BigInteger(2);
        public static readonly int NLength = 256;
        public static readonly BigInteger K = H(Pad(N), Pad(G));

        public static BigInteger FromHexUnsigned(string hex)
        {
            return FromBytesUnsigned(CryptoUtil.FromHex(hex));
        }

        public static BigInteger FromBytesUnsigned(byte[] bigEndian)
        {
            var le = new byte[bigEndian.Length + 1];
            for (int i = 0; i < bigEndian.Length; i++) le[i] = bigEndian[bigEndian.Length - 1 - i];
            return new BigInteger(le);
        }

        public static byte[] ToBytesUnsigned(BigInteger v)
        {
            byte[] le = v.ToByteArray();
            int len = le.Length;
            while (len > 1 && le[len - 1] == 0) len--;
            var be = new byte[len];
            for (int i = 0; i < len; i++) be[i] = le[len - 1 - i];
            return be;
        }

        public static byte[] Pad(BigInteger v)
        {
            byte[] b = ToBytesUnsigned(v);
            if (b.Length >= NLength) return b;
            var r = new byte[NLength];
            Buffer.BlockCopy(b, 0, r, NLength - b.Length, b.Length);
            return r;
        }

        static BigInteger H(params byte[][] parts) { return FromBytesUnsigned(CryptoUtil.Sha256(parts)); }

        static BigInteger Mod(BigInteger a, BigInteger m) { var r = BigInteger.Remainder(a, m); return r.Sign < 0 ? r + m : r; }

        public static BigInteger RandomExponent()
        {
            return FromBytesUnsigned(CryptoUtil.RandomBytes(32));
        }

        public static BigInteger ComputeX(byte[] salt, string code)
        {
            byte[] inner = CryptoUtil.Sha256(CryptoUtil.Utf8(Identity + ":" + NormalizeCode(code)));
            return H(salt, inner);
        }

        public static string NormalizeCode(string code)
        {
            return (code ?? "").Trim().Replace(" ", "").Replace("-", "").ToUpperInvariant();
        }

        public static BigInteger ComputeVerifier(byte[] salt, string code)
        {
            return BigInteger.ModPow(G, ComputeX(salt, code), N);
        }

        public static byte[] ComputeM1(BigInteger A, BigInteger B, byte[] key, byte[] context)
        {
            return CryptoUtil.Sha256(Pad(A), Pad(B), key, context ?? new byte[0], CryptoUtil.Utf8("SG-SRP-M1"));
        }

        public static byte[] ComputeM2(BigInteger A, byte[] m1, byte[] key)
        {
            return CryptoUtil.Sha256(Pad(A), m1, key, CryptoUtil.Utf8("SG-SRP-M2"));
        }

        public class ServerSession
        {
            readonly BigInteger _v;
            readonly BigInteger _b;
            public BigInteger B { get; private set; }
            public byte[] Salt { get; private set; }
            public ServerSession(byte[] salt, BigInteger verifier)
            {
                Salt = salt;
                _v = verifier;
                do
                {
                    _b = RandomExponent();
                    B = Mod(K * _v + BigInteger.ModPow(G, _b, N), N);
                } while (B.IsZero);
            }

            /// <summary>Returns the session key or null if A is invalid.</summary>
            public byte[] ComputeKey(BigInteger A)
            {
                if (A.Sign <= 0 || Mod(A, N).IsZero || A >= N) return null;
                BigInteger u = H(Pad(A), Pad(B));
                if (u.IsZero) return null;
                BigInteger S = BigInteger.ModPow(Mod(A * BigInteger.ModPow(_v, u, N), N), _b, N);
                return CryptoUtil.Sha256(Pad(S));
            }
        }

        public class ClientSession
        {
            readonly BigInteger _a;
            public BigInteger A { get; private set; }
            public ClientSession()
            {
                do
                {
                    _a = RandomExponent();
                    A = BigInteger.ModPow(G, _a, N);
                } while (A.IsZero);
            }

            public byte[] ComputeKey(byte[] salt, string code, BigInteger B)
            {
                if (B.Sign <= 0 || Mod(B, N).IsZero || B >= N) return null;
                BigInteger u = H(Pad(A), Pad(B));
                if (u.IsZero) return null;
                BigInteger x = ComputeX(salt, code);
                BigInteger gx = BigInteger.ModPow(G, x, N);
                BigInteger baseV = Mod(B - K * gx, N);
                BigInteger S = BigInteger.ModPow(baseV, _a + u * x, N);
                return CryptoUtil.Sha256(Pad(S));
            }
        }
    }

    /// <summary>One-time pairing codes: 6 characters from an unambiguous 31-symbol alphabet (~8.9e8 values).</summary>
    public static class PairingCode
    {
        public const string Alphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";
        public const int Length = 6;

        public static string Generate()
        {
            var sb = new StringBuilder(Length);
            for (int i = 0; i < Length; i++) sb.Append(Alphabet[CryptoUtil.RandomIndex(Alphabet.Length)]);
            return sb.ToString();
        }

        public static bool IsWellFormed(string code)
        {
            string c = Srp.NormalizeCode(code);
            if (c.Length != Length) return false;
            foreach (char ch in c) if (Alphabet.IndexOf(ch) < 0) return false;
            return true;
        }
    }
}

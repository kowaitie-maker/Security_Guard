using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace SecurityGuard.Common
{
    public class NetMessage
    {
        public string Type { get; set; }
        public string Op { get; set; }
        public string Id { get; set; }
        public bool Ok { get; set; }
        public string Code { get; set; }
        public string MessageAr { get; set; }
        public int RetryAfterSeconds { get; set; }
        public string Body { get; set; }
        public Dictionary<string, string> F { get; set; }   // small named fields (protocol handshake)

        public NetMessage() { F = new Dictionary<string, string>(); }
        public string Get(string k) { string v; return F != null && F.TryGetValue(k, out v) ? v : null; }
        public static NetMessage Error(string code, string msg) { return new NetMessage { Type = "error", Ok = false, Code = code, MessageAr = msg ?? ArabicMessages.For(code) }; }
    }

    public static class NetProtocol
    {
        public const int Version = 1;
        public const string AuthContext = "SG-AUTH-v1";

        public static byte[] CertHash(X509Certificate cert)
        {
            return CryptoUtil.Sha256(cert.GetRawCertData());
        }

        /// <summary>Context bound into SRP M1: server certificate seen by the client + parent public key + parent id.</summary>
        public static byte[] PairContext(byte[] certHash, string parentPublicKey, string parentId)
        {
            return CryptoUtil.Sha256(certHash, CryptoUtil.Utf8(parentPublicKey), CryptoUtil.Utf8(parentId));
        }

        public static byte[] AuthPayload(byte[] nonce, byte[] certHash, string parentId)
        {
            return CryptoUtil.Sha256(CryptoUtil.Utf8(AuthContext), nonce, certHash, CryptoUtil.Utf8(parentId));
        }

        public static void EnsureModernTls(SslStream s)
        {
            if (s.SslProtocol != SslProtocols.Tls12 && (int)s.SslProtocol != 12288 /*Tls13*/)
                throw new AuthenticationException("TLS version too old: " + s.SslProtocol);
        }
    }

    /// <summary>RSA public key as a compact, canonical string (used for storage, fingerprint and pairing binding).</summary>
    public static class KeyCodec
    {
        public static string PublicKeyString(RSAParameters p)
        {
            return "rsa:" + Convert.ToBase64String(p.Modulus) + ":" + Convert.ToBase64String(p.Exponent);
        }

        public static RSAParameters ParsePublicKey(string s)
        {
            var parts = (s ?? "").Split(':');
            if (parts.Length != 3 || parts[0] != "rsa") throw new FormatException("bad public key");
            return new RSAParameters { Modulus = Convert.FromBase64String(parts[1]), Exponent = Convert.FromBase64String(parts[2]) };
        }

        public static bool Verify(string publicKey, byte[] data, byte[] signature)
        {
            using (var rsa = new RSACng())
            {
                rsa.ImportParameters(ParsePublicKey(publicKey));
                if (rsa.KeySize < 2048) return false;
                return rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }
        }
    }

    public class StoredRsaKey
    {
        public string N { get; set; } public string E { get; set; } public string D { get; set; } public string P { get; set; }
        public string Q { get; set; } public string DP { get; set; } public string DQ { get; set; } public string InverseQ { get; set; }

        public static StoredRsaKey From(RSAParameters p)
        {
            Func<byte[], string> b = x => x == null ? null : Convert.ToBase64String(x);
            return new StoredRsaKey { N = b(p.Modulus), E = b(p.Exponent), D = b(p.D), P = b(p.P), Q = b(p.Q), DP = b(p.DP), DQ = b(p.DQ), InverseQ = b(p.InverseQ) };
        }

        public RSAParameters ToParameters()
        {
            Func<string, byte[]> b = x => x == null ? null : Convert.FromBase64String(x);
            return new RSAParameters { Modulus = b(N), Exponent = b(E), D = b(D), P = b(P), Q = b(Q), DP = b(DP), DQ = b(DQ), InverseQ = b(InverseQ) };
        }
    }

    /// <summary>The parent app's long-term identity: random id + RSA-2048 key (never derived from the pairing code).</summary>
    public class ParentIdentity
    {
        public string ParentId { get; set; }
        public string Name { get; set; }
        public StoredRsaKey Key { get; set; }

        public static ParentIdentity Create(string name)
        {
            using (var rsa = new RSACng(2048))
                return new ParentIdentity { ParentId = CryptoUtil.RandomHex(16), Name = name, Key = StoredRsaKey.From(rsa.ExportParameters(true)) };
        }

        public string PublicKey { get { return KeyCodec.PublicKeyString(Key.ToParameters()); } }
        public string Fingerprint { get { return CryptoUtil.Fingerprint(CryptoUtil.Utf8(PublicKey)); } }

        public byte[] Sign(byte[] data)
        {
            using (var rsa = new RSACng())
            {
                rsa.ImportParameters(Key.ToParameters());
                return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }
        }

        /// <summary>DPAPI (current user) protected file.</summary>
        public void Save(string path)
        {
            byte[] plain = Encoding.UTF8.GetBytes(Json.Serialize(this));
            byte[] enc = ProtectedData.Protect(plain, CryptoUtil.Utf8("SecurityGuard.Parent.v1"), DataProtectionScope.CurrentUser);
            Paths.EnsureDir(Path.GetDirectoryName(path));
            File.WriteAllBytes(path, enc);
        }

        public static ParentIdentity Load(string path)
        {
            if (!File.Exists(path)) return null;
            byte[] plain = ProtectedData.Unprotect(File.ReadAllBytes(path), CryptoUtil.Utf8("SecurityGuard.Parent.v1"), DataProtectionScope.CurrentUser);
            return Json.Deserialize<ParentIdentity>(Encoding.UTF8.GetString(plain));
        }
    }

    public class PairOutcome
    {
        public string DeviceId { get; set; }
        public string DeviceName { get; set; }
        public string CertHash { get; set; }  // base64, to pin
        public string Fingerprint { get; set; }
    }

    /// <summary>Parent-side TLS client. Server identity is pinned after pairing; a different certificate is refused.</summary>
    public class NetClient : IDisposable
    {
        TcpClient _tcp;
        SslStream _ssl;
        public byte[] ObservedCertHash { get; private set; }
        /// <summary>Same short fingerprint the protected device shows on its screen (for the owner to compare).</summary>
        public string ObservedFingerprint { get; private set; }
        public string DeviceId { get; private set; }
        public string DeviceName { get; private set; }

        public static NetClient Connect(string host, int port, byte[] pinnedCertHash, int timeoutMs)
        {
            var c = new NetClient();
            c._tcp = new TcpClient();
            var ar = c._tcp.BeginConnect(host, port, null, null);
            if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) { c.Dispose(); throw new GuardException(ErrorCodes.NetUnreachable, null); }
            try { c._tcp.EndConnect(ar); }
            catch (Exception ex) { c.Dispose(); throw new GuardException(ErrorCodes.NetUnreachable, "connect", null, ex); }
            c._tcp.ReceiveTimeout = timeoutMs;
            c._tcp.SendTimeout = timeoutMs;
            bool pinMismatch = false;
            c._ssl = new SslStream(c._tcp.GetStream(), false, (sender, cert, chain, errors) =>
            {
                if (cert == null) return false;
                byte[] h = NetProtocol.CertHash(cert);
                c.ObservedCertHash = h;
                try { c.ObservedFingerprint = CryptoUtil.Fingerprint(cert.GetRawCertData()); } catch { }
                if (pinnedCertHash != null && !CryptoUtil.ConstantTimeEquals(h, pinnedCertHash)) { pinMismatch = true; return false; }
                return true; // first contact: authenticity is proven by SRP bound to this hash
            });
            try
            {
                c._ssl.AuthenticateAsClient("securityguard-device", null, SslProtocols.Tls12, false);
                NetProtocol.EnsureModernTls(c._ssl);
            }
            catch (Exception ex)
            {
                c.Dispose();
                if (pinMismatch) throw new GuardException(ErrorCodes.NetIdentityMismatch, "tls", null, ex);
                throw new GuardException(ErrorCodes.NetUnreachable, "tls", null, ex);
            }
            return c;
        }

        void Send(NetMessage m) { Framing.Write(_ssl, m); }

        NetMessage Receive()
        {
            var m = Framing.Read<NetMessage>(_ssl);
            if (m == null) throw new GuardException(ErrorCodes.NetProtocol, "connection closed", null, null);
            if (m.Type == "error")
            {
                var ex = new GuardException(m.Code ?? ErrorCodes.NetProtocol, null, m.MessageAr, null);
                ex.RetryAfterSeconds = m.RetryAfterSeconds;
                throw ex;
            }
            return m;
        }

        NetMessage Expect(string type)
        {
            var m = Receive();
            if (m.Type != type) throw new GuardException(ErrorCodes.NetProtocol, "unexpected " + m.Type, null, null);
            return m;
        }

        /// <summary>Runs SRP with the one-time code, then waits for the owner to approve on the protected device.</summary>
        public PairOutcome Pair(ParentIdentity me, string code, Action<string, string> onAwaitingApproval, int approvalTimeoutMs)
        {
            var hello = new NetMessage { Type = "hello" };
            hello.F["mode"] = "pair"; hello.F["v"] = NetProtocol.Version.ToString(); hello.F["parentId"] = me.ParentId;
            hello.F["parentName"] = me.Name; hello.F["parentKey"] = me.PublicKey;
            Send(hello);
            var ch = Expect("srp-challenge");
            byte[] salt = Convert.FromBase64String(ch.Get("salt"));
            BigInteger B = Srp.FromHexUnsigned(ch.Get("B"));
            var client = new Srp.ClientSession();
            byte[] key = client.ComputeKey(salt, code, B);
            if (key == null) throw new GuardException(ErrorCodes.NetProtocol, "bad SRP parameters", null, null);
            byte[] context = NetProtocol.PairContext(ObservedCertHash, me.PublicKey, me.ParentId);
            byte[] m1 = Srp.ComputeM1(client.A, B, key, context);
            var proof = new NetMessage { Type = "srp-proof" };
            proof.F["A"] = CryptoUtil.ToHex(Srp.ToBytesUnsigned(client.A));
            proof.F["M1"] = Convert.ToBase64String(m1);
            Send(proof);
            var conf = Expect("srp-confirm");
            byte[] m2 = Convert.FromBase64String(conf.Get("M2") ?? "");
            if (!CryptoUtil.ConstantTimeEquals(m2, Srp.ComputeM2(client.A, m1, key)))
                throw new GuardException(ErrorCodes.NetIdentityMismatch, "srp-m2", "الجهاز الآخر لم يثبت معرفته برمز الربط؛ قد يكون جهازًا مزيفًا.", null);
            if (onAwaitingApproval != null) onAwaitingApproval(conf.Get("deviceName"), me.Fingerprint);
            _tcp.ReceiveTimeout = approvalTimeoutMs;
            var done = Expect("pair-result");
            if (done.Get("approved") != "1") throw new GuardException(ErrorCodes.PairRejected, null);
            DeviceId = done.Get("deviceId");
            DeviceName = done.Get("deviceName");
            return new PairOutcome { DeviceId = DeviceId, DeviceName = DeviceName, CertHash = Convert.ToBase64String(ObservedCertHash), Fingerprint = ObservedFingerprint };
        }

        public void Authenticate(ParentIdentity me)
        {
            var hello = new NetMessage { Type = "hello" };
            hello.F["mode"] = "session"; hello.F["v"] = NetProtocol.Version.ToString(); hello.F["parentId"] = me.ParentId;
            Send(hello);
            var ch = Expect("auth-challenge");
            byte[] nonce = Convert.FromBase64String(ch.Get("nonce"));
            var resp = new NetMessage { Type = "auth-response" };
            resp.F["sig"] = Convert.ToBase64String(me.Sign(NetProtocol.AuthPayload(nonce, ObservedCertHash, me.ParentId)));
            Send(resp);
            var ok = Expect("auth-ok");
            DeviceId = ok.Get("deviceId");
            DeviceName = ok.Get("deviceName");
        }

        /// <summary>Per-call timeout after authentication (inventory can take up to a minute on the device).</summary>
        public int TimeoutMs
        {
            set { try { _tcp.ReceiveTimeout = value; _tcp.SendTimeout = value; } catch { } }
        }

        public bool Connected { get { try { return _tcp != null && _tcp.Connected; } catch { return false; } } }

        public Response Call(string op, object body)
        {
            var req = new NetMessage { Type = "req", Op = op, Id = Guid.NewGuid().ToString("N"), Body = body == null ? null : Json.Serialize(body) };
            Send(req);
            var m = Framing.Read<NetMessage>(_ssl);
            if (m == null) throw new GuardException(ErrorCodes.NetProtocol, "connection closed", null, null);
            return new Response { Id = m.Id, Ok = m.Ok, Code = m.Code, MessageAr = m.MessageAr, Body = m.Body, RetryAfterSeconds = m.RetryAfterSeconds };
        }

        public void Dispose()
        {
            try { if (_ssl != null) _ssl.Dispose(); } catch { }
            try { if (_tcp != null) _tcp.Close(); } catch { }
        }
    }

    public class DiscoveredDevice
    {
        public string DeviceId { get; set; }
        public string Name { get; set; }
        public string Address { get; set; }
        public int Port { get; set; }
        public string Fingerprint { get; set; }
        public string Version { get; set; }
    }

    public static class DiscoveryClient
    {
        public static List<DiscoveredDevice> Discover(int timeoutMs, int port)
        {
            var found = new Dictionary<string, DiscoveredDevice>();
            using (var udp = new UdpClient(new IPEndPoint(IPAddress.Any, 0)))
            {
                udp.EnableBroadcast = true;
                // Ignore ICMP "port unreachable" from addresses without a listener (otherwise Receive throws WSAECONNRESET).
                try { udp.Client.IOControl(unchecked((int)0x9800000C), new byte[] { 0, 0, 0, 0 }, null); } catch { }
                byte[] q = Encoding.ASCII.GetBytes(AppInfo.DiscoveryRequest);
                var targets = new List<IPAddress> { IPAddress.Broadcast, IPAddress.Loopback };
                try
                {
                    foreach (var ni in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up))
                        foreach (var ua in ni.GetIPProperties().UnicastAddresses.Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork && a.IPv4Mask != null))
                        {
                            byte[] ip = ua.Address.GetAddressBytes(), mask = ua.IPv4Mask.GetAddressBytes(), bc = new byte[4];
                            for (int i = 0; i < 4; i++) bc[i] = (byte)(ip[i] | ~mask[i]);
                            targets.Add(new IPAddress(bc));
                        }
                }
                catch { }
                foreach (var t in targets.Distinct())
                {
                    try { udp.Send(q, q.Length, new IPEndPoint(t, port)); } catch { }
                }
                var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
                while (DateTime.UtcNow < deadline)
                {
                    int left = (int)(deadline - DateTime.UtcNow).TotalMilliseconds;
                    if (left <= 0) break;
                    udp.Client.ReceiveTimeout = left;
                    try
                    {
                        var ep = new IPEndPoint(IPAddress.Any, 0);
                        byte[] data = udp.Receive(ref ep);
                        var d = Json.Deserialize<DiscoveredDevice>(Encoding.UTF8.GetString(data));
                        if (d == null || string.IsNullOrEmpty(d.DeviceId)) continue;
                        d.Address = ep.Address.ToString();
                        if (!found.ContainsKey(d.DeviceId) || IPAddress.IsLoopback(IPAddress.Parse(found[d.DeviceId].Address))) found[d.DeviceId] = d;
                    }
                    catch (SocketException se) { if (se.SocketErrorCode == SocketError.TimedOut) break; }
                    catch { }
                }
            }
            return found.Values.ToList();
        }
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Threading;
using SecurityGuard.Common;

namespace SecurityGuard.Engine
{
    /// <summary>
    /// LAN server on the protected device (TCP, TLS 1.2).
    ///   pairing:  hello(pair) -> SRP challenge -> proof bound to the TLS certificate + parent key -> owner approval
    ///   session:  hello(session) -> random challenge signed by the paired parent's RSA key -> requests
    /// Only paired parents can send commands; every request is re-checked against the paired list.
    /// </summary>
    public class NetServer : IDisposable
    {
        readonly GuardController _ctl;
        readonly DeviceIdentity _id;
        readonly int _port;
        readonly int _discoveryPort;
        TcpListener _listener;
        UdpClient _udp;
        Thread _acceptThread, _udpThread;
        volatile bool _stopped;
        int _active;
        public const int MaxConnections = 16;
        public const int HandshakeTimeoutMs = 20000;
        public const int IdleTimeoutMs = 10 * 60 * 1000;
        public int BoundPort { get; private set; }

        readonly IPAddress _bind;

        public NetServer(GuardController ctl, DeviceIdentity id, int port, int discoveryPort) : this(ctl, id, port, discoveryPort, IPAddress.Any) { }

        /// <summary>bind = IPAddress.Loopback for tests and simulation (no LAN exposure, no firewall prompt).</summary>
        public NetServer(GuardController ctl, DeviceIdentity id, int port, int discoveryPort, IPAddress bind)
        {
            _ctl = ctl; _id = id; _port = port; _discoveryPort = discoveryPort; _bind = bind ?? IPAddress.Any;
        }

        public void Start()
        {
            _listener = new TcpListener(_bind, _port);
            _listener.Start();
            BoundPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _acceptThread = new Thread(AcceptLoop) { IsBackground = true, Name = "net-accept" };
            _acceptThread.Start();
            if (_discoveryPort >= 0)
            {
                try
                {
                    _udp = new UdpClient(new IPEndPoint(_bind, _discoveryPort));
                    try { _udp.Client.IOControl(unchecked((int)0x9800000C), new byte[] { 0, 0, 0, 0 }, null); } catch { }
                    _udpThread = new Thread(DiscoveryLoop) { IsBackground = true, Name = "net-discovery" };
                    _udpThread.Start();
                }
                catch (Exception ex) { Log.Warn("Net", "discovery", "تعذّر تشغيل الاكتشاف التلقائي على الشبكة؛ يمكن الربط بإدخال عنوان IP يدويًا.", ex); }
            }
            Log.Info("Net", "خادم الشبكة المحلية يعمل على المنفذ " + BoundPort + ".");
        }

        void DiscoveryLoop()
        {
            byte[] expected = Encoding.ASCII.GetBytes(AppInfo.DiscoveryRequest);
            while (!_stopped)
            {
                try
                {
                    var ep = new IPEndPoint(IPAddress.Any, 0);
                    byte[] data = _udp.Receive(ref ep);
                    if (data.Length != expected.Length || Encoding.ASCII.GetString(data) != AppInfo.DiscoveryRequest) continue;
                    var reply = new DiscoveredDevice
                    {
                        DeviceId = _ctl.Device.DeviceId,
                        Name = _ctl.Device.DeviceName,
                        Port = BoundPort,
                        Fingerprint = _id.Fingerprint,
                        Version = AppInfo.Version
                    };
                    byte[] r = Encoding.UTF8.GetBytes(Json.Serialize(reply));
                    _udp.Send(r, r.Length, ep);
                }
                catch (ObjectDisposedException) { return; }
                catch (Exception) { if (_stopped) return; Thread.Sleep(200); }
            }
        }

        void AcceptLoop()
        {
            while (!_stopped)
            {
                TcpClient c;
                try { c = _listener.AcceptTcpClient(); }
                catch { if (_stopped) return; Thread.Sleep(200); continue; }
                if (Interlocked.Increment(ref _active) > MaxConnections)
                {
                    Interlocked.Decrement(ref _active);
                    try { c.Close(); } catch { }
                    continue;
                }
                var t = new Thread(() => { try { Serve(c); } finally { Interlocked.Decrement(ref _active); } }) { IsBackground = true, Name = "net-client" };
                t.Start();
            }
        }

        void Serve(TcpClient client)
        {
            string addr = "?";
            try { addr = ((IPEndPoint)client.Client.RemoteEndPoint).Address.ToString(); } catch { }
            using (client)
            using (var ssl = new SslStream(client.GetStream(), false))
            {
                try
                {
                    client.ReceiveTimeout = HandshakeTimeoutMs;
                    client.SendTimeout = HandshakeTimeoutMs;
                    ssl.AuthenticateAsServer(_id.Certificate, false, SslProtocols.Tls12, false);
                    var hello = Framing.Read<NetMessage>(ssl);
                    if (hello == null || hello.Type != "hello") return;
                    string mode = hello.Get("mode");
                    if (mode == "pair") ServePairing(ssl, client, hello, addr);
                    else if (mode == "session") ServeSession(ssl, client, hello, addr);
                    else Send(ssl, NetMessage.Error(ErrorCodes.NetProtocol, null));
                }
                catch (GuardException gx)
                {
                    TrySend(ssl, new NetMessage { Type = "error", Ok = false, Code = gx.Code, MessageAr = gx.MessageAr, RetryAfterSeconds = gx.RetryAfterSeconds });
                }
                catch (IOException) { }
                catch (AuthenticationException ex) { Log.Warn("Net", "tls", "فشل اتصال آمن من " + addr + ".", ex); }
                catch (Exception ex) { Log.Warn("Net", "serve", "انقطع اتصال من " + addr + ".", ex); }
            }
        }

        static void Send(Stream s, NetMessage m) { Framing.Write(s, m); }
        static void TrySend(Stream s, NetMessage m) { try { Framing.Write(s, m); } catch { } }

        NetMessage Expect(Stream s, string type)
        {
            var m = Framing.Read<NetMessage>(s);
            if (m == null || m.Type != type) throw new GuardException(ErrorCodes.NetProtocol, "expect-" + type, null, null);
            return m;
        }

        void ServePairing(SslStream ssl, TcpClient client, NetMessage hello, string addr)
        {
            string parentId = hello.Get("parentId"), parentName = hello.Get("parentName"), parentKey = hello.Get("parentKey");
            if (string.IsNullOrEmpty(parentId) || parentId.Length > 64 || string.IsNullOrEmpty(parentKey) || parentKey.Length > 2048)
                throw new GuardException(ErrorCodes.NetProtocol, "hello", null, null);
            try { KeyCodec.ParsePublicKey(parentKey); } catch { throw new GuardException(ErrorCodes.NetProtocol, "key", null, null); }
            if (parentName != null && parentName.Length > 64) parentName = parentName.Substring(0, 64);

            var hs = _ctl.Pairing.Begin();
            try
            {
                var ch = new NetMessage { Type = "srp-challenge" };
                ch.F["salt"] = Convert.ToBase64String(hs.Session.Salt);
                ch.F["B"] = CryptoUtil.ToHex(Srp.ToBytesUnsigned(hs.Session.B));
                Send(ssl, ch);
                var proof = Expect(ssl, "srp-proof");
                var A = Srp.FromHexUnsigned(proof.Get("A") ?? "");
                byte[] m1 = Convert.FromBase64String(proof.Get("M1") ?? "");
                byte[] context = NetProtocol.PairContext(_id.CertHash, parentKey, parentId);
                byte[] key = _ctl.Pairing.CheckProof(hs, A, m1, context);  // throws on a wrong code

                var conf = new NetMessage { Type = "srp-confirm" };
                conf.F["M2"] = Convert.ToBase64String(Srp.ComputeM2(A, m1, key));
                conf.F["deviceName"] = _ctl.Device.DeviceName;
                Send(ssl, conf);
                _ctl.Pairing.End(hs);
                hs = null;

                client.ReceiveTimeout = (PairingManager.ApprovalTimeoutSeconds + 10) * 1000;
                Log.Info("Pairing", "رمز الربط صحيح؛ بانتظار موافقة المالك على الجهاز المحمي.");
                bool approved = _ctl.Pairing.AwaitApproval(parentId, parentName, parentKey, addr, PairingManager.ApprovalTimeoutSeconds * 1000);
                if (approved)
                {
                    _ctl.Paired.Add(new PairedDevice
                    {
                        ParentId = parentId,
                        Name = string.IsNullOrWhiteSpace(parentName) ? "جهاز ولي الأمر" : parentName,
                        PublicKey = parentKey,
                        Fingerprint = CryptoUtil.Fingerprint(CryptoUtil.Utf8(parentKey)),
                        PairedUtc = DateTime.UtcNow.ToString("o"),
                        LastContactUtc = DateTime.UtcNow.ToString("o"),
                        LastAddress = addr
                    });
                    Log.Info("Pairing", "رُبط جهاز ولي أمر جديد بعد موافقة المالك.");
                }
                var done = new NetMessage { Type = "pair-result" };
                done.F["approved"] = approved ? "1" : "0";
                done.F["deviceId"] = _ctl.Device.DeviceId;
                done.F["deviceName"] = _ctl.Device.DeviceName;
                Send(ssl, done);
            }
            finally { if (hs != null) _ctl.Pairing.End(hs); }
        }

        void ServeSession(SslStream ssl, TcpClient client, NetMessage hello, string addr)
        {
            string parentId = hello.Get("parentId");
            var dev = _ctl.Paired.Find(parentId);
            if (dev == null || string.IsNullOrEmpty(dev.PublicKey))
            {
                Log.Warn("Net", "auth", "محاولة اتصال من جهاز غير مرتبط (" + addr + ").", null);
                throw new GuardException(ErrorCodes.NetUnknownParent, null);
            }
            byte[] nonce = CryptoUtil.RandomBytes(32);
            var ch = new NetMessage { Type = "auth-challenge" };
            ch.F["nonce"] = Convert.ToBase64String(nonce);
            Send(ssl, ch);
            var resp = Expect(ssl, "auth-response");
            byte[] sig;
            try { sig = Convert.FromBase64String(resp.Get("sig") ?? ""); } catch { sig = new byte[0]; }
            if (!KeyCodec.Verify(dev.PublicKey, NetProtocol.AuthPayload(nonce, _id.CertHash, parentId), sig))
            {
                Log.Warn("Net", "auth", "فشل التحقق من هوية جهاز ولي الأمر (" + addr + ").", null);
                throw new GuardException(ErrorCodes.NetIdentityMismatch, null);
            }
            var ok = new NetMessage { Type = "auth-ok" };
            ok.F["deviceId"] = _ctl.Device.DeviceId;
            ok.F["deviceName"] = _ctl.Device.DeviceName;
            Send(ssl, ok);
            _ctl.Paired.Touch(parentId, addr);
            client.ReceiveTimeout = IdleTimeoutMs;
            client.SendTimeout = 60000;

            var caller = new CallerContext { Source = "net", ParentId = parentId, ParentName = dev.Name, Address = addr, SessionId = -1 };
            while (!_stopped)
            {
                var m = Framing.Read<NetMessage>(ssl);
                if (m == null) return;
                if (m.Type != "req") throw new GuardException(ErrorCodes.NetProtocol, "req", null, null);
                var r = _ctl.Handle(new Request { Id = m.Id, Op = m.Op, Body = m.Body }, caller);
                Send(ssl, new NetMessage { Type = "resp", Id = r.Id, Ok = r.Ok, Code = r.Code, MessageAr = r.MessageAr, RetryAfterSeconds = r.RetryAfterSeconds, Body = r.Body });
                if (_ctl.Paired.Find(parentId) == null) return; // revoked (possibly by itself)
                _ctl.Paired.Touch(parentId, addr);
            }
        }

        public void Dispose()
        {
            _stopped = true;
            try { if (_listener != null) _listener.Stop(); } catch { }
            try { if (_udp != null) _udp.Close(); } catch { }
        }
    }
}

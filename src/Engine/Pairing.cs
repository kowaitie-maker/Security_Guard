using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Threading;
using SecurityGuard.Common;

namespace SecurityGuard.Engine
{
    public class DeviceInfo
    {
        public string DeviceId { get; set; }
        public string DeviceName { get; set; }
        public string CreatedUtc { get; set; }
    }

    /// <summary>
    /// The protected device's long-term TLS identity: a self-signed RSA-2048 certificate created locally on first start.
    /// Stored as a PKCS#12 blob protected with DPAPI (LocalMachine scope) inside the SYSTEM/Administrators-only folder.
    /// The parent pins the certificate hash after pairing.
    /// </summary>
    public class DeviceIdentity
    {
        static readonly byte[] Entropy = CryptoUtil.Utf8("SecurityGuard.DeviceIdentity.v1");
        public X509Certificate2 Certificate { get; private set; }
        public DeviceInfo Info { get; private set; }
        public byte[] CertHash { get { return NetProtocol.CertHash(Certificate); } }
        public string Fingerprint { get { return CryptoUtil.Fingerprint(Certificate.GetRawCertData()); } }

        public static DeviceIdentity LoadOrCreate(string certPath, string infoPath)
        {
            var id = new DeviceIdentity();
            id.Info = JsonFile.Load<DeviceInfo>(infoPath);
            if (id.Info == null || string.IsNullOrEmpty(id.Info.DeviceId))
            {
                id.Info = new DeviceInfo { DeviceId = CryptoUtil.RandomHex(16), DeviceName = Environment.MachineName, CreatedUtc = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture) };
                JsonFile.Save(infoPath, id.Info);
            }
            if (string.IsNullOrEmpty(id.Info.DeviceName)) id.Info.DeviceName = Environment.MachineName;
            byte[] pfx = null;
            if (File.Exists(certPath))
            {
                try { pfx = ProtectedData.Unprotect(File.ReadAllBytes(certPath), Entropy, DataProtectionScope.LocalMachine); }
                catch (Exception ex) { Log.Warn("DeviceIdentity", "load", "تعذّر فتح هوية الجهاز المحفوظة؛ ستُنشأ هوية جديدة ويجب إعادة ربط أجهزة الوالدين.", ex); pfx = null; }
            }
            if (pfx == null)
            {
                pfx = CreatePfx(id.Info.DeviceName);
                Paths.EnsureDir(Path.GetDirectoryName(certPath));
                AtomicBytes(certPath, ProtectedData.Protect(pfx, Entropy, DataProtectionScope.LocalMachine));
            }
            id.Certificate = new X509Certificate2(pfx, (string)null, KeyFlags());
            return id;
        }

        static X509KeyStorageFlags KeyFlags()
        {
            bool system = false;
            try { using (var w = WindowsIdentity.GetCurrent()) system = w.IsSystem; } catch { }
            return system ? X509KeyStorageFlags.MachineKeySet : X509KeyStorageFlags.UserKeySet;
        }

        static byte[] CreatePfx(string name)
        {
            using (var rsa = new RSACng(2048))
            {
                var req = new CertificateRequest("CN=SecurityGuard Device " + SafeCn(name), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
                req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
                req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
                using (var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(20)))
                    return cert.Export(X509ContentType.Pkcs12);
            }
        }

        static string SafeCn(string s)
        {
            var chars = (s ?? "PC").Where(c => char.IsLetterOrDigit(c) || c == '-' || c == '_').ToArray();
            string r = new string(chars);
            return r.Length == 0 ? "PC" : (r.Length > 40 ? r.Substring(0, 40) : r);
        }

        static void AtomicBytes(string path, byte[] data)
        {
            string tmp = path + ".tmp";
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.Write(data, 0, data.Length);
                fs.Flush(true);
            }
            if (File.Exists(path)) File.Replace(tmp, path, null); else File.Move(tmp, path);
        }
    }

    /// <summary>Paired parent devices (SYSTEM/Administrators-only file). Only public keys are stored.</summary>
    public class PairedDeviceStore
    {
        public const int MaxDevices = 10;
        readonly string _path;
        readonly object _sync = new object();
        List<PairedDevice> _list;

        public PairedDeviceStore(string path)
        {
            _path = path;
            _list = JsonFile.Load<List<PairedDevice>>(path) ?? new List<PairedDevice>();
        }

        public List<PairedDevice> List() { lock (_sync) return Json.Clone(_list); }
        public int Count { get { lock (_sync) return _list.Count; } }

        public PairedDevice Find(string parentId)
        {
            lock (_sync)
            {
                var d = _list.FirstOrDefault(x => x.ParentId == parentId);
                return d == null ? null : Json.Clone(d);
            }
        }

        public void Add(PairedDevice d)
        {
            lock (_sync)
            {
                _list.RemoveAll(x => x.ParentId == d.ParentId);
                if (_list.Count >= MaxDevices) throw new GuardException(ErrorCodes.PairTooMany, "store", "وصلت إلى الحد الأقصى للأجهزة المرتبطة (" + MaxDevices + "). ألغِ ربط جهاز قديم أولًا.", null);
                _list.Add(d);
                JsonFile.Save(_path, _list);
            }
        }

        public bool Remove(string parentId)
        {
            lock (_sync)
            {
                int n = _list.RemoveAll(x => x.ParentId == parentId);
                if (n > 0) JsonFile.Save(_path, _list);
                return n > 0;
            }
        }

        public void Touch(string parentId, string address)
        {
            lock (_sync)
            {
                var d = _list.FirstOrDefault(x => x.ParentId == parentId);
                if (d == null) return;
                d.LastContactUtc = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
                d.LastAddress = address;
                try { JsonFile.Save(_path, _list); } catch { }
            }
        }
    }

    /// <summary>
    /// One-time pairing codes on the protected device.
    ///  - 6 symbols, valid 5 minutes, single use, at most 5 wrong proofs (then the code is cancelled).
    ///  - The code is checked with SRP-6a: an eavesdropper or fake device learns nothing usable for offline guessing.
    ///  - After a correct proof the owner must still approve the new parent device on this computer.
    /// </summary>
    public class PairingManager
    {
        public const int CodeLifetimeSeconds = 300;
        public const int MaxWrongProofs = 5;
        public const int ApprovalTimeoutSeconds = 120;

        class Pending
        {
            public string RequestId;
            public string ParentId, ParentName, PublicKey, Fingerprint, Address;
            public ManualResetEvent Done = new ManualResetEvent(false);
            public bool Approved;
        }

        readonly object _sync = new object();
        readonly Func<DateTime> _now;
        string _code;
        byte[] _salt;
        BigInteger _verifier;
        DateTime _expires;
        int _attemptsLeft;
        bool _busy;              // a pairing handshake is running
        Pending _pending;
        string _lastResultAr;

        public event Action<PairingState> StateChanged;

        public PairingManager(Func<DateTime> utcNow) { _now = utcNow ?? (() => DateTime.UtcNow); }

        public PairingState Start()
        {
            lock (_sync)
            {
                CancelPendingLocked(false);
                _code = PairingCode.Generate();
                _salt = CryptoUtil.RandomBytes(16);
                _verifier = Srp.ComputeVerifier(_salt, _code);
                _expires = _now().AddSeconds(CodeLifetimeSeconds);
                _attemptsLeft = MaxWrongProofs;
                _lastResultAr = null;
                Log.Info("Pairing", "أُنشئ رمز ربط مؤقت (صالح " + (CodeLifetimeSeconds / 60) + " دقائق، استخدام واحد).");
            }
            Raise();
            return GetState(true);
        }

        public void Cancel()
        {
            lock (_sync)
            {
                _code = null;
                CancelPendingLocked(false);
                _lastResultAr = "أُلغي رمز الربط.";
            }
            Raise();
        }

        void CancelPendingLocked(bool approved)
        {
            if (_pending != null) { _pending.Approved = approved; _pending.Done.Set(); _pending = null; }
        }

        bool CodeActiveLocked() { return _code != null && _now() < _expires && _attemptsLeft > 0; }

        public PairingState GetState(bool includeCode)
        {
            lock (_sync)
            {
                bool active = CodeActiveLocked();
                if (!active && _code != null && _now() >= _expires) { _code = null; if (_lastResultAr == null) _lastResultAr = "انتهت صلاحية رمز الربط."; }
                var s = new PairingState
                {
                    Active = active,
                    Code = active && includeCode ? _code : null,
                    ExpiresUtc = active ? _expires.ToString("o", CultureInfo.InvariantCulture) : null,
                    AttemptsLeft = active ? _attemptsLeft : 0,
                    LastResultAr = _lastResultAr
                };
                if (_pending != null)
                {
                    s.PendingRequestId = _pending.RequestId;
                    s.PendingParentName = _pending.ParentName;
                    s.PendingFingerprint = _pending.Fingerprint;
                }
                return s;
            }
        }

        public class Handshake
        {
            public Srp.ServerSession Session;
            internal PairingManager Owner;
            internal bool Finished;
        }

        /// <summary>Step 1 (network thread): a parent asks to pair. Fails if there is no valid code or another handshake is running.</summary>
        public Handshake Begin()
        {
            lock (_sync)
            {
                if (!CodeActiveLocked()) throw new GuardException(ErrorCodes.PairNoActiveCode, null);
                if (_busy || _pending != null) throw new GuardException(ErrorCodes.PairNoActiveCode, "busy", "توجد عملية ربط أخرى قيد التنفيذ. حاول بعد قليل.", null);
                _busy = true;
                return new Handshake { Session = new Srp.ServerSession(_salt, _verifier), Owner = this };
            }
        }

        public void End(Handshake h)
        {
            lock (_sync) { if (h != null && !h.Finished) { h.Finished = true; _busy = false; } }
        }

        /// <summary>Step 2: check the client's SRP proof. Returns the shared key, or throws (wrong code / too many attempts).</summary>
        public byte[] CheckProof(Handshake h, BigInteger A, byte[] m1, byte[] context)
        {
            byte[] key = h.Session.ComputeKey(A);
            bool ok = key != null && CryptoUtil.ConstantTimeEquals(m1, Srp.ComputeM1(A, h.Session.B, key, context));
            lock (_sync)
            {
                if (ok && CodeActiveLocked())
                {
                    _code = null; // single use
                    return key;
                }
                if (ok) throw new GuardException(ErrorCodes.PairNoActiveCode, null);
                _attemptsLeft--;
                Log.Warn("Pairing", "proof", "محاولة ربط برمز غير صحيح.", null);
                if (_attemptsLeft <= 0)
                {
                    _code = null;
                    _lastResultAr = ArabicMessages.For(ErrorCodes.PairTooMany);
                    Raise();
                    throw new GuardException(ErrorCodes.PairTooMany, null);
                }
            }
            Raise();
            throw new GuardException(ErrorCodes.PairCodeInvalid, null);
        }

        /// <summary>Step 3: code proven; ask the local owner and wait for the decision.</summary>
        public bool AwaitApproval(string parentId, string parentName, string publicKey, string address, int timeoutMs)
        {
            Pending p;
            lock (_sync)
            {
                p = new Pending
                {
                    RequestId = CryptoUtil.RandomHex(8),
                    ParentId = parentId,
                    ParentName = string.IsNullOrWhiteSpace(parentName) ? "جهاز ولي الأمر" : parentName.Trim(),
                    PublicKey = publicKey,
                    Fingerprint = CryptoUtil.Fingerprint(CryptoUtil.Utf8(publicKey)),
                    Address = address
                };
                _pending = p;
                _lastResultAr = null;
            }
            Raise();
            bool signalled = p.Done.WaitOne(timeoutMs);
            lock (_sync)
            {
                if (_pending == p) _pending = null;
                if (!signalled) _lastResultAr = ArabicMessages.For(ErrorCodes.PairTimeout);
                else _lastResultAr = p.Approved ? "تم ربط الجهاز «" + p.ParentName + "»." : "رُفض طلب الربط.";
            }
            Raise();
            if (!signalled) throw new GuardException(ErrorCodes.PairTimeout, null);
            return p.Approved;
        }

        public bool Decide(string requestId, bool approve)
        {
            lock (_sync)
            {
                if (_pending == null || _pending.RequestId != requestId) return false;
                _pending.Approved = approve;
                _pending.Done.Set();
                return true;
            }
        }

        void Raise()
        {
            var h = StateChanged;
            if (h != null) { try { h(GetState(false)); } catch { } }
        }
    }
}

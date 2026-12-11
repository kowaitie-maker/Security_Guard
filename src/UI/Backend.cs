using System;
using System.Collections.Generic;
using System.IO;
using SecurityGuard.Common;

namespace SecurityGuard.UI
{
    /// <summary>Where the admin window sends its requests: the local service (named pipe) or a paired device (TLS).</summary>
    public interface IGuardBackend : IDisposable
    {
        string TargetNameAr { get; }
        bool IsRemote { get; }
        Response Call(string op, object body);
        /// <summary>Called when the session expired (local) — returns true if the user logged in again.</summary>
        Func<bool> Relogin { get; set; }
        string Token { get; }
    }

    public static class BackendExtensions
    {
        public static T CallOrThrow<T>(this IGuardBackend b, string op, object body)
        {
            var r = b.Call(op, body);
            if (!r.Ok)
            {
                var ex = new GuardException(r.Code ?? ErrorCodes.Internal, r.Stage, r.MessageAr, null);
                ex.RetryAfterSeconds = r.RetryAfterSeconds;
                throw ex;
            }
            return r.BodyAs<T>();
        }
    }

    public class LocalBackend : IGuardBackend
    {
        PipeClient _client;
        readonly object _sync = new object();
        public string Token { get; private set; }
        public string TargetNameAr { get { return "هذا الجهاز (" + Environment.MachineName + ")"; } }
        public bool IsRemote { get { return false; } }
        public Func<bool> Relogin { get; set; }

        public LocalBackend(string token) { Token = token; }

        public void SetToken(string token) { Token = token; lock (_sync) if (_client != null) _client.Token = token; }

        public Response Call(string op, object body)
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                Response r;
                try
                {
                    lock (_sync)
                    {
                        if (_client == null)
                        {
                            PipeClient c;
                            if (!PipeClient.TryConnect(4000, out c)) return Response.Fail(null, ErrorCodes.ServiceUnavailable, null);
                            _client = c;
                        }
                        _client.Token = Token;
                        r = _client.Call(op, body);
                    }
                }
                catch (IOException)
                {
                    lock (_sync) { if (_client != null) _client.Dispose(); _client = null; }
                    if (attempt == 0) continue;
                    return Response.Fail(null, ErrorCodes.ServiceUnavailable, null);
                }
                if (!r.Ok && r.Code == ErrorCodes.NotAuthorized && attempt == 0 && Relogin != null && Relogin()) continue;
                return r;
            }
            return Response.Fail(null, ErrorCodes.ServiceUnavailable, null);
        }

        public static string Login(string pin, out Response failure)
        {
            failure = null;
            PipeClient c;
            if (!PipeClient.TryConnect(4000, out c)) { failure = Response.Fail(null, ErrorCodes.ServiceUnavailable, null); return null; }
            using (c)
            {
                var r = c.Call(Ops.Login, new LoginBody { Pin = pin });
                if (!r.Ok) { failure = r; return null; }
                return r.BodyAs<LoginResult>().Token;
            }
        }

        public void Dispose()
        {
            lock (_sync)
            {
                if (_client != null)
                {
                    try { _client.Token = Token; _client.Call(Ops.Logout, null); } catch { }
                    _client.Dispose();
                    _client = null;
                }
            }
        }
    }

    /// <summary>A paired protected device. Reconnects (with certificate pinning + signature) when the link drops.</summary>
    public class RemoteBackend : IGuardBackend
    {
        readonly ParentIdentity _me;
        readonly StoredDevice _device;
        readonly Action<StoredDevice> _save;
        NetClient _client;
        readonly object _sync = new object();
        public string Token { get { return null; } }
        public Func<bool> Relogin { get; set; }
        public bool IsRemote { get { return true; } }
        public string TargetNameAr { get { return _device.Name + " (" + _device.Address + ")"; } }
        public DateTime LastContactUtc { get; private set; }

        public RemoteBackend(ParentIdentity me, StoredDevice device, Action<StoredDevice> save) { _me = me; _device = device; _save = save; }

        void EnsureConnected()
        {
            if (_client != null && _client.Connected) return;
            if (_client != null) { _client.Dispose(); _client = null; }
            var c = NetClient.Connect(_device.Address, _device.Port <= 0 ? AppInfo.TcpPort : _device.Port, Convert.FromBase64String(_device.CertHash), 8000);
            try { c.Authenticate(_me); }
            catch { c.Dispose(); throw; }
            c.TimeoutMs = 90000;
            _client = c;
        }

        public Response Call(string op, object body)
        {
            lock (_sync)
            {
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    try
                    {
                        EnsureConnected();
                        var r = _client.Call(op, body);
                        LastContactUtc = DateTime.UtcNow;
                        _device.LastContactUtc = LastContactUtc.ToString("o");
                        if (_save != null) { try { _save(_device); } catch { } }
                        return r;
                    }
                    catch (GuardException gx)
                    {
                        if (_client != null) { _client.Dispose(); _client = null; }
                        var f = Response.Fail(null, gx.Code, gx.MessageAr); f.Stage = gx.Stage; return f;
                    }
                    catch (Exception)
                    {
                        if (_client != null) { _client.Dispose(); _client = null; }
                        if (attempt == 1) return Response.Fail(null, ErrorCodes.NetUnreachable, null);
                    }
                }
                return Response.Fail(null, ErrorCodes.NetUnreachable, null);
            }
        }

        public void Dispose() { lock (_sync) { if (_client != null) _client.Dispose(); _client = null; } }
    }

    /// <summary>What the parent app remembers about a paired device (no secrets: the pinned certificate hash is public).</summary>
    public class StoredDevice
    {
        public string DeviceId { get; set; }
        public string Name { get; set; }
        public string Address { get; set; }
        public int Port { get; set; }
        public string CertHash { get; set; }
        public string Fingerprint { get; set; }
        public string PairedUtc { get; set; }
        public string LastContactUtc { get; set; }
        public long LastConfirmedRevision { get; set; }
        public string LastConfirmedUtc { get; set; }
    }
}

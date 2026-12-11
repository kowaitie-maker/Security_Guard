using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Threading;

namespace SecurityGuard.Common
{
    public static class Ops
    {
        // no authentication
        public const string GetStatus = "GetStatus";
        public const string Login = "Login";
        public const string Logout = "Logout";
        public const string GetLogs = "GetLogs";
        public const string Subscribe = "Subscribe";
        public const string GetKeywordWatchConfig = "GetKeywordWatchConfig";
        public const string ReportBlock = "ReportBlock";
        public const string InitialSetPin = "InitialSetPin";      // only while no PIN exists, elevated caller only
        // elevated Windows administrator (checked by impersonation)
        public const string RecoveryResetPin = "RecoveryResetPin";
        public const string Rescue = "Rescue";
        public const string UninstallCleanup = "UninstallCleanup";
        // admin session token (PIN)
        public const string GetSettings = "GetSettings";
        public const string SaveSettings = "SaveSettings";
        public const string PreviewImpact = "PreviewImpact";
        public const string GetInventory = "GetInventory";
        public const string GetExtensions = "GetExtensions";
        public const string ChangePin = "ChangePin";
        public const string PauseProtection = "PauseProtection";
        public const string ResumeProtection = "ResumeProtection";
        public const string RetryAfterSafeMode = "RetryAfterSafeMode";
        public const string StartPairing = "StartPairing";
        public const string GetPairingState = "GetPairingState";
        public const string DecidePairing = "DecidePairing";
        public const string CancelPairing = "CancelPairing";
        public const string ListPairedDevices = "ListPairedDevices";
        public const string RevokeDevice = "RevokeDevice";
        public const string AuthorizeUiExit = "AuthorizeUiExit";
        public const string SetAppBlocked = "SetAppBlocked";
        public const string Ping = "Ping";
        public const string ListUsers = "ListUsers";
    }

    public class Request
    {
        public string Id { get; set; }
        public string Op { get; set; }
        public string Token { get; set; }
        public string Body { get; set; }   // op-specific JSON
    }

    public class Response
    {
        public string Id { get; set; }
        public bool Ok { get; set; }
        public string Code { get; set; }
        public string MessageAr { get; set; }
        public string Stage { get; set; }
        public int RetryAfterSeconds { get; set; }
        public string Body { get; set; }
        public bool IsEvent { get; set; }

        public static Response Success(string id, object body)
        {
            return new Response { Id = id, Ok = true, Body = body == null ? null : Json.Serialize(body) };
        }

        public static Response Fail(string id, string code, string messageAr)
        {
            return new Response { Id = id, Ok = false, Code = code, MessageAr = messageAr ?? ArabicMessages.For(code) };
        }

        public T BodyAs<T>() { return Json.Deserialize<T>(Body); }
    }

    // ---- request bodies ----
    public class LoginBody { public string Pin { get; set; } }
    public class LoginResult { public string Token { get; set; } public string ExpiresUtc { get; set; } }
    public class SaveBody { public GuardSettings Settings { get; set; } public long ExpectedRevision { get; set; } public bool AcknowledgeWarnings { get; set; } }
    public class PinChangeBody { public string NewPin { get; set; } }
    public class RecoveryBody { public string RecoveryCode { get; set; } public string NewPin { get; set; } }
    public class PauseBody { public int Minutes { get; set; } }
    public class DecideBody { public string RequestId { get; set; } public bool Approve { get; set; } }
    public class RevokeBody { public string ParentId { get; set; } }
    public class InventoryBody { public bool Refresh { get; set; } }
    public class LogsBody { public int Max { get; set; } public string MinLevel { get; set; } }
    public class SetAppBlockedBody { public InstalledApp App { get; set; } public bool Blocked { get; set; } }
    public class RescueResult { public bool Success { get; set; } public string MessageAr { get; set; } public List<string> Removed { get; set; } public List<string> Remaining { get; set; } }

    /// <summary>Length-prefixed (4-byte big-endian) UTF-8 JSON frames. Used for the named pipe and TLS sockets.</summary>
    public static class Framing
    {
        public const int MaxFrameBytes = 16 * 1024 * 1024;

        public static void Write(Stream s, object message)
        {
            byte[] payload = Encoding.UTF8.GetBytes(Json.Serialize(message));
            if (payload.Length > MaxFrameBytes) throw new InvalidDataException("frame too large");
            var header = new byte[4];
            header[0] = (byte)(payload.Length >> 24);
            header[1] = (byte)(payload.Length >> 16);
            header[2] = (byte)(payload.Length >> 8);
            header[3] = (byte)payload.Length;
            var all = new byte[4 + payload.Length];
            Buffer.BlockCopy(header, 0, all, 0, 4);
            Buffer.BlockCopy(payload, 0, all, 4, payload.Length);
            s.Write(all, 0, all.Length);
            s.Flush();
        }

        /// <summary>Returns null on clean end-of-stream.</summary>
        public static T Read<T>(Stream s) where T : class
        {
            var header = new byte[4];
            if (!ReadExact(s, header, 4, true)) return null;
            int len = (header[0] << 24) | (header[1] << 16) | (header[2] << 8) | header[3];
            if (len < 0 || len > MaxFrameBytes) throw new InvalidDataException("bad frame length");
            var payload = new byte[len];
            if (!ReadExact(s, payload, len, false)) throw new EndOfStreamException();
            return Json.Deserialize<T>(Encoding.UTF8.GetString(payload));
        }

        static bool ReadExact(Stream s, byte[] buf, int count, bool allowCleanEof)
        {
            int off = 0;
            while (off < count)
            {
                int n = s.Read(buf, off, count - off);
                if (n <= 0)
                {
                    if (off == 0 && allowCleanEof) return false;
                    throw new EndOfStreamException();
                }
                off += n;
            }
            return true;
        }
    }

    /// <summary>Client side of the local named pipe (UI, recovery, rescue, setup).</summary>
    public class PipeClient : IDisposable
    {
        NamedPipeClientStream _pipe;
        readonly object _sync = new object();
        public string Token { get; set; }

        public static PipeClient Connect(int timeoutMs)
        {
            var c = new PipeClient();
            var p = new NamedPipeClientStream(".", AppInfo.EffectivePipeName, PipeDirection.InOut, PipeOptions.None, System.Security.Principal.TokenImpersonationLevel.Impersonation);
            p.Connect(timeoutMs);
            c._pipe = p;
            return c;
        }

        public static bool TryConnect(int timeoutMs, out PipeClient client)
        {
            client = null;
            try { client = Connect(timeoutMs); return true; }
            catch (Exception) { return false; }
        }

        public Response Call(string op, object body)
        {
            var req = new Request { Id = Guid.NewGuid().ToString("N"), Op = op, Token = Token, Body = body == null ? null : Json.Serialize(body) };
            lock (_sync)
            {
                Framing.Write(_pipe, req);
                while (true)
                {
                    var resp = Framing.Read<Response>(_pipe);
                    if (resp == null) throw new EndOfStreamException("service closed the connection");
                    if (resp.IsEvent) continue;
                    return resp;
                }
            }
        }

        /// <summary>Call and throw a GuardException on failure.</summary>
        public T CallOrThrow<T>(string op, object body)
        {
            var r = Call(op, body);
            if (!r.Ok)
            {
                var ex = new GuardException(r.Code ?? ErrorCodes.Internal, r.Stage, r.MessageAr, null);
                ex.RetryAfterSeconds = r.RetryAfterSeconds;
                throw ex;
            }
            return r.BodyAs<T>();
        }

        /// <summary>Blocks reading pushed events until the pipe closes or the token is cancelled.</summary>
        public void ReadEvents(Action<Response> onEvent, CancellationToken ct)
        {
            Framing.Write(_pipe, new Request { Id = "sub", Op = Ops.Subscribe });
            while (!ct.IsCancellationRequested)
            {
                var r = Framing.Read<Response>(_pipe);
                if (r == null) return;
                if (r.IsEvent) onEvent(r);
            }
        }

        public void Dispose()
        {
            try { if (_pipe != null) _pipe.Dispose(); } catch { }
        }
    }
}

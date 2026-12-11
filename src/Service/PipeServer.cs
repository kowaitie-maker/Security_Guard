using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using SecurityGuard.Common;
using SecurityGuard.Engine;

namespace SecurityGuard.Service
{
    /// <summary>
    /// Local control channel. Any signed-in user may connect (the UI runs as the protected user), but:
    ///  - admin operations need a PIN session token bound to the caller's Windows user + session;
    ///  - recovery / rescue / uninstall need an elevated (UAC-approved) administrator, checked by impersonating the caller;
    ///  - remote (SMB) access to the pipe is denied.
    /// </summary>
    public class PipeServer : IDisposable
    {
        readonly GuardController _ctl;
        readonly string _name;
        Thread _accept;
        volatile bool _stopped;
        NamedPipeServerStream _waiting;
        readonly List<Subscriber> _subs = new List<Subscriber>();
        readonly object _sync = new object();

        class Subscriber
        {
            public NamedPipeServerStream Pipe;
            public int SessionId;
            public readonly object WriteLock = new object();
        }

        public PipeServer(GuardController ctl, string name)
        {
            _ctl = ctl;
            _name = name;
            _ctl.EventRaised += OnEvent;
            _ctl.HasSubscriber = session => { lock (_sync) return _subs.Any(s => s.SessionId == session); };
        }

        public void Start()
        {
            _accept = new Thread(AcceptLoop) { IsBackground = true, Name = "pipe-accept" };
            _accept.Start();
        }

        static PipeSecurity Security()
        {
            var ps = new PipeSecurity();
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
            // The account running the server must be able to create further instances (SYSTEM for the real service; the user in --dry-run).
            using (var me = WindowsIdentity.GetCurrent()) ps.AddAccessRule(new PipeAccessRule(me.User, PipeAccessRights.FullControl, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
            return ps;
        }

        void AcceptLoop()
        {
            int failures = 0;
            while (!_stopped)
            {
                NamedPipeServerStream pipe = null;
                try
                {
                    pipe = new NamedPipeServerStream(_name, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
                                                     PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.WriteThrough, 64 * 1024, 64 * 1024, Security());
                    _waiting = pipe;
                    pipe.WaitForConnection();
                    _waiting = null;
                    failures = 0;
                    var p = pipe;
                    var t = new Thread(() => Serve(p)) { IsBackground = true, Name = "pipe-client" };
                    t.Start();
                }
                catch (Exception ex)
                {
                    try { if (pipe != null) pipe.Dispose(); } catch { }
                    if (_stopped) return;
                    failures++;
                    if (failures == 1 || failures % 50 == 0) Log.Warn("Pipe", "accept", "خطأ في قناة التحكم المحلية؛ ستُعاد المحاولة.", ex);
                    Thread.Sleep(Math.Min(5000, 100 * failures));
                }
            }
        }

        void Serve(NamedPipeServerStream pipe)
        {
            Subscriber sub = null;
            int session = -1;
            try
            {
                int sid;
                if (NativeMethods.GetNamedPipeClientSessionId(pipe.SafePipeHandle.DangerousGetHandle(), out sid)) session = sid;
                while (!_stopped && pipe.IsConnected)
                {
                    Request req;
                    try { req = Framing.Read<Request>(pipe); }
                    catch (IOException) { return; }
                    if (req == null) return;

                    var caller = Identify(pipe, session);
                    Response resp;
                    if (req.Op == Ops.Subscribe)
                    {
                        if (sub == null)
                        {
                            sub = new Subscriber { Pipe = pipe, SessionId = session };
                            lock (_sync) _subs.Add(sub);
                        }
                        resp = Response.Success(req.Id, null);
                    }
                    else resp = _ctl.Handle(req, caller);

                    if (sub != null) lock (sub.WriteLock) Framing.Write(pipe, resp);
                    else Framing.Write(pipe, resp);
                }
            }
            catch (Exception ex)
            {
                if (!(ex is IOException) && !(ex is ObjectDisposedException)) Log.Warn("Pipe", "serve", "انقطع اتصال محلي بسبب خطأ.", ex);
            }
            finally
            {
                if (sub != null) lock (_sync) _subs.Remove(sub);
                try { pipe.Dispose(); } catch { }
            }
        }

        static CallerContext Identify(NamedPipeServerStream pipe, int session)
        {
            var c = new CallerContext { Source = "pipe", SessionId = session };
            try
            {
                pipe.RunAsClient(() =>
                {
                    using (var id = WindowsIdentity.GetCurrent(TokenAccessLevels.Query))
                    {
                        c.UserSid = id.User == null ? null : id.User.Value;
                        c.IsElevatedAdmin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                    }
                });
            }
            catch (Exception ex)
            {
                // Could not impersonate (e.g. the client asked for anonymous level): treat as a normal, non-elevated caller.
                c.IsElevatedAdmin = false;
                Log.Warn("Pipe", "identify", "تعذّر التعرف على هوية المتصل؛ عومل كمستخدم عادي.", ex);
            }
            return c;
        }

        void OnEvent(GuardEvent e)
        {
            List<Subscriber> targets;
            lock (_sync) targets = _subs.Where(s => e.SessionId < 0 || s.SessionId == e.SessionId).ToList();
            if (targets.Count == 0) return;
            var resp = new Response { Id = "event", Ok = true, IsEvent = true, Code = e.Kind, Body = e.Body == null ? null : Json.Serialize(e.Body) };
            ThreadPool.QueueUserWorkItem(_ =>
            {
                foreach (var s in targets)
                {
                    try { lock (s.WriteLock) Framing.Write(s.Pipe, resp); }
                    catch { lock (_sync) _subs.Remove(s); }
                }
            });
        }

        public void Dispose()
        {
            _stopped = true;
            try { var w = _waiting; if (w != null) w.Dispose(); } catch { }
            lock (_sync)
            {
                foreach (var s in _subs) { try { s.Pipe.Dispose(); } catch { } }
                _subs.Clear();
            }
        }
    }
}

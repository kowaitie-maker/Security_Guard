using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Text;
using System.Threading;
using SecurityGuard.Common;
using SecurityGuard.Engine;

namespace SecurityGuard.Simulation
{
    /// <summary>
    /// End-to-end SIMULATION against the real SecurityGuard.Service.exe started with --dry-run:
    /// in-memory registry and hosts file, no process is closed, private data folder and pipe name.
    /// Exercises the real named pipe (ACL, impersonation, several connections, events) and the real TLS server.
    /// It never touches the machine's policies. Usage: DryRunSimulation.exe path\to\SecurityGuard.Service.exe [report.txt]
    /// </summary>
    public static class DryRunSimulation
    {
        static int _pass, _fail;
        static readonly StringBuilder Report = new StringBuilder();

        static void Check(bool ok, string what)
        {
            string line = (ok ? "PASS  " : "FAIL  ") + what;
            if (ok) _pass++; else _fail++;
            Console.WriteLine(line);
            Report.AppendLine(line);
        }

        public static int Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            string exe = Path.GetFullPath(args.Length > 0 ? args[0] : "SecurityGuard.Service.exe");
            string report = args.Length > 1 ? args[1] : null;
            string data = Path.Combine(Path.GetTempPath(), "sg-sim-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            string pipe = "SecurityGuard.Sim." + Guid.NewGuid().ToString("N").Substring(0, 8);
            const int port = 48830;
            Environment.SetEnvironmentVariable("SECURITYGUARD_PIPE", pipe);
            Report.AppendLine("Security Guard dry-run simulation " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  (service: " + exe + ")");

            // Pre-seed an admin PIN in the private simulation folder (the real secure folder is admin-only; this is not the real one).
            Directory.CreateDirectory(Path.Combine(data, "secure"));
            new AuthStore(Path.Combine(data, "secure", "auth.json"), null, 20000).SetPin("482913");

            var psi = new ProcessStartInfo(exe, "--dry-run --data-dir \"" + data + "\" --port " + port + " --run-seconds 120")
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, StandardOutputEncoding = Encoding.UTF8
            };
            psi.EnvironmentVariables["SECURITYGUARD_PIPE"] = pipe;
            var proc = Process.Start(psi);
            try
            {
                PipeClient c = null;
                for (int i = 0; i < 40 && c == null; i++) { PipeClient.TryConnect(500, out c); if (c == null) Thread.Sleep(250); }
                Check(c != null, "service (dry-run) reachable on its named pipe");
                if (c == null) return Finish(report, proc, data);

                var st = c.CallOrThrow<StatusInfo>(Ops.GetStatus, null);
                Check(st.ServiceVersion == AppInfo.Version, "pipe answers immediately, even while starting (ready=" + st.Ready + ")");
                for (int i = 0; i < 60 && !st.Ready; i++) { Thread.Sleep(250); st = c.CallOrThrow<StatusInfo>(Ops.GetStatus, null); }
                Check(st.Ready, "service reports ready");
                Check(st.Revision == 1 && st.BlockedSiteCount >= 17 && !st.WebsitesEnabled && !st.AppsEnabled, "first start: defaults committed, everything off, site list present");
                Check(st.EnforcementMode != null && st.EnforcementMode.StartsWith("dry-run"), "enforcement in dry-run mode (" + st.EnforcementMode + ")");

                // several connections in a row (pipe instances must keep being created)
                bool multi = true;
                for (int i = 0; i < 5; i++)
                {
                    PipeClient x;
                    if (!PipeClient.TryConnect(2000, out x)) { multi = false; break; }
                    using (x) multi &= x.Call(Ops.Ping, null).Ok;
                }
                Check(multi, "5 further pipe connections served");

                bool elevated = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
                var rr = c.Call(Ops.RecoveryResetPin, new RecoveryBody { RecoveryCode = AppInfo.DefaultRecoveryCode, NewPin = "759301" });
                if (!elevated) Check(rr.Code == ErrorCodes.NotElevated, "recovery refused without UAC even with the right number (" + rr.Code + ")");
                else Check(rr.Ok, "recovery accepted for an elevated administrator with the right number");
                string pin = rr.Ok ? "759301" : "482913";

                Check(c.Call(Ops.Login, new LoginBody { Pin = "000000" }).Code == ErrorCodes.PinWrong, "wrong PIN refused");
                var login = c.CallOrThrow<LoginResult>(Ops.Login, new LoginBody { Pin = pin });
                c.Token = login.Token;
                Check(!string.IsNullOrEmpty(login.Token), "PIN login gives a session token");

                // event channel on its own connection
                var events = new List<Response>();
                PipeClient ev;
                PipeClient.TryConnect(2000, out ev);
                var cts = new CancellationTokenSource();
                var evThread = new Thread(() => { try { ev.ReadEvents(r => { lock (events) events.Add(r); }, cts.Token); } catch { } }) { IsBackground = true };
                evThread.Start();
                Thread.Sleep(500);

                string me = WindowsIdentity.GetCurrent().User.Value;
                var s = c.CallOrThrow<GuardSettings>(Ops.GetSettings, null);
                s.ProtectedUsers.Add(new ProtectedUser { Sid = me, Name = Environment.UserName });
                s.Websites.Enabled = true;
                s.Keywords.Enabled = true;
                var impact = c.CallOrThrow<ImpactReport>(Ops.PreviewImpact, s);
                Check(!impact.HasErrors && impact.MachineWideChanges.Count > 0, "impact preview lists machine-wide changes before saving");
                var save = c.Call(Ops.SaveSettings, new SaveBody { Settings = s, ExpectedRevision = s.Revision, AcknowledgeWarnings = true });
                var tx = save.BodyAs<TxResult>();
                Check(save.Ok && tx.ConfirmedRevision == s.Revision + 1, "save applied + verified, revision confirmed (" + (save.MessageAr ?? "") + ")");
                Check(tx.Features.Any(f => f.Feature.StartsWith("websites.") && f.State == "applied"), "per-feature verified state returned (" + string.Join(", ", tx.Features.Select(f => f.Feature + "=" + f.State)) + ")");
                var stale = c.Call(Ops.SaveSettings, new SaveBody { Settings = s, ExpectedRevision = s.Revision, AcknowledgeWarnings = true });
                Check(stale.Code == ErrorCodes.RevisionConflict, "second save with the old revision refused");

                var kw = c.CallOrThrow<KeywordWatchConfig>(Ops.GetKeywordWatchConfig, null);
                Check(kw.Enabled && kw.Entries.Count > 50 && kw.BlockedDomains.Count > 20, "keyword watcher config for the protected user (" + kw.Entries.Count + " hashed entries)");

                var pair = c.CallOrThrow<PairingState>(Ops.StartPairing, null);
                Check(PairingCode.IsWellFormed(pair.Code), "pairing code created");
                Thread.Sleep(800);
                lock (events) Check(events.Any(e => e.IsEvent && e.Code == "settings") && events.Any(e => e.IsEvent && e.Code == "pairing"), "events pushed to the subscriber (" + string.Join(",", events.Select(e => e.Code)) + ")");

                // pair over the real TLS server (bound to loopback in dry-run)
                var parent = ParentIdentity.Create("Simulation parent");
                var approver = new Thread(() =>
                {
                    for (int i = 0; i < 100; i++)
                    {
                        var ps = c.CallOrThrow<PairingState>(Ops.GetPairingState, null);
                        if (ps.PendingRequestId != null) { c.Call(Ops.DecidePairing, new DecideBody { RequestId = ps.PendingRequestId, Approve = true }); return; }
                        Thread.Sleep(100);
                    }
                }) { IsBackground = true };
                approver.Start();
                PairOutcome po;
                using (var nc = NetClient.Connect("127.0.0.1", port, null, 10000)) po = nc.Pair(parent, pair.Code, null, 20000);
                approver.Join(5000);
                Check(po != null && po.CertHash != null, "pairing over TLS approved on the device");
                using (var nc = NetClient.Connect("127.0.0.1", port, Convert.FromBase64String(po.CertHash), 10000))
                {
                    nc.Authenticate(parent);
                    var rs = nc.Call(Ops.GetStatus, null);
                    Check(rs.Ok && rs.BodyAs<StatusInfo>().WebsitesEnabled, "parent reads the device-confirmed status");
                    Check(nc.Call(Ops.Rescue, null).Code == ErrorCodes.NotAuthorized, "rescue cannot be triggered remotely");
                }
                var found = DiscoveryClient.Discover(1500, port + 1);
                Check(found.Any(d => d.Port == port), "LAN discovery answers (loopback in dry-run): " + found.Count);

                var pause = c.Call(Ops.PauseProtection, new PauseBody { Minutes = 5 });
                Check(pause.Ok && !c.CallOrThrow<StatusInfo>(Ops.GetStatus, null).ProtectionEnabled, "pause with PIN session");
                Check(c.Call(Ops.ResumeProtection, null).Ok && c.CallOrThrow<StatusInfo>(Ops.GetStatus, null).ProtectionEnabled, "resume");

                var logs = c.CallOrThrow<List<LogEntry>>(Ops.GetLogs, new LogsBody { Max = 500 });
                string all = string.Join("\n", logs.Select(l => l.ToDetailsText()));
                Check(!all.Contains(pin) && !all.Contains(pair.Code) && !all.Contains(login.Token), "log contains no PIN, pairing code or token");
                cts.Cancel();
                ev.Dispose();
                c.Dispose();
            }
            catch (Exception ex)
            {
                Check(false, "unexpected: " + ex.GetType().Name + ": " + ex.Message + "\n" + ex.StackTrace);
            }
            return Finish(report, proc, data);
        }

        static int Finish(string report, Process proc, string data)
        {
            try { if (!proc.HasExited) proc.Kill(); } catch { }
            string summary = "\n" + _pass + " passed, " + _fail + " failed (simulation: in-memory registry/hosts, no process closed)";
            Console.WriteLine(summary);
            Report.AppendLine(summary);
            if (report != null) File.WriteAllText(report, Report.ToString(), new UTF8Encoding(false));
            try { Thread.Sleep(300); Directory.Delete(data, true); } catch { }
            return _fail == 0 ? 0 : 1;
        }
    }
}

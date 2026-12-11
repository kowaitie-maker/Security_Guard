using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Threading;
using SecurityGuard.Common;
using SecurityGuard.Engine;

namespace SecurityGuard.Service
{
    /// <summary>
    /// Fail-open application enforcement: watches process starts (WMI Win32_ProcessStartTrace) plus a periodic sweep,
    /// and terminates processes of the protected users that match an explicit rule. When the service stops, nothing stays blocked.
    /// </summary>
    public class ProcessWatcher : IDisposable
    {
        readonly Func<AppMatcher> _matcher;
        readonly Func<HashSet<string>> _protectedSids;
        readonly Action<ProcessFacts, MatchDecision> _onBlocked;
        readonly bool _dryRun;
        ManagementEventWatcher _wmi;
        Timer _sweep;
        readonly Dictionary<long, bool> _checked = new Dictionary<long, bool>(); // key: pid ^ creation time
        readonly Dictionary<long, int> _killFailures = new Dictionary<long, int>();
        readonly object _sync = new object();
        volatile bool _stopped;

        public string Mode { get; private set; }

        public ProcessWatcher(Func<AppMatcher> matcher, Func<HashSet<string>> protectedSids, Action<ProcessFacts, MatchDecision> onBlocked, bool dryRun)
        {
            _matcher = matcher;
            _protectedSids = protectedSids;
            _onBlocked = onBlocked;
            _dryRun = dryRun;
            Mode = "off";
        }

        public void Start()
        {
            _stopped = false;
            try
            {
                _wmi = new ManagementEventWatcher(new ManagementScope(@"\\.\root\CIMV2"), new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace"));
                _wmi.EventArrived += (s, e) =>
                {
                    try
                    {
                        int pid = Convert.ToInt32(e.NewEvent.Properties["ProcessID"].Value);
                        ThreadPool.QueueUserWorkItem(_ => Check(pid, true));
                    }
                    catch { }
                };
                _wmi.Start();
                Mode = "wmi+sweep";
            }
            catch (Exception ex)
            {
                _wmi = null;
                Mode = "sweep";
                Log.Warn("ProcessWatcher", "wmi", "تعذّر الاشتراك في أحداث بدء العمليات؛ سيُستخدم المسح الدوري فقط.", ex);
            }
            if (_dryRun) Mode = "dry-run(" + Mode + ")";
            _sweep = new Timer(_ => Sweep(), null, 500, 2000);
        }

        public void RequestSweep() { ThreadPool.QueueUserWorkItem(_ => Sweep()); }

        /// <summary>Rules changed: re-evaluate every running process (a newly blocked app that is already open gets closed).</summary>
        public void RulesChanged()
        {
            lock (_sync) _checked.Clear();
            RequestSweep();
        }

        void Sweep()
        {
            if (_stopped) return;
            var m = _matcher();
            if (m == null || (m.RuleCount == 0 && !m.BlocksInstallers)) { lock (_sync) _checked.Clear(); return; }
            Process[] procs;
            try { procs = Process.GetProcesses(); }
            catch { return; }
            var alive = new HashSet<long>();
            foreach (var p in procs)
            {
                try
                {
                    if (p.Id <= 4) continue;
                    long key = Check(p.Id, false);
                    if (key != 0) alive.Add(key);
                }
                catch { }
                finally { p.Dispose(); }
            }
            lock (_sync)
            {
                foreach (var k in _checked.Keys.Where(k => !alive.Contains(k)).ToList()) _checked.Remove(k);
                foreach (var k in _killFailures.Keys.Where(k => !alive.Contains(k)).ToList()) _killFailures.Remove(k);
            }
        }

        /// <summary>Returns the cache key of the process (0 if unknown).</summary>
        long Check(int pid, bool fromEvent)
        {
            if (_stopped) return 0;
            var m = _matcher();
            if (m == null || (m.RuleCount == 0 && !m.BlocksInstallers)) return 0;
            string sid, pfn; long created;
            NativeMethods.GetProcessIdentity(pid, out sid, out pfn, out created);
            if (created == 0) return 0;
            long key = ((long)pid << 40) ^ created;
            lock (_sync)
            {
                if (_checked.ContainsKey(key)) return key;
                _checked[key] = true;
            }
            var sids = _protectedSids();
            if (sid == null || sids == null || !sids.Contains(sid)) return key;  // only the protected users' processes
            if (NativeMethods.IsWellKnownServiceSid(sid)) return key;

            var facts = BuildFacts(pid, sid, pfn);

            MatchDecision d;
            try { d = m.Evaluate(facts); }
            catch (Exception ex) { Log.Warn("ProcessWatcher", "match", "خطأ أثناء المطابقة؛ لم يُحظر شيء.", ex); return key; }
            if (!d.Block) return key;

            bool killed = false;
            if (!_dryRun)
            {
                try { killed = NativeMethods.Terminate(pid); }
                catch (Exception ex) { Log.Warn("ProcessWatcher", "terminate", "تعذّر إنهاء عملية محظورة", ex); }
            }
            if (!killed && !_dryRun)
            {
                // retry on the next sweeps, but give up after a few attempts (e.g. an elevated process we may not touch)
                lock (_sync)
                {
                    int n; _killFailures.TryGetValue(key, out n); _killFailures[key] = ++n;
                    if (n < 4) _checked.Remove(key);
                }
            }
            try { _onBlocked(facts, d); } catch { }
            Log.Info("Block", (_dryRun ? "[محاكاة] " : "") + (killed || _dryRun ? "أُغلق: " : "تعذّر الإغلاق: ") + (d.AppName ?? facts.ExeName),
                new Dictionary<string, object> { { "Kind", d.Kind }, { "Rule", d.RuleId }, { "Exe", facts.ExeName }, { "Session", facts.SessionId }, { "Event", fromEvent } });
            return key;
        }

        /// <summary>Collects what the matcher needs about a process (path, package, version resource, session).</summary>
        public static ProcessFacts BuildFacts(int pid, string sid, string pfn)
        {
            var facts = new ProcessFacts { ProcessId = pid, OwnerSid = sid, PackageFamilyName = pfn };
            facts.ImagePath = NativeMethods.GetProcessImagePath(pid);
            if (facts.ImagePath != null)
            {
                try { facts.ExeName = Path.GetFileName(facts.ImagePath); } catch { }
                try
                {
                    var vi = FileVersionInfo.GetVersionInfo(facts.ImagePath);
                    facts.CompanyName = vi.CompanyName;
                    facts.ProductName = vi.ProductName;
                    facts.FileDescription = vi.FileDescription;
                }
                catch { /* no version resource / file not readable: matching falls back to path/package only */ }
            }
            int session;
            if (NativeMethods.ProcessIdToSessionId(pid, out session)) facts.SessionId = session;
            return facts;
        }

        public void Dispose()
        {
            _stopped = true;
            try { if (_wmi != null) { _wmi.Stop(); _wmi.Dispose(); } } catch { }
            try { if (_sweep != null) _sweep.Dispose(); } catch { }
            Mode = "off";
        }
    }
}

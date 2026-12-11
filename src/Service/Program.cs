using System;
using System.IO;
using System.Linq;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using SecurityGuard.Common;
using SecurityGuard.Engine;

namespace SecurityGuard.Service
{
    /// <summary>
    /// SecurityGuard.Service.exe
    ///   (no args)            run as the Windows service (SCM)
    ///   --console            run in the foreground (administrator), real policies
    ///   --dry-run            simulation: in-memory registry and hosts, no process is closed, own data folder
    ///   --data-dir PATH      data folder override (dry-run / tests)
    ///   --port N             TCP port override (discovery = N+1)
    /// </summary>
    public static class Program
    {
        public static int Main(string[] args)
        {
            bool console = args.Contains("--console", StringComparer.OrdinalIgnoreCase);
            bool dryRun = args.Contains("--dry-run", StringComparer.OrdinalIgnoreCase);
            string dataDir = ArgValue(args, "--data-dir");
            int port = AppInfo.TcpPort;
            int p; if (int.TryParse(ArgValue(args, "--port"), out p) && p > 0 && p < 65535) port = p;

            if (dryRun && string.IsNullOrEmpty(dataDir)) dataDir = Path.Combine(Path.GetTempPath(), "SecurityGuard-DryRun");
            if (!string.IsNullOrEmpty(dataDir)) Paths.OverrideDataRoot(dataDir);

            var runtime = new GuardRuntime(dryRun, port);
            if (console || dryRun)
            {
                try { Console.OutputEncoding = Encoding.UTF8; } catch { }
                Console.WriteLine(AppInfo.FullName + " " + AppInfo.Version + (dryRun ? "  [محاكاة / DRY RUN — لا يُغلق أي برنامج ولا يُكتب في السجل الحقيقي]" : ""));
                Console.WriteLine("Data: " + Paths.DataRoot + "   Pipe: " + AppInfo.EffectivePipeName);
                try { runtime.Start(); }
                catch (Exception ex) { Console.WriteLine("Startup failed: " + Log.DescribeException(ex)); return 1; }
                int seconds;
                var stop = new ManualResetEvent(false);
                Console.CancelKeyPress += (s, e) => { e.Cancel = true; stop.Set(); };
                if (int.TryParse(ArgValue(args, "--run-seconds"), out seconds) && seconds > 0)
                {
                    Console.WriteLine("Running for " + seconds + " s (or Ctrl+C).");
                    stop.WaitOne(seconds * 1000);
                }
                else
                {
                    Console.WriteLine("Running. Press Enter (or Ctrl+C) to stop.");
                    if (Console.ReadLine() == null) stop.WaitOne();   // no console input (redirected): wait for Ctrl+C
                }
                runtime.Stop();
                return 0;
            }
            ServiceBase.Run(new GuardService(runtime));
            return 0;
        }

        static string ArgValue(string[] args, string name)
        {
            for (int i = 0; i < args.Length - 1; i++) if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase)) return args[i + 1];
            return null;
        }
    }

    public class GuardService : ServiceBase
    {
        readonly GuardRuntime _rt;
        public GuardService(GuardRuntime rt)
        {
            _rt = rt;
            ServiceName = AppInfo.ServiceName;
            CanStop = true;
            CanShutdown = true;
            CanHandleSessionChangeEvent = true;
            AutoLog = true;
        }

        protected override void OnStart(string[] args)
        {
            RequestAdditionalTime(60000);
            _rt.Start();
        }

        protected override void OnStop() { _rt.Stop(); }
        protected override void OnShutdown() { _rt.Stop(); }

        protected override void OnSessionChange(SessionChangeDescription d)
        {
            try
            {
                if (d.Reason == SessionChangeReason.SessionLogon || d.Reason == SessionChangeReason.SessionUnlock || d.Reason == SessionChangeReason.RemoteConnect || d.Reason == SessionChangeReason.ConsoleConnect)
                    _rt.SoonMaintenance();
                if (d.Reason == SessionChangeReason.SessionLogoff) _rt.SessionEnded(d.SessionId);
            }
            catch { }
        }
    }

    /// <summary>Wires the controller, engine, watchers and servers together.</summary>
    public class GuardRuntime
    {
        readonly bool _dryRun;
        readonly int _port;
        GuardController _ctl;
        ProcessWatcher _watcher;
        PipeServer _pipe;
        NetServer _net;
        TrayWatchdog _watchdog;
        Timer _maintenance, _watchdogTimer;
        readonly object _sync = new object();
        bool _started;

        public GuardRuntime(bool dryRun, int port) { _dryRun = dryRun; _port = port; }

        public void Start()
        {
            lock (_sync)
            {
                if (_started) return;
                Paths.EnsureDir(Paths.DataRoot);
                foreach (var d in new[] { Paths.ConfigDir, Paths.SecureDir, Paths.StateDir, Paths.LogDir }) Paths.EnsureDir(d);
                Log.Init(Paths.LogDir, _dryRun ? "service-dryrun" : "service");
                if (!_dryRun)
                {
                    try
                    {
                        FolderAcl.Restrict(Paths.SecureDir, false);
                        FolderAcl.Restrict(Paths.ConfigDir, false);
                        FolderAcl.Restrict(Paths.StateDir, true);
                        FolderAcl.Restrict(Paths.LogDir, true);
                    }
                    catch (Exception ex) { Log.Warn("Startup", "acl", "تعذّر ضبط صلاحيات مجلد البيانات.", ex); }
                }
                Log.Info("Startup", "بدء خدمة حارس الأمن " + AppInfo.Version + (_dryRun ? " (محاكاة)" : "") + ".");

                IRegistry reg;
                IHostsFile hosts;
                if (_dryRun)
                {
                    var mem = new MemoryRegistry();
                    try
                    {
                        using (var hku = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.Users, Microsoft.Win32.RegistryView.Registry64))
                            foreach (var n in hku.GetSubKeyNames()) if (n.StartsWith("S-1-5-21-") && !n.EndsWith("_Classes")) mem.LoadedSids.Add(n);
                    }
                    catch { }
                    reg = mem;
                    hosts = new MemoryHostsFile { Content = "127.0.0.1 localhost\r\n" };
                }
                else
                {
                    reg = new WinRegistry();
                    hosts = new FileHostsFile(Paths.HostsFile);
                }

                var enforcer = new AppEnforcerState();
                var engine = new PolicyEngine(reg, hosts, new FileEngineStateStore(Paths.JournalFile, Paths.LedgerFile, Paths.LedgerTextFile), enforcer);
                // Chrome/Edge reload policy when Windows signals a policy refresh; without this they pick up changes only on
                // their own timer (minutes) or after a restart. Asynchronous: returns immediately.
                if (!_dryRun) engine.PoliciesChanged = () => { if (!NativeMethods.RefreshPolicyEx(true, 1 /* RP_FORCE: always signal the change */)) Log.Warn("PolicyEngine", "refresh", "تعذّر طلب تحديث السياسات من Windows (الرمز " + System.Runtime.InteropServices.Marshal.GetLastWin32Error() + "). أعد تشغيل المتصفح لتطبيق التغييرات.", null); };
                var host = new ServiceHost(_dryRun);
                var auth = new AuthStore(Paths.AuthFile, null, PinHasher.DefaultIterations);
                _ctl = new GuardController(reg, engine, enforcer, new SettingsStore(Paths.SettingsFile, Paths.LkgFile), auth,
                                           new PairedDeviceStore(Paths.PairingsFile), host, null, Paths.InstallDir,
                                           Paths.SafeModeFile, Paths.RescueFlagFile);

                DeviceIdentity identity = null;
                try
                {
                    identity = DeviceIdentity.LoadOrCreate(Paths.DeviceCertFile, Paths.DeviceFile);
                    _ctl.Device = identity.Info;
                    _ctl.DeviceFingerprint = identity.Fingerprint;
                }
                catch (Exception ex) { Log.Error("Startup", "identity", ErrorCodes.Internal, "تعذّر إنشاء هوية الجهاز؛ الربط مع جهاز ولي الأمر غير متاح الآن (الحماية المحلية تعمل).", ex); }

                _watcher = new ProcessWatcher(() => _ctl.CurrentMatcher, () => _ctl.ProtectedSids, _ctl.ReportAppBlocked, _dryRun);
                host.Watcher = _watcher;
                enforcer.Changed += () => { var w = _watcher; if (w != null) w.RulesChanged(); };

                // Pipe first: recovery and rescue must be reachable even if applying settings is slow or fails.
                _pipe = new PipeServer(_ctl, AppInfo.EffectivePipeName);
                _pipe.Start();

                try { _ctl.Start(); }
                catch (Exception ex) { Log.Error("Startup", "controller", ErrorCodes.Internal, "تعذّر تحميل الإعدادات أو تطبيقها عند البدء؛ لن يُحظر أي تطبيق.", ex); }
                _watcher.Start();

                if (identity != null)
                {
                    try
                    {
                        _net = new NetServer(_ctl, identity, _port, _port == AppInfo.TcpPort ? AppInfo.DiscoveryPort : _port + 1,
                                             _dryRun ? System.Net.IPAddress.Loopback : System.Net.IPAddress.Any);
                        _net.Start();
                    }
                    catch (Exception ex) { Log.Warn("Startup", "net", "تعذّر تشغيل خادم الشبكة المحلية (قد يكون المنفذ مستخدمًا). الحماية المحلية تعمل.", ex); _net = null; }
                }

                _maintenance = new Timer(_ => { try { _ctl.Maintenance(); } catch { } }, null, 30000, 30000);
                if (!_dryRun)
                {
                    _watchdog = new TrayWatchdog(_ctl, Path.Combine(AppInfo.ExeDirectory, AppInfo.AppExe));
                    _watchdogTimer = new Timer(_ => { try { _watchdog.Tick(); } catch { } }, null, 15000, 20000);
                }
                _started = true;
                Log.Info("Startup", "الخدمة جاهزة. وضع حظر التطبيقات: " + _watcher.Mode + ".");
            }
        }

        public void SoonMaintenance()
        {
            var t = _maintenance;
            if (t != null) t.Change(5000, 30000);
        }

        public void SessionEnded(int sessionId)
        {
            var c = _ctl;
            if (c != null) c.SessionEnded(sessionId);
        }

        public void Stop()
        {
            lock (_sync)
            {
                if (!_started) return;
                _started = false;
                try { if (_maintenance != null) _maintenance.Dispose(); } catch { }
                try { if (_watchdogTimer != null) _watchdogTimer.Dispose(); } catch { }
                try { if (_watcher != null) _watcher.Dispose(); } catch { }   // app blocking stops immediately (fail open)
                try { if (_net != null) _net.Dispose(); } catch { }
                try { if (_pipe != null) _pipe.Dispose(); } catch { }
                Log.Info("Shutdown", "توقفت خدمة حارس الأمن. حظر التطبيقات متوقف الآن؛ سياسات المتصفح تبقى حتى إزالتها أو إعادة تشغيل الخدمة.");
            }
        }
    }
}

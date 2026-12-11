using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using SecurityGuard.Common;

// Own assembly identity on purpose: this exe is also used as the "app to block" and must not look like a Security Guard component.
[assembly: TargetFramework(".NETFramework,Version=v4.8", FrameworkDisplayName = ".NET Framework 4.8")]
[assembly: AssemblyCompany("SG VM Test")]
[assembly: AssemblyProduct("SG VM Test Target")]
[assembly: AssemblyVersion("1.0.0.0")]

namespace SecurityGuard.VmTests
{
    /// <summary>
    /// REAL integration test: installs, upgrades, repairs, recovers, rescues and uninstalls Security Guard on THIS machine.
    /// Runs only inside a disposable environment: Windows Sandbox (user WDAGUtilityAccount) or a throw-away VM where
    /// SG_DISPOSABLE_VM=1 is set, and only with the explicit flag --this-is-a-disposable-vm. Never run it on a real PC.
    ///
    ///   SecurityGuard.VmTests.exe --this-is-a-disposable-vm --dist C:\path\dist [--old C:\path\SecurityGuard-Setup-0.9.0.exe] [--report file]
    /// </summary>
    public static class VmIntegrationTests
    {
        const string ConfirmFlag = "--this-is-a-disposable-vm";
        const string Work = @"C:\SG-VM-Test";
        const string Pin1 = "482913";
        const string Pin2 = "602418";
        // copied from Installer.cs (private constants there)
        const string FwTcp = "Security Guard - pairing (TCP 47820, local network)";
        const string FwUdp = "Security Guard - discovery (UDP 47821, local network)";
        const string ForeignUser = "foreign-user.example";
        const string ForeignMachine = "foreign-machine.example";
        const string ForeignFirefox = "*://*.foreign-firefox.example/*";
        const string ForeignHosts = "127.0.0.1 foreign-hosts.example # VM test line, not owned by Security Guard";
        const string ChromeUserList = @"Software\Policies\Google\Chrome\URLBlocklist";
        const string FirefoxBlock = @"Software\Policies\Mozilla\Firefox\WebsiteFilter\Block";
        static readonly string HostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");

        static int _pass, _fail, _skip;
        static readonly StringBuilder Report = new StringBuilder();

        static void Check(bool ok, string what)
        {
            string line = (ok ? "PASS  " : "FAIL  ") + what;
            if (ok) _pass++; else _fail++;
            Console.WriteLine(line);
            Report.AppendLine(line);
        }

        static void Skip(string what)
        {
            _skip++;
            string line = "SKIP  " + what;
            Console.WriteLine(line);
            Report.AppendLine(line);
        }

        static void Section(string title)
        {
            Console.WriteLine();
            Console.WriteLine("== " + title);
            Report.AppendLine();
            Report.AppendLine("== " + title);
        }

        public static int Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            // helper modes (the same exe is the "app" that gets blocked and the non-elevated recovery probe)
            if (args.Length >= 2 && args[0] == "--sleep") { Thread.Sleep(int.Parse(args[1]) * 1000); return 0; }
            if (args.Length >= 2 && args[0] == "--probe-recovery") return ProbeRecovery(args[1]);

            var a = args.ToList();
            if (!a.Contains(ConfirmFlag))
            {
                Console.WriteLine("This test INSTALLS and UNINSTALLS Security Guard and changes browser policies and the hosts file.");
                Console.WriteLine("Run it only in Windows Sandbox or a disposable VM, with " + ConfirmFlag + ".");
                return 3;
            }
            bool sandbox = Environment.UserName.Equals("WDAGUtilityAccount", StringComparison.OrdinalIgnoreCase);
            bool vm = Environment.GetEnvironmentVariable("SG_DISPOSABLE_VM") == "1";
            if (!sandbox && !vm)
            {
                Console.WriteLine("Refused: this is not Windows Sandbox. Inside a disposable VM set SG_DISPOSABLE_VM=1 first.");
                return 3;
            }
            if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
            {
                Console.WriteLine("Refused: run from an elevated (administrator) prompt.");
                return 3;
            }
            if (ServiceExists())
            {
                Console.WriteLine("Refused: Security Guard is already installed here. The test needs a clean machine.");
                return 4;
            }
            string dist = Arg(a, "--dist");
            string old = Arg(a, "--old");
            string report = Arg(a, "--report") ?? Path.Combine(Work, "vm-test-report.txt");
            if (dist == null || !File.Exists(Path.Combine(dist, "SecurityGuard-Setup.exe")))
            {
                Console.WriteLine("--dist must point to the folder that contains SecurityGuard-Setup.exe");
                return 2;
            }

            Report.AppendLine("Security Guard VM integration test " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            Report.AppendLine("Machine: " + Environment.MachineName + "  user: " + Environment.UserName + "  OS: " + Environment.OSVersion + (sandbox ? "  (Windows Sandbox)" : "  (VM)"));
            try { Run(dist, old); }
            catch (Exception ex) { Check(false, "unexpected: " + ex.GetType().Name + ": " + ex.Message + "\n" + ex.StackTrace); }
            finally { try { CleanupForeign(); } catch { } }

            string summary = "\n" + _pass + " passed, " + _fail + " failed, " + _skip + " skipped (REAL install on a disposable machine)";
            Console.WriteLine(summary);
            Report.AppendLine(summary);
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(report)));
            File.WriteAllText(report, Report.ToString(), new UTF8Encoding(false));
            Console.WriteLine("Report: " + report);
            return _fail == 0 ? 0 : 1;
        }

        static void Run(string distIn, string old)
        {
            Directory.CreateDirectory(Work);
            string dist = Path.Combine(Work, "dist");
            CopyDir(distIn, dist);
            string setup = Path.Combine(dist, "SecurityGuard-Setup.exe");
            string me = WindowsIdentity.GetCurrent().User.Value;

            // ------------------------------------------------------------------ foreign policies that must survive everything
            Section("foreign (not ours) policies seeded before install");
            SeedForeign();
            Check(ListValues(Registry.CurrentUser, ChromeUserList).Contains(ForeignUser) && ListValues(Hklm(), FirefoxBlock).Contains(ForeignFirefox) && File.ReadAllText(HostsPath).Contains(ForeignHosts), "foreign Chrome/Firefox/hosts entries present");

            // ------------------------------------------------------------------ install (old version first when given)
            bool upgradeTest = old != null && File.Exists(old);
            Section(upgradeTest ? "install the OLD version 0.9.0" : "install");
            int code = RunProc(upgradeTest ? old : setup, "/quiet", 300000);
            Check(code == 0, "setup /quiet exit code 0 (got " + code + ")");
            StatusInfo st = WaitReady(90000);
            Check(st != null && st.Ready, "service running and ready");
            if (st == null) return;
            Check(st.ServiceVersion == (upgradeTest ? "0.9.0" : AppInfo.Version), "service version " + st.ServiceVersion);
            CheckInstalledArtifacts(upgradeTest ? "0.9.0" : AppInfo.Version);
            Check(!st.PinConfigured, "no PIN yet after a quiet install");

            // ------------------------------------------------------------------ PIN + settings
            Section("admin PIN and settings");
            using (var c = Connect())
            {
                Check(c.Call(Ops.InitialSetPin, new PinChangeBody { NewPin = Pin1 }).Ok, "initial PIN set by an elevated administrator");
                Check(!c.Call(Ops.InitialSetPin, new PinChangeBody { NewPin = Pin2 }).Ok, "second 'initial PIN' refused (PIN already set)");
                Check(c.Call(Ops.Login, new LoginBody { Pin = "000000" }).Code == ErrorCodes.PinWrong, "wrong PIN refused");
                c.Token = c.CallOrThrow<LoginResult>(Ops.Login, new LoginBody { Pin = Pin1 }).Token;

                var s = c.CallOrThrow<GuardSettings>(Ops.GetSettings, null);
                Check(!s.Websites.Enabled && !s.Apps.Enabled && s.Websites.Sites.Count >= 17, "defaults: everything off, site list present");
                s.ProtectedUsers.Add(new ProtectedUser { Sid = me, Name = Environment.UserName });
                s.Websites.Enabled = true;
                s.Websites.HostsLayer = true;
                s.Apps.Enabled = true;
                PrepareTestApps();
                s.Apps.Rules.Add(AppRuleFactory.FromExecutable(AppA, FileVersionInfo.GetVersionInfo(AppA), DateTime.UtcNow));
                var save = c.Call(Ops.SaveSettings, new SaveBody { Settings = s, ExpectedRevision = s.Revision, AcknowledgeWarnings = true });
                var tx = save.BodyAs<TxResult>();
                Check(save.Ok && tx != null && tx.Success, "save applied and verified (" + (save.MessageAr ?? save.Code) + ")");
                if (tx != null) Report.AppendLine("      features: " + string.Join(", ", tx.Features.Select(f => f.Feature + "=" + f.State)));
            }
            CheckPoliciesApplied(true, "after save");
            CheckAppBlocking(true, "after save");
            long revision;
            using (var c = Login(Pin1)) revision = c.CallOrThrow<GuardSettings>(Ops.GetSettings, null).Revision;

            // ------------------------------------------------------------------ upgrade / repair keeps everything
            Section(upgradeTest ? "upgrade 0.9.0 -> " + AppInfo.Version : "re-run the same setup (repair)");
            code = RunProc(setup, "/quiet", 300000);
            Check(code == 0, "setup /quiet over the existing install: exit code 0 (got " + code + ")");
            st = WaitReady(90000);
            Check(st != null && st.ServiceVersion == AppInfo.Version, "service now version " + (st == null ? "?" : st.ServiceVersion));
            CheckInstalledArtifacts(AppInfo.Version);
            CheckSettingsKept(Pin1, revision, me, "after " + (upgradeTest ? "upgrade" : "repair"));
            CheckPoliciesApplied(true, "after " + (upgradeTest ? "upgrade" : "repair"));
            CheckAppBlocking(true, "after " + (upgradeTest ? "upgrade" : "repair"));

            // ------------------------------------------------------------------ setup from a UNC path
            Section("setup started from a network (UNC) path");
            string unc = @"\\localhost\" + Work.Replace(":", "$").TrimEnd('\\') + @"\dist\SecurityGuard-Setup.exe";
            bool uncOk = false;
            try { uncOk = File.Exists(unc); } catch { }
            if (!uncOk) Skip("UNC path " + unc + " not reachable here (admin share / Server service off) - test it manually");
            else
            {
                code = RunProc(unc, "/quiet", 300000);
                Check(code == 0, "setup /quiet from " + unc + ": exit code 0 (got " + code + ")");
                st = WaitReady(90000);
                CheckSettingsKept(Pin1, revision, me, "after setup from UNC path");
            }

            // ------------------------------------------------------------------ recovery
            Section("recovery (123987 + administrator)");
            string probe = Path.Combine(Work, "probe.exe");
            string probeOut = Path.Combine(Work, "probe-result.txt");
            File.Copy(Assembly.GetEntryAssembly().Location, probe, true);
            if (File.Exists(probeOut)) File.Delete(probeOut);
            RunProc("runas.exe", "/trustlevel:0x20000 \"" + probe + " --probe-recovery " + probeOut + "\"", 20000);
            bool probeDone = WaitFor(() => File.Exists(probeOut) && new FileInfo(probeOut).Length > 0, 20000);
            if (!probeDone) Skip("non-elevated recovery probe did not run (runas /trustlevel unavailable) - test with a standard user manually");
            else
            {
                string pr = File.ReadAllText(probeOut).Trim();
                using (var c0 = Connect())
                    Check(!pr.StartsWith("OK") && c0.Call(Ops.Login, new LoginBody { Pin = Pin1 }).Ok, "recovery refused without elevation even with 123987 (" + pr + "), PIN unchanged");
            }
            using (var c = Connect())
            {
                Check(!c.Call(Ops.RecoveryResetPin, new RecoveryBody { RecoveryCode = "111111", NewPin = Pin2 }).Ok, "wrong recovery number refused");
                var rr = c.Call(Ops.RecoveryResetPin, new RecoveryBody { RecoveryCode = AppInfo.DefaultRecoveryCode, NewPin = Pin2 });
                Check(rr.Ok, "elevated administrator + 123987 sets a new PIN (" + (rr.MessageAr ?? rr.Code) + ")");
                Check(c.Call(Ops.Login, new LoginBody { Pin = Pin1 }).Code == ErrorCodes.PinWrong, "old PIN no longer works");
            }
            CheckSettingsKept(Pin2, revision, me, "after recovery (no settings deleted)");
            st = Status();
            Check(st != null && st.Ready && st.ProtectionEnabled, "service still running after recovery (no restart, no reboot)");

            // ------------------------------------------------------------------ rescue without .NET (cmd)
            Section("rescue with SecurityGuard-Rescue.cmd");
            string dir = InstallDir();
            code = RunProc("cmd.exe", "/c \"\"" + Path.Combine(dir, AppInfo.RescueCmd) + "\"\"", 120000);
            Check(code == 0, "rescue cmd exit code 0 (got " + code + ")");
            CheckPoliciesApplied(false, "after rescue");
            Check(ServiceState() != ServiceControllerStatus.Running, "service stopped by the rescue (fail-open)");
            StartService();
            st = WaitReady(90000);
            Check(st != null && st.RescueActive, "after restart the service stays in rescue mode");
            Thread.Sleep(5000);
            CheckPoliciesApplied(false, "rescue mode survives a service restart");
            CheckAppBlocking(false, "rescue mode");
            using (var c = Login(Pin2))
            {
                var r = c.Call(Ops.RetryAfterSafeMode, null);
                Check(r.Ok, "administrator re-enables protection (" + (r.MessageAr ?? r.Code) + ")");
            }
            CheckPoliciesApplied(true, "after re-enabling");

            // ------------------------------------------------------------------ uninstall
            Section("uninstall");
            string uninstaller = Path.Combine(dir, AppInfo.SetupExe);
            code = RunProc(uninstaller, "/uninstall /quiet /recovery-code 000000", 300000);
            Check(code != 0 && ServiceExists(), "uninstall with a wrong recovery number refused, nothing removed (exit " + code + ")");
            code = RunProc(uninstaller, "/uninstall /quiet /recovery-code " + AppInfo.DefaultRecoveryCode, 300000);
            Check(code == 0, "uninstall (administrator + recovery number) exit code 0 (got " + code + ")");
            Check(WaitFor(() => !ServiceExists(), 30000), "service removed");
            Check(WaitFor(() => !Directory.Exists(dir), 30000), "install folder removed (" + dir + ")");
            using (var k = Hklm().OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run")) Check(k == null || k.GetValue(AppInfo.RunValueName) == null, "auto-start (Run) entry removed");
            using (var k = Hklm().OpenSubKey(AppInfo.UninstallKey)) Check(k == null, "Apps & Features entry removed");
            Check(!Directory.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), AppInfo.NameAr)), "Start-menu folder removed");
            Check(!FirewallRuleExists(FwTcp) && !FirewallRuleExists(FwUdp), "firewall rules removed");
            CheckPoliciesApplied(false, "after uninstall");
            Check(!Directory.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"SecurityGuard\secure")), "settings/PIN data removed (quiet uninstall deletes data)");
        }

        // ====================================================================== checks

        static void CheckInstalledArtifacts(string version)
        {
            string dir = InstallDir();
            Check(dir != null && Directory.Exists(dir), "install folder registered: " + dir);
            if (dir == null) return;
            using (var k = Hklm().OpenSubKey(AppInfo.RegistryRoot)) Check(k != null && (string)k.GetValue("Version") == version, "registered version " + version);
            var files = new[] { AppInfo.AppExe, "SecurityGuard.Service.exe", AppInfo.ParentExe, AppInfo.RecoveryExe, AppInfo.RescueExe, AppInfo.RescueCmd, AppInfo.SetupExe };
            var missing = files.Where(f => !File.Exists(Path.Combine(dir, f))).ToList();
            Check(missing.Count == 0, "all program files present" + (missing.Count > 0 ? " (missing: " + string.Join(", ", missing) + ")" : ""));
            Check(File.Exists(Path.Combine(dir, @"docs\guide-ar.html")), "Arabic guide installed");
            using (var sc = new ServiceController(AppInfo.ServiceName)) Check(sc.StartType == ServiceStartMode.Automatic, "service start type automatic");
            using (var k = Hklm().OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"))
            {
                string v = k == null ? null : k.GetValue(AppInfo.RunValueName) as string;
                Check(v != null && v.Contains("--tray"), "tray auto-start entry: " + v);
            }
            using (var k = Hklm().OpenSubKey(AppInfo.UninstallKey))
                Check(k != null && k.GetValue("UninstallString") != null && k.GetValue("DisplayName") != null, "Apps & Features entry with uninstall command");
            string menu = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), AppInfo.NameAr);
            int links = Directory.Exists(menu) ? Directory.GetFiles(menu, "*.lnk").Length : 0;
            Check(links >= 6, "Start-menu shortcuts: " + links);
            Check(FirewallRuleExists(FwTcp) && FirewallRuleExists(FwUdp), "firewall rules (local subnet only) present");
        }

        static void CheckSettingsKept(string pin, long revision, string sid, string when)
        {
            using (var c = Login(pin))
            {
                if (c == null) { Check(false, "PIN still works " + when); return; }
                var s = c.CallOrThrow<GuardSettings>(Ops.GetSettings, null);
                Check(s.Revision == revision && s.Websites.Enabled && s.Apps.Enabled && s.Apps.Rules.Count == 1 && s.ProtectedUsers.Any(u => u.Sid == sid),
                    "PIN and settings kept " + when + " (revision " + s.Revision + ")");
            }
        }

        static void CheckPoliciesApplied(bool expectOurs, string when)
        {
            var user = ListValues(Registry.CurrentUser, ChromeUserList);
            var ff = ListValues(Hklm(), FirefoxBlock);
            string hosts = File.ReadAllText(HostsPath);
            bool ours = user.Contains("facebook.com") && ff.Contains("*://*.facebook.com/*");
            bool none = !user.Contains("facebook.com") && !ff.Contains("*://*.facebook.com/*");
            Check(expectOurs ? ours : none, (expectOurs ? "website policies present " : "our website policies removed ") + when);
            bool hostsOurs = hosts.IndexOf("SecurityGuard BEGIN", StringComparison.OrdinalIgnoreCase) >= 0;
            if (expectOurs && !hostsOurs) Check(false, "hosts section present " + when + " (if this fails only here, check whether Microsoft Defender reverted the hosts file)");
            else Check(expectOurs == hostsOurs, "hosts section " + (expectOurs ? "present " : "absent ") + when);
            Check(user.Contains(ForeignUser) && ListValues(Hklm(), @"Software\Policies\Google\Chrome\URLBlocklist").Contains(ForeignMachine) && ff.Contains(ForeignFirefox) && hosts.Contains(ForeignHosts),
                "foreign policies and hosts line untouched " + when);
        }

        static string AppA { get { return Path.Combine(Work, @"apps\a\sg-blockme.exe"); } }
        static string AppMoved { get { return Path.Combine(Work, @"apps\moved\sg-blockme.exe"); } }
        static string AppOther { get { return Path.Combine(Work, @"apps\a\sg-allowed.exe"); } }

        static void PrepareTestApps()
        {
            string self = Assembly.GetEntryAssembly().Location;
            foreach (var p in new[] { AppA, AppMoved, AppOther })
            {
                Directory.CreateDirectory(Path.GetDirectoryName(p));
                File.Copy(self, p, true);
            }
        }

        static void CheckAppBlocking(bool expectBlocked, string when)
        {
            var a = StartSleeper(AppA);
            var moved = StartSleeper(AppMoved);
            var other = StartSleeper(AppOther);
            bool aGone = WaitFor(() => a.HasExited, 15000);
            bool movedGone = WaitFor(() => moved.HasExited, 5000);
            Thread.Sleep(2000);
            bool otherAlive = !other.HasExited;
            if (expectBlocked)
            {
                Check(aGone, "selected app closed " + when);
                Check(movedGone, "same app copied to another folder (same name/publisher/product) also closed " + when);
                Check(otherAlive, "another exe in the same folder NOT blocked " + when);
            }
            else Check(!aGone && !movedGone && otherAlive, "nothing blocked " + when);
            foreach (var p in new[] { a, moved, other }) { try { if (!p.HasExited) p.Kill(); } catch { } }
        }

        static Process StartSleeper(string exe)
        {
            return Process.Start(new ProcessStartInfo(exe, "--sleep 120") { UseShellExecute = false, CreateNoWindow = true });
        }

        static int ProbeRecovery(string outFile)
        {
            string result;
            try
            {
                PipeClient c;
                if (!PipeClient.TryConnect(5000, out c)) result = "NOCONNECT";
                else using (c)
                {
                    var r = c.Call(Ops.RecoveryResetPin, new RecoveryBody { RecoveryCode = AppInfo.DefaultRecoveryCode, NewPin = "715342" });
                    result = (r.Ok ? "OK" : "REFUSED ") + r.Code;
                }
            }
            catch (Exception ex) { result = "ERROR " + ex.GetType().Name; }
            File.WriteAllText(outFile, result);
            return 0;
        }

        // ====================================================================== foreign seed

        static void SeedForeign()
        {
            AddListValue(Registry.CurrentUser, ChromeUserList, ForeignUser);
            AddListValue(Hklm(), @"Software\Policies\Google\Chrome\URLBlocklist", ForeignMachine);
            AddListValue(Hklm(), FirefoxBlock, ForeignFirefox);
            if (!File.ReadAllText(HostsPath).Contains(ForeignHosts)) File.AppendAllText(HostsPath, Environment.NewLine + ForeignHosts + Environment.NewLine);
        }

        static void CleanupForeign()
        {
            RemoveListValue(Registry.CurrentUser, ChromeUserList, ForeignUser);
            RemoveListValue(Hklm(), @"Software\Policies\Google\Chrome\URLBlocklist", ForeignMachine);
            RemoveListValue(Hklm(), FirefoxBlock, ForeignFirefox);
            var lines = File.ReadAllLines(HostsPath).Where(l => l.Trim() != ForeignHosts).ToArray();
            File.WriteAllLines(HostsPath, lines);
        }

        static void AddListValue(RegistryKey root, string path, string data)
        {
            using (var k = root.CreateSubKey(path))
            {
                if (k.GetValueNames().Any(n => (k.GetValue(n) as string) == data)) return;
                int i = 1;
                while (k.GetValue(i.ToString()) != null) i++;
                k.SetValue(i.ToString(), data, RegistryValueKind.String);
            }
        }

        static void RemoveListValue(RegistryKey root, string path, string data)
        {
            using (var k = root.OpenSubKey(path, true))
            {
                if (k == null) return;
                foreach (var n in k.GetValueNames()) if ((k.GetValue(n) as string) == data) k.DeleteValue(n, false);
            }
        }

        static List<string> ListValues(RegistryKey root, string path)
        {
            using (var k = root.OpenSubKey(path))
                return k == null ? new List<string>() : k.GetValueNames().Select(n => k.GetValue(n) as string).Where(v => v != null).ToList();
        }

        // ====================================================================== helpers

        static RegistryKey Hklm() { return RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64); }

        static string InstallDir()
        {
            using (var k = Hklm().OpenSubKey(AppInfo.RegistryRoot)) return k == null ? null : k.GetValue("InstallDir") as string;
        }

        static bool ServiceExists() { return ServiceController.GetServices().Any(s => s.ServiceName.Equals(AppInfo.ServiceName, StringComparison.OrdinalIgnoreCase)); }

        static ServiceControllerStatus ServiceState()
        {
            try { using (var sc = new ServiceController(AppInfo.ServiceName)) return sc.Status; }
            catch { return ServiceControllerStatus.Stopped; }
        }

        static void StartService()
        {
            using (var sc = new ServiceController(AppInfo.ServiceName))
            {
                if (sc.Status != ServiceControllerStatus.Running) sc.Start();
                sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(60));
            }
        }

        static bool FirewallRuleExists(string name) { return RunProc("netsh.exe", "advfirewall firewall show rule name=\"" + name + "\"", 30000) == 0; }

        static PipeClient Connect()
        {
            PipeClient c = null;
            for (int i = 0; i < 120 && c == null; i++) { PipeClient.TryConnect(500, out c); if (c == null) Thread.Sleep(500); }
            if (c == null) throw new InvalidOperationException("service pipe not reachable");
            return c;
        }

        static PipeClient Login(string pin)
        {
            var c = Connect();
            var r = c.Call(Ops.Login, new LoginBody { Pin = pin });
            if (!r.Ok) { c.Dispose(); return null; }
            c.Token = r.BodyAs<LoginResult>().Token;
            return c;
        }

        static StatusInfo Status()
        {
            try { using (var c = Connect()) return c.CallOrThrow<StatusInfo>(Ops.GetStatus, null); }
            catch { return null; }
        }

        static StatusInfo WaitReady(int ms)
        {
            var sw = Stopwatch.StartNew();
            StatusInfo st = null;
            while (sw.ElapsedMilliseconds < ms)
            {
                PipeClient c;
                if (PipeClient.TryConnect(1000, out c))
                    using (c)
                    {
                        try { st = c.CallOrThrow<StatusInfo>(Ops.GetStatus, null); if (st.Ready) return st; } catch { }
                    }
                Thread.Sleep(1000);
            }
            return st;
        }

        static bool WaitFor(Func<bool> cond, int ms)
        {
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < ms) { try { if (cond()) return true; } catch { } Thread.Sleep(250); }
            try { return cond(); } catch { return false; }
        }

        static int RunProc(string exe, string args, int timeoutMs)
        {
            var p = Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true });
            if (!p.WaitForExit(timeoutMs)) { try { p.Kill(); } catch { } return -1; }
            return p.ExitCode;
        }

        static void CopyDir(string from, string to)
        {
            Directory.CreateDirectory(to);
            foreach (var f in Directory.GetFiles(from)) File.Copy(f, Path.Combine(to, Path.GetFileName(f)), true);
            foreach (var d in Directory.GetDirectories(from)) CopyDir(d, Path.Combine(to, Path.GetFileName(d)));
        }

        static string Arg(List<string> a, string name)
        {
            int i = a.FindIndex(x => x.Equals(name, StringComparison.OrdinalIgnoreCase));
            return i >= 0 && i + 1 < a.Count ? a[i + 1] : null;
        }
    }
}

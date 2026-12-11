using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using SecurityGuard.Common;
using SecurityGuard.Engine;
using SecurityGuard.Tools;

namespace SecurityGuard.Setup
{
    public class InstalledInfo
    {
        public bool Installed;
        public string Version;
        public string Dir;
        public bool ServiceExists;
    }

    /// <summary>Thrown with an Arabic message for the user; the setup log has the technical details.</summary>
    public class SetupException : Exception
    {
        public string Stage { get; private set; }
        public SetupException(string stage, string messageAr, Exception inner) : base(messageAr, inner) { Stage = stage; }
    }

    /// <summary>
    /// Install / upgrade / uninstall. Everything it creates is listed here and removed by Uninstall — nothing else is touched.
    ///   files:     %ProgramFiles%\SecurityGuard
    ///   service:   SecurityGuardSvc (automatic, restarts on failure)
    ///   firewall:  two inbound rules, local subnet only (pairing TCP 47820, discovery UDP 47821)
    ///   registry:  HKLM\SOFTWARE\SecurityGuard, the Run value "SecurityGuard", the Uninstall entry
    ///   shortcuts: Start menu folder «حارس الأمن», optional public desktop shortcut
    ///   data:      %ProgramData%\SecurityGuard (kept on upgrade; removed on uninstall if chosen)
    /// </summary>
    public static class Installer
    {
        public const string PayloadResource = "SecurityGuard.payload.zip";
        const string FwTcp = "Security Guard - pairing (TCP 47820, local network)";
        const string FwUdp = "Security Guard - discovery (UDP 47821, local network)";
        const string RunKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        static readonly string[] RequiredFiles = { AppInfo.ServiceExe, AppInfo.AppExe, AppInfo.ParentExe, AppInfo.RecoveryExe, AppInfo.RescueExe, AppInfo.RescueCmd };
        static readonly string[] UiProcessNames = { "SecurityGuard", "SecurityGuard-Parent", "SecurityGuard-Recovery", "SecurityGuard-Rescue" };

        public static string DefaultDir { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SecurityGuard"); } }
        static string StartMenuDir { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), AppInfo.NameAr); } }
        static string DesktopLink { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), AppInfo.NameAr + ".lnk"); } }

        static RegistryKey Hklm { get { return RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64); } }

        public static InstalledInfo Detect()
        {
            var i = new InstalledInfo();
            try
            {
                using (var k = Hklm.OpenSubKey(AppInfo.RegistryRoot))
                {
                    if (k != null)
                    {
                        i.Dir = k.GetValue("InstallDir") as string;
                        i.Version = k.GetValue("Version") as string;
                        i.Installed = !string.IsNullOrEmpty(i.Dir);
                    }
                }
            }
            catch { }
            using (var s = ServiceControl.Find()) i.ServiceExists = s != null;
            if (!i.Installed && i.ServiceExists) i.Installed = true;
            return i;
        }

        public static int CompareVersions(string a, string b)
        {
            Version va, vb;
            if (!System.Version.TryParse(a ?? "0.0", out va)) va = new Version(0, 0);
            if (!System.Version.TryParse(b ?? "0.0", out vb)) vb = new Version(0, 0);
            return va.CompareTo(vb);
        }

        // =================================================================== install / upgrade

        public static void Install(bool desktopShortcut, Action<string> step)
        {
            var before = Detect();
            string dir = string.IsNullOrEmpty(before.Dir) ? DefaultDir : before.Dir;
            bool upgrade = before.Installed;
            Log.Info("Setup", (upgrade ? "ترقية/إصلاح من الإصدار " + (before.Version ?? "?") : "تثبيت جديد") + " إلى " + AppInfo.Version + " في " + dir);

            step("تجهيز ملفات البرنامج...");
            string stage = ExtractPayload();
            string backup = null;
            bool filesReplaced = false;
            try
            {
                foreach (var f in RequiredFiles)
                    if (!File.Exists(Path.Combine(stage, f))) throw new SetupException("payload", "ملف التثبيت ناقص (" + f + "). أعد تنزيل SecurityGuard-Setup.exe.", null);

                if (before.ServiceExists)
                {
                    step("إيقاف خدمة الحماية مؤقتًا (الإعدادات محفوظة)...");
                    string d;
                    if (!ServiceControl.Stop(30000, out d)) throw new SetupException("service-stop", "تعذّر إيقاف الخدمة الحالية لتحديث الملفات.", new Exception(d));
                }
                step("إغلاق نوافذ حارس الأمن المفتوحة...");
                CloseUiProcesses(dir);

                if (Directory.Exists(dir) && Directory.EnumerateFiles(dir).Any())
                {
                    step("حفظ نسخة احتياطية من الإصدار الحالي...");
                    backup = dir.TrimEnd('\\') + ".previous";
                    if (Directory.Exists(backup)) Directory.Delete(backup, true);
                    CopyDir(dir, backup);
                }

                step("نسخ الملفات إلى " + dir + "...");
                Directory.CreateDirectory(dir);
                filesReplaced = true;
                CopyDir(stage, dir);
                string self = Assembly.GetEntryAssembly().Location;
                string uninstaller = Path.Combine(dir, AppInfo.SetupExe);
                if (!string.Equals(Path.GetFullPath(self), Path.GetFullPath(uninstaller), StringComparison.OrdinalIgnoreCase))
                    Retry(() => File.Copy(self, uninstaller, true), "copy-setup");

                step("تسجيل خدمة الحماية (تبدأ تلقائيًا مع Windows)...");
                RegisterService(dir, before.ServiceExists);

                step("قواعد جدار الحماية للشبكة المحلية فقط (للربط مع تطبيق ولي الأمر)...");
                AddFirewallRules(dir);

                step("تسجيل البرنامج في Windows (التشغيل عند الدخول وقائمة إزالة البرامج)...");
                WriteRegistry(dir);

                step("إنشاء الاختصارات...");
                try { CreateShortcuts(dir, desktopShortcut); }
                catch (Exception ex) { Log.Warn("Setup", "shortcuts", "تعذّر إنشاء بعض الاختصارات (غير مؤثر على الحماية).", ex); }

                step("تشغيل خدمة الحماية والتحقق منها...");
                string sd;
                if (!ServiceControl.Start(60000, out sd)) throw new SetupException("service-start", "تعذّر تشغيل خدمة الحماية بعد التثبيت.", new Exception(sd));
                if (!WaitForServiceReady(60000)) throw new SetupException("service-ready", "الخدمة بدأت لكنها لم تستجب خلال دقيقة.", null);

                if (backup != null) { try { Directory.Delete(backup, true); } catch { } }
                Log.Info("Setup", "اكتمل " + (upgrade ? "التحديث" : "التثبيت") + " بنجاح (الإصدار " + AppInfo.Version + ").");
            }
            catch (Exception ex)
            {
                Log.Error("Setup", "install", ErrorCodes.SetupFailed, "فشل التثبيت؛ جارٍ التراجع.", ex);
                step("حدث خطأ — جارٍ التراجع عن التغييرات...");
                try { Undo(dir, before, backup, filesReplaced); }
                catch (Exception uex) { Log.Error("Setup", "undo", ErrorCodes.SetupFailed, "تعذّر التراجع الكامل.", uex); }
                if (ex is SetupException) throw;
                throw new SetupException("install", "فشل التثبيت: " + ex.Message, ex);
            }
            finally
            {
                try { Directory.Delete(stage, true); } catch { }
            }
        }

        /// <summary>Upgrade failed: put the previous files back and start the previous service. Fresh install failed: remove what was created.</summary>
        static void Undo(string dir, InstalledInfo before, string backup, bool filesReplaced)
        {
            string d;
            ServiceControl.Stop(20000, out d);
            if (before.Installed)
            {
                if (backup != null && Directory.Exists(backup) && filesReplaced)
                {
                    CopyDir(backup, dir);
                    Log.Info("Setup", "أُعيدت ملفات الإصدار السابق.");
                }
                if (before.ServiceExists) ServiceControl.Start(30000, out d);
                return;
            }
            Sc("delete " + AppInfo.ServiceName, true);
            RemoveFirewallRules();
            RemoveRegistry();
            RemoveShortcuts();
            if (filesReplaced) TryDeleteDir(dir);
        }

        static string ExtractPayload()
        {
            string stage = Path.Combine(Path.GetTempPath(), "SecurityGuard-stage-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(stage);
            using (var s = Assembly.GetEntryAssembly().GetManifestResourceStream(PayloadResource))
            {
                if (s == null) throw new SetupException("payload", "هذا الملف لا يحتوي على حزمة البرنامج. استخدم SecurityGuard-Setup.exe الناتج عن build.cmd.", null);
                using (var zip = new ZipArchive(s, ZipArchiveMode.Read))
                {
                    foreach (var e in zip.Entries)
                    {
                        string target = Path.GetFullPath(Path.Combine(stage, e.FullName));
                        if (!target.StartsWith(stage + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) continue; // no path traversal
                        if (string.IsNullOrEmpty(e.Name)) { Directory.CreateDirectory(target); continue; }
                        Directory.CreateDirectory(Path.GetDirectoryName(target));
                        e.ExtractToFile(target, true);
                    }
                }
            }
            return stage;
        }

        static void CopyDir(string from, string to)
        {
            Directory.CreateDirectory(to);
            foreach (var f in Directory.GetFiles(from, "*", SearchOption.AllDirectories))
            {
                string rel = f.Substring(from.TrimEnd('\\').Length + 1);
                string dest = Path.Combine(to, rel);
                Directory.CreateDirectory(Path.GetDirectoryName(dest));
                string src = f;
                Retry(() => File.Copy(src, dest, true), "copy " + rel);
            }
        }

        static void Retry(Action a, string what)
        {
            for (int i = 0; ; i++)
            {
                try { a(); return; }
                catch (IOException) { if (i >= 5) throw; Thread.Sleep(800); }
                catch (UnauthorizedAccessException) { if (i >= 5) throw; Thread.Sleep(800); }
            }
        }

        static void CloseUiProcesses(string dir)
        {
            int me = Process.GetCurrentProcess().Id;
            foreach (var name in UiProcessNames)
            {
                foreach (var p in Process.GetProcessesByName(name))
                {
                    try
                    {
                        if (p.Id == me) continue;
                        p.Kill();
                        p.WaitForExit(5000);
                        Log.Info("Setup", "أُغلقت نافذة " + name + " (الجلسة " + p.SessionId + ") لتحديث ملفاتها.");
                    }
                    catch (Exception ex) { Log.Warn("Setup", "close-ui", "تعذّر إغلاق " + name, ex); }
                    finally { p.Dispose(); }
                }
            }
        }

        // ------------------------------------------------------------------- service

        static void RegisterService(string dir, bool exists)
        {
            string bin = "\"\\\"" + Path.Combine(dir, AppInfo.ServiceExe) + "\\\"\"";
            if (!exists)
                Sc("create " + AppInfo.ServiceName + " binPath= " + bin + " start= auto DisplayName= \"" + AppInfo.ServiceDisplayName + "\"", false);
            else
                Sc("config " + AppInfo.ServiceName + " binPath= " + bin + " start= auto DisplayName= \"" + AppInfo.ServiceDisplayName + "\"", false);
            Sc("description " + AppInfo.ServiceName + " \"" + AppInfo.ServiceDescription + "\"", true);
            // restart after a crash (5 s, 10 s, 60 s), counter reset after one day
            Sc("failure " + AppInfo.ServiceName + " reset= 86400 actions= restart/5000/restart/10000/restart/60000", true);
            Sc("failureflag " + AppInfo.ServiceName + " 1", true);
        }

        static void Sc(string args, bool tolerate)
        {
            int code; string output;
            Run("sc.exe", args, out code, out output);
            if (code != 0 && !tolerate) throw new SetupException("sc", "تعذّر تسجيل خدمة الحماية (sc رمز " + code + ").", new Exception(output));
        }

        static void Run(string exe, string args, out int code, out string output)
        {
            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, exe), args)
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = Encoding.GetEncoding(System.Globalization.CultureInfo.CurrentCulture.TextInfo.OEMCodePage)
            };
            using (var p = Process.Start(psi))
            {
                string o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
                p.WaitForExit(60000);
                code = p.HasExited ? p.ExitCode : -1;
                output = o.Trim();
            }
            Log.Info("Setup", exe + " " + args + " => " + code);
        }

        static bool WaitForServiceReady(int timeoutMs)
        {
            var until = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            while (DateTime.UtcNow < until)
            {
                PipeClient c;
                if (PipeClient.TryConnect(2000, out c))
                {
                    using (c)
                    {
                        try
                        {
                            var r = c.Call(Ops.GetStatus, null);
                            if (r.Ok && r.BodyAs<StatusInfo>().Ready) return true;
                        }
                        catch { }
                    }
                }
                Thread.Sleep(1000);
            }
            return false;
        }

        public static StatusInfo ServiceStatus()
        {
            PipeClient c;
            if (!PipeClient.TryConnect(3000, out c)) return null;
            using (c) { try { var r = c.Call(Ops.GetStatus, null); return r.Ok ? r.BodyAs<StatusInfo>() : null; } catch { return null; } }
        }

        // ------------------------------------------------------------------- firewall / registry / shortcuts

        static void AddFirewallRules(string dir)
        {
            RemoveFirewallRules();
            string prog = Path.Combine(dir, AppInfo.ServiceExe);
            int c1, c2; string o;
            Run("netsh.exe", "advfirewall firewall add rule name=\"" + FwTcp + "\" dir=in action=allow protocol=TCP localport=" + AppInfo.TcpPort + " remoteip=localsubnet program=\"" + prog + "\" profile=any enable=yes", out c1, out o);
            Run("netsh.exe", "advfirewall firewall add rule name=\"" + FwUdp + "\" dir=in action=allow protocol=UDP localport=" + AppInfo.DiscoveryPort + " remoteip=localsubnet program=\"" + prog + "\" profile=any enable=yes", out c2, out o);
            if (c1 != 0 || c2 != 0) Log.Warn("Setup", "firewall", "تعذّر إضافة قواعد جدار الحماية؛ الربط من جهاز آخر قد لا يعمل حتى تُضاف يدويًا.", null);
        }

        static void RemoveFirewallRules()
        {
            int c; string o;
            Run("netsh.exe", "advfirewall firewall delete rule name=\"" + FwTcp + "\"", out c, out o);
            Run("netsh.exe", "advfirewall firewall delete rule name=\"" + FwUdp + "\"", out c, out o);
        }

        static void WriteRegistry(string dir)
        {
            using (var k = Hklm.CreateSubKey(AppInfo.RegistryRoot))
            {
                k.SetValue("InstallDir", dir);
                k.SetValue("Version", AppInfo.Version);
                k.SetValue("InstalledUtc", DateTime.UtcNow.ToString("o"));
            }
            using (var k = Hklm.CreateSubKey(RunKey))
                k.SetValue(AppInfo.RunValueName, "\"" + Path.Combine(dir, AppInfo.AppExe) + "\" --tray");
            using (var k = Hklm.CreateSubKey(AppInfo.UninstallKey))
            {
                string setup = Path.Combine(dir, AppInfo.SetupExe);
                k.SetValue("DisplayName", AppInfo.FullName);
                k.SetValue("DisplayVersion", AppInfo.Version);
                k.SetValue("Publisher", AppInfo.Publisher);
                k.SetValue("DisplayIcon", Path.Combine(dir, AppInfo.AppExe) + ",0");
                k.SetValue("InstallLocation", dir);
                k.SetValue("UninstallString", "\"" + setup + "\" /uninstall");
                k.SetValue("NoModify", 1, RegistryValueKind.DWord);
                k.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                long kb = 0;
                try { kb = Directory.GetFiles(dir, "*", SearchOption.AllDirectories).Sum(f => new FileInfo(f).Length) / 1024; } catch { }
                k.SetValue("EstimatedSize", (int)kb, RegistryValueKind.DWord);
            }
        }

        static void RemoveRegistry()
        {
            try { using (var k = Hklm.OpenSubKey(RunKey, true)) if (k != null) k.DeleteValue(AppInfo.RunValueName, false); } catch (Exception ex) { Log.Warn("Setup", "run", "Run value", ex); }
            try { Hklm.DeleteSubKeyTree(AppInfo.UninstallKey, false); } catch (Exception ex) { Log.Warn("Setup", "uninstall-key", "Uninstall key", ex); }
            try { Hklm.DeleteSubKeyTree(AppInfo.RegistryRoot, false); } catch (Exception ex) { Log.Warn("Setup", "root-key", "Root key", ex); }
        }

        static void CreateShortcuts(string dir, bool desktop)
        {
            Directory.CreateDirectory(StartMenuDir);
            Link(Path.Combine(StartMenuDir, AppInfo.NameAr + ".lnk"), Path.Combine(dir, AppInfo.AppExe), "", "لوحة إدارة حارس الأمن", false);
            Link(Path.Combine(StartMenuDir, "تطبيق ولي الأمر.lnk"), Path.Combine(dir, AppInfo.ParentExe), "", "إدارة الأجهزة المحمية المرتبطة على الشبكة المحلية", false);
            Link(Path.Combine(StartMenuDir, "استعادة الوصول (نسيت الرمز).lnk"), Path.Combine(dir, AppInfo.RecoveryExe), "", "تعيين رمز جديد بموافقة المسؤول + رقم الاستعادة", false);
            Link(Path.Combine(StartMenuDir, "أداة الإنقاذ (إزالة كل القيود).lnk"), Path.Combine(dir, AppInfo.RescueExe), "", "إزالة كل قيود حارس الأمن فورًا (موافقة المسؤول)", false);
            Link(Path.Combine(StartMenuDir, "أداة الإنقاذ بدون .NET.lnk"), Path.Combine(dir, AppInfo.RescueCmd), "", "إنقاذ طارئ يعمل حتى إذا تعطل .NET (موافقة المسؤول)", true);
            string guide = Path.Combine(dir, @"docs\guide-ar.html");
            if (File.Exists(guide)) Link(Path.Combine(StartMenuDir, "دليل الاستخدام.lnk"), guide, "", "دليل حارس الأمن", false);
            if (desktop) Link(DesktopLink, Path.Combine(dir, AppInfo.AppExe), "", "لوحة إدارة حارس الأمن", false);
        }

        static void Link(string lnk, string target, string args, string description, bool runAsAdmin)
        {
            var t = Type.GetTypeFromProgID("WScript.Shell");
            object shell = Activator.CreateInstance(t);
            try
            {
                object sc = t.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { lnk });
                var st = sc.GetType();
                st.InvokeMember("TargetPath", BindingFlags.SetProperty, null, sc, new object[] { target });
                st.InvokeMember("Arguments", BindingFlags.SetProperty, null, sc, new object[] { args });
                st.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, sc, new object[] { Path.GetDirectoryName(target) });
                st.InvokeMember("Description", BindingFlags.SetProperty, null, sc, new object[] { description });
                if (target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    st.InvokeMember("IconLocation", BindingFlags.SetProperty, null, sc, new object[] { target + ",0" });
                st.InvokeMember("Save", BindingFlags.InvokeMethod, null, sc, null);
                Marshal.FinalReleaseComObject(sc);
            }
            finally { Marshal.FinalReleaseComObject(shell); }
            if (runAsAdmin)
            {
                // ShellLink header flag SLDF_RUNAS_USER (byte 0x15, bit 0x20): "Run as administrator" on the shortcut.
                var bytes = File.ReadAllBytes(lnk);
                if (bytes.Length > 0x15) { bytes[0x15] |= 0x20; File.WriteAllBytes(lnk, bytes); }
            }
        }

        static void RemoveShortcuts()
        {
            TryDeleteDir(StartMenuDir);
            try { if (File.Exists(DesktopLink)) File.Delete(DesktopLink); } catch { }
        }

        static void TryDeleteDir(string dir)
        {
            if (!Directory.Exists(dir)) return;
            try { Directory.Delete(dir, true); return; }
            catch (Exception ex) { Log.Warn("Setup", "delete", "تعذّر حذف بعض الملفات الآن؛ ستُحذف بعد إعادة التشغيل: " + dir, ex); }
            foreach (var f in Directory.GetFiles(dir, "*", SearchOption.AllDirectories))
            {
                try { File.Delete(f); } catch { MoveFileEx(f, null, 4 /* MOVEFILE_DELAY_UNTIL_REBOOT */); }
            }
            MoveFileEx(dir, null, 4);
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool MoveFileEx(string existing, string newName, int flags);

        // =================================================================== uninstall

        public class UninstallResult
        {
            public bool Success;
            public List<string> Notes = new List<string>();
            public List<string> Remaining = new List<string>();
        }

        /// <summary>
        /// 1) proves ownership (admin PIN, or the recovery number — this process is already elevated through UAC),
        /// 2) removes every policy we own (through the service, or directly), 3) removes the program.
        /// </summary>
        public static UninstallResult Uninstall(bool useRecoveryNumber, string secret, bool deleteData, Action<string> step)
        {
            var res = new UninstallResult();
            var info = Detect();
            string dir = string.IsNullOrEmpty(info.Dir) ? DefaultDir : info.Dir;

            step("التحقق من الصلاحية...");
            PolicyEngine.RemovalReport removal = null;
            bool removedViaService = false;
            var st = ServiceStatus();
            if (st != null && !useRecoveryNumber)
            {
                PipeClient c;
                if (PipeClient.TryConnect(3000, out c))
                {
                    using (c)
                    {
                        step("إزالة كل قيود البرنامج عبر الخدمة...");
                        var r = c.Call(Ops.UninstallCleanup, new LoginBody { Pin = secret });
                        if (!r.Ok)
                        {
                            string msg = r.MessageAr ?? ArabicMessages.For(r.Code);
                            if (r.Code == ErrorCodes.PinThrottled && r.RetryAfterSeconds > 0) msg += " (انتظر " + r.RetryAfterSeconds + " ثانية)";
                            throw new SetupException("auth", msg, null);
                        }
                        var body = r.BodyAs<RescueResult>();
                        res.Remaining.AddRange(body.Remaining ?? new List<string>());
                        removedViaService = true;
                    }
                }
                if (removedViaService && res.Remaining.Count > 0)
                {
                    // e.g. users who are signed out: the service cannot reach their settings, the direct path loads their profile.
                    step("إزالة إعدادات المستخدمين غير المسجّلين...");
                    string d0;
                    ServiceControl.Stop(30000, out d0);
                    removal = OfflineRemoval.Run("uninstall", false, res.Notes);
                    res.Remaining.Clear();
                    res.Remaining.AddRange(removal.Remaining);
                    res.Remaining.AddRange(removal.Skipped);
                }
            }
            if (!removedViaService)
            {
                VerifyOffline(useRecoveryNumber, secret);
                step("إيقاف خدمة الحماية...");
                string d;
                ServiceControl.Stop(30000, out d);
                step("إزالة كل قيود البرنامج مباشرة...");
                removal = OfflineRemoval.Run("uninstall", false, res.Notes);
                res.Remaining.AddRange(removal.Remaining);
                res.Remaining.AddRange(removal.Skipped);
            }

            step("إيقاف وحذف خدمة الحماية...");
            string sd;
            ServiceControl.Stop(30000, out sd);
            Sc("delete " + AppInfo.ServiceName, true);
            step("إغلاق نوافذ البرنامج...");
            CloseUiProcesses(dir);
            step("إزالة قواعد جدار الحماية والاختصارات وإدخالات التسجيل...");
            RemoveFirewallRules();
            RemoveShortcuts();
            RemoveRegistry();
            if (res.Remaining.Count > 0)
            {
                try { File.Copy(Path.Combine(dir, AppInfo.RescueCmd), Path.Combine(Paths.DataRoot, AppInfo.RescueCmd), true); } catch { }
            }
            step("حذف ملفات البرنامج...");
            TryDeleteDir(dir);
            TryDeleteDir(dir.TrimEnd('\\') + ".previous");

            if (res.Remaining.Count > 0)
            {
                // Something could not be removed now (e.g. a user profile that could not be loaded): keep the ledger and the
                // no-.NET rescue script so it can still be cleaned later. Never delete the only record of what we own.
                res.Notes.Add("بقيت " + res.Remaining.Count + " قيمة لم تُزل الآن؛ احتُفظ بسجل الملكية وبأداة الإنقاذ في " + Paths.DataRoot + " لإزالتها لاحقًا.");
                try { File.WriteAllText(Path.Combine(Paths.DataRoot, "README-rescue.txt"), "Run SecurityGuard-Rescue.cmd as administrator to remove the remaining Security Guard policies.\r\n", Encoding.UTF8); } catch { }
            }
            else if (deleteData)
            {
                step("حذف الإعدادات والسجلات...");
                Log.Info("Setup", "اكتملت الإزالة؛ حذف بيانات البرنامج.");
                // keep logging somewhere that is not being deleted
                try { Log.Init(Paths.UserLogDir("SecurityGuard"), "setup"); } catch { }
                TryDeleteDir(Paths.DataRoot);
            }
            res.Success = res.Remaining.Count == 0;
            if (!deleteData || res.Remaining.Count > 0) Log.Info("Setup", "اكتملت إزالة البرنامج" + (res.Success ? "." : " مع عناصر متبقية."));
            return res;
        }

        static void VerifyOffline(bool useRecoveryNumber, string secret)
        {
            if (!File.Exists(Paths.AuthFile)) { Log.Warn("Setup", "auth", "لا يوجد رمز إدارة مضبوط؛ الإزالة بموافقة المسؤول فقط.", null); return; }
            var auth = new AuthStore(Paths.AuthFile, null, PinHasher.DefaultIterations);
            if (!auth.PinConfigured) return;
            var chk = useRecoveryNumber ? auth.VerifyRecoveryCode(secret) : auth.VerifyPin(secret);
            if (!chk.Ok)
            {
                string msg = chk.MessageAr ?? ArabicMessages.For(chk.Code);
                if (chk.RetryAfterSeconds > 0) msg += " (انتظر " + chk.RetryAfterSeconds + " ثانية)";
                throw new SetupException("auth", msg, null);
            }
        }
    }
}

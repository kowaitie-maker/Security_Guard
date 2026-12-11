using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Windows.Forms;
using SecurityGuard.Common;
using SecurityGuard.UI;

namespace SecurityGuard.Setup
{
    /// <summary>
    /// SecurityGuard-Setup.exe  [/uninstall] [/quiet] [/recovery-code NNNNNN] [/no-desktop]
    /// The manifest is asInvoker so the file can start from anywhere (also a network share, \\server\share):
    /// it copies itself to a local temporary folder when needed and asks for administrator approval (UAC) once.
    /// Exit codes: 0 ok, 1 failed, 1223 UAC cancelled (nothing changed), 2 bad arguments.
    /// </summary>
    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            var a = args.Select(x => x.Trim()).ToList();
            bool uninstall = Has(a, "/uninstall");
            bool quiet = Has(a, "/quiet");
            bool elevatedRelaunch = Has(a, "/elevated");
            string self = Assembly.GetEntryAssembly().Location;

            UiApp.Init("setup", true);
            Log.Info("Setup", "بدء " + (uninstall ? "الإزالة" : "التثبيت") + " (الإصدار " + AppInfo.Version + ") من " + (IsNetworkPath(self) ? "مسار شبكة" : "مسار محلي") + (Elevation.IsElevated() ? " — بصلاحيات المسؤول" : ""));

            bool network = IsNetworkPath(self);
            bool insideInstallDir = uninstall && IsUnder(self, Installer.Detect().Dir ?? Installer.DefaultDir);
            if (!Elevation.IsElevated() || network || insideInstallDir)
            {
                if (elevatedRelaunch && !Elevation.IsElevated())
                {
                    Fail(quiet, "لم تُمنح صلاحيات المسؤول. لم يتغير شيء على الجهاز.", ErrorCodes.NotElevated);
                    return 1;
                }
                string runFrom = self;
                if (network || insideInstallDir)
                {
                    // Elevated processes may not see mapped drives / share credentials, and the uninstaller must not run from the folder it deletes.
                    try { runFrom = CopyToLocalTemp(self); }
                    catch (Exception ex) { Fail(quiet, "تعذّر نسخ ملف الإعداد إلى مجلد مؤقت محلي: " + ex.Message, ErrorCodes.SetupFailed); return 1; }
                }
                string pass = string.Join(" ", args.Select(Quote)) + " /elevated" + (runFrom != self ? " /cleanup-self" : "");
                if (Elevation.IsElevated())
                {
                    var p = Process.Start(new ProcessStartInfo(runFrom, pass) { UseShellExecute = false });
                    p.WaitForExit();
                    return p.ExitCode;
                }
                int code;
                if (!Elevation.RunElevated(runFrom, pass, true, out code))
                {
                    Log.Info("Setup", "أُلغيت موافقة المسؤول (UAC). لم يتغير شيء.");
                    if (!quiet) Kit.Info(null, "أُلغيت موافقة المسؤول (UAC).\nلم يتغير أي شيء على الجهاز. يمكنك تشغيل الإعداد مرة أخرى في أي وقت.");
                    if (runFrom != self) ScheduleDelete(runFrom);
                    return 1223;
                }
                return code;
            }

            int result;
            try
            {
                if (uninstall) result = quiet ? QuietUninstall(a) : UninstallForm.RunUi();
                else result = quiet ? QuietInstall(!Has(a, "/no-desktop")) : InstallForm.RunUi();
            }
            catch (Exception ex)
            {
                Log.Error("Setup", "main", ErrorCodes.SetupFailed, "خطأ غير متوقع في الإعداد.", ex);
                if (!quiet) ErrorDialog.ShowException(null, ex, () => Log.ReadRecent(Log.FilePath, 400, "INFO"));
                result = 1;
            }
            if (Has(a, "/cleanup-self")) ScheduleDelete(self);
            return result;
        }

        static int QuietInstall(bool desktop)
        {
            try
            {
                Installer.Install(desktop, s => Log.Info("Setup", s));
                return 0;
            }
            catch (SetupException ex) { Log.Error("Setup", ex.Stage, ErrorCodes.SetupFailed, ex.Message, ex.InnerException); return 1; }
        }

        static int QuietUninstall(System.Collections.Generic.List<string> a)
        {
            int i = a.FindIndex(x => x.Equals("/recovery-code", StringComparison.OrdinalIgnoreCase));
            string code = i >= 0 && i + 1 < a.Count ? a[i + 1] : null;
            try
            {
                var r = Installer.Uninstall(true, code, true, s => Log.Info("Setup", s));
                return r.Success ? 0 : 3;
            }
            catch (SetupException ex) { Log.Error("Setup", ex.Stage, ErrorCodes.SetupFailed, ex.Message, ex.InnerException); return 1; }
        }

        static bool Has(System.Collections.Generic.List<string> a, string flag) { return a.Any(x => x.Equals(flag, StringComparison.OrdinalIgnoreCase)); }

        static string Quote(string s) { return s.Contains(" ") ? "\"" + s + "\"" : s; }

        static void Fail(bool quiet, string msg, string code)
        {
            Log.Error("Setup", "elevation", code, msg, null);
            if (!quiet) ErrorDialog.Show(null, msg, code, "elevation", null, () => Log.ReadRecent(Log.FilePath, 400, "INFO"));
        }

        static bool IsNetworkPath(string path)
        {
            try
            {
                if (path.StartsWith(@"\\")) return true;
                var root = Path.GetPathRoot(path);
                return new DriveInfo(root).DriveType == DriveType.Network;
            }
            catch { return true; }
        }

        static bool IsUnder(string file, string dir)
        {
            if (string.IsNullOrEmpty(dir)) return false;
            try
            {
                string f = Path.GetFullPath(file), d = Path.GetFullPath(dir).TrimEnd('\\') + "\\";
                return f.StartsWith(d, StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        static string CopyToLocalTemp(string self)
        {
            string dir = Path.Combine(Path.GetTempPath(), "SecurityGuard-Setup-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Directory.CreateDirectory(dir);
            string dest = Path.Combine(dir, AppInfo.SetupExe);
            File.Copy(self, dest, true);
            Log.Info("Setup", "نُسخ ملف الإعداد إلى مجلد مؤقت محلي قبل طلب صلاحيات المسؤول.");
            return dest;
        }

        /// <summary>The temporary copy cannot delete itself while running; a hidden cmd removes it a few seconds after exit.</summary>
        static void ScheduleDelete(string file)
        {
            try
            {
                string dir = Path.GetDirectoryName(file);
                string cmd = "/c ping -n 4 127.0.0.1 >nul & del /f /q \"" + file + "\" & rmdir \"" + dir + "\"";
                Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), cmd) { CreateNoWindow = true, UseShellExecute = false, WindowStyle = ProcessWindowStyle.Hidden });
            }
            catch { }
        }
    }
}

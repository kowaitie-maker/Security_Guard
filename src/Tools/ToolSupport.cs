using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using Microsoft.Win32;
using SecurityGuard.Common;

namespace SecurityGuard.Tools
{
    public static class ServiceControl
    {
        public static ServiceController Find()
        {
            try { return ServiceController.GetServices().FirstOrDefault(s => string.Equals(s.ServiceName, AppInfo.ServiceName, StringComparison.OrdinalIgnoreCase)); }
            catch { return null; }
        }

        public static string StateAr()
        {
            using (var s = Find())
            {
                if (s == null) return "غير مثبتة";
                switch (s.Status)
                {
                    case ServiceControllerStatus.Running: return "تعمل";
                    case ServiceControllerStatus.Stopped: return "متوقفة";
                    case ServiceControllerStatus.StartPending: return "قيد التشغيل";
                    case ServiceControllerStatus.StopPending: return "قيد الإيقاف";
                    default: return s.Status.ToString();
                }
            }
        }

        /// <summary>Stops the service; if it does not stop in time, ends its process (elevated administrator).</summary>
        public static bool Stop(int timeoutMs, out string detail)
        {
            detail = null;
            using (var s = Find())
            {
                if (s == null) { detail = "service not installed"; return true; }
                try
                {
                    s.Refresh();
                    if (s.Status != ServiceControllerStatus.Stopped)
                    {
                        if (s.Status != ServiceControllerStatus.StopPending) s.Stop();
                        s.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromMilliseconds(timeoutMs));
                    }
                    return true;
                }
                catch (Exception ex) { detail = ex.Message; }
            }
            // not responding: end the process
            foreach (var p in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(AppInfo.ServiceExe)))
            {
                try { p.Kill(); p.WaitForExit(5000); detail += " | process ended"; }
                catch (Exception ex) { detail += " | kill failed: " + ex.Message; }
                finally { p.Dispose(); }
            }
            return Process.GetProcessesByName(Path.GetFileNameWithoutExtension(AppInfo.ServiceExe)).Length == 0;
        }

        public static bool Start(int timeoutMs, out string detail)
        {
            detail = null;
            using (var s = Find())
            {
                if (s == null) { detail = "service not installed"; return false; }
                try
                {
                    s.Refresh();
                    if (s.Status == ServiceControllerStatus.Running) return true;
                    s.Start();
                    s.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromMilliseconds(timeoutMs));
                    return true;
                }
                catch (Exception ex) { detail = ex.Message; return false; }
            }
        }
    }

    /// <summary>Direct removal of everything we own, including policies in the hives of users who are signed out.</summary>
    public static class OfflineRemoval
    {
        public static SecurityGuard.Engine.PolicyEngine.RemovalReport Run(string by, bool writeRescueFlag, List<string> notes)
        {
            var mounts = new List<HiveMount>();
            try
            {
                foreach (var sid in HiveMount.SidsInLedger(Paths.LedgerTextFile))
                {
                    string problem;
                    var m = HiveMount.TryMount(sid, out problem);
                    if (m.Mounted) mounts.Add(m);
                    else if (problem != null && notes != null) notes.Add("المستخدم " + sid + ": " + problem);
                }
                return SecurityGuard.Engine.OfflineTools.RemoveEverythingOwned(by, writeRescueFlag);
            }
            finally
            {
                foreach (var m in mounts) m.Dispose();
            }
        }
    }

    /// <summary>
    /// Mounts the registry hive of a user who is not signed in under HKEY_USERS\&lt;SID&gt; (the same path the ledger uses),
    /// so the rescue tool can also remove that user's browser policies. Unmounted right after.
    /// </summary>
    public sealed class HiveMount : IDisposable
    {
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegLoadKey(IntPtr hKey, string subKey, string file);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegUnLoadKey(IntPtr hKey, string subKey);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LookupPrivilegeValue(string system, string name, out long luid);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TokenPrivileges state, int len, IntPtr prev, IntPtr retLen);
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [StructLayout(LayoutKind.Sequential, Pack = 4)] struct TokenPrivileges { public int Count; public long Luid; public int Attributes; }
        static readonly IntPtr HKEY_USERS = new IntPtr(unchecked((int)0x80000003));

        readonly string _sid;
        public bool Mounted { get; private set; }

        HiveMount(string sid) { _sid = sid; }

        public static HiveMount TryMount(string sid, out string problem)
        {
            problem = null;
            var m = new HiveMount(sid);
            try
            {
                using (var hku = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64))
                using (var k = hku.OpenSubKey(sid)) if (k != null) return m;   // already loaded (user signed in)
                string profile;
                using (var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var pk = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + sid))
                    profile = pk == null ? null : pk.GetValue("ProfileImagePath") as string;
                if (string.IsNullOrEmpty(profile)) { problem = "no profile"; return m; }
                string dat = Path.Combine(Environment.ExpandEnvironmentVariables(profile), "NTUSER.DAT");
                if (!File.Exists(dat)) { problem = "no NTUSER.DAT"; return m; }
                Enable("SeRestorePrivilege"); Enable("SeBackupPrivilege");
                int rc = RegLoadKey(HKEY_USERS, sid, dat);
                if (rc != 0) { problem = new Win32Exception(rc).Message; return m; }
                m.Mounted = true;
            }
            catch (Exception ex) { problem = ex.Message; }
            return m;
        }

        static void Enable(string name)
        {
            IntPtr tok;
            if (!OpenProcessToken(GetCurrentProcess(), 0x0020 | 0x0008, out tok)) return;
            try
            {
                long luid;
                if (!LookupPrivilegeValue(null, name, out luid)) return;
                var tp = new TokenPrivileges { Count = 1, Luid = luid, Attributes = 2 };
                AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            }
            finally { CloseHandle(tok); }
        }

        public void Dispose()
        {
            if (!Mounted) return;
            GC.Collect(); GC.WaitForPendingFinalizers();   // make sure no managed RegistryKey handle keeps the hive open
            for (int i = 0; i < 5; i++)
            {
                if (RegUnLoadKey(HKEY_USERS, _sid) == 0) { Mounted = false; return; }
                System.Threading.Thread.Sleep(300);
            }
            Log.Warn("Rescue", "unload", "تعذّر فصل ملف سجل مستخدم مؤقت؛ سيُفصل عند إعادة التشغيل.", null);
        }

        /// <summary>SIDs that appear in the plain-text ledger (HKU\SID\...).</summary>
        public static List<string> SidsInLedger(string ledgerTextPath)
        {
            var sids = new List<string>();
            try
            {
                if (!File.Exists(ledgerTextPath)) return sids;
                foreach (var line in File.ReadAllLines(ledgerTextPath))
                {
                    if (!line.StartsWith(@"HKU\", StringComparison.OrdinalIgnoreCase)) continue;
                    string rest = line.Substring(4);
                    int slash = rest.IndexOf('\\');
                    if (slash > 0) { string sid = rest.Substring(0, slash); if (!sids.Contains(sid)) sids.Add(sid); }
                }
            }
            catch { }
            return sids;
        }
    }
}

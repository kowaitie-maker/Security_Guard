using System;
using System.IO;
using Microsoft.Win32;

namespace SecurityGuard.Common
{
    /// <summary>
    /// Central place for on-disk locations. The data root can be redirected (tests / dry-run)
    /// with the SECURITYGUARD_DATA_DIR environment variable or Paths.OverrideDataRoot.
    /// </summary>
    public static class Paths
    {
        static string _dataRootOverride;

        public static void OverrideDataRoot(string dir) { _dataRootOverride = dir; }

        public static string DataRoot
        {
            get
            {
                if (!string.IsNullOrEmpty(_dataRootOverride)) return _dataRootOverride;
                string env = Environment.GetEnvironmentVariable("SECURITYGUARD_DATA_DIR");
                if (!string.IsNullOrEmpty(env)) return env;
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SecurityGuard");
            }
        }

        public static string ConfigDir { get { return Path.Combine(DataRoot, "config"); } }
        /// <summary>SYSTEM + Administrators only: PIN hash, ledger, pairing keys.</summary>
        public static string SecureDir { get { return Path.Combine(DataRoot, "secure"); } }
        public static string StateDir { get { return Path.Combine(DataRoot, "state"); } }
        public static string LogDir { get { return Path.Combine(DataRoot, "logs"); } }

        public static string SettingsFile { get { return Path.Combine(ConfigDir, "settings.json"); } }
        public static string LkgFile { get { return Path.Combine(ConfigDir, "lkg.json"); } }
        public static string JournalFile { get { return Path.Combine(StateDir, "journal.json"); } }
        public static string SafeModeFile { get { return Path.Combine(StateDir, "safemode.json"); } }
        public static string RescueFlagFile { get { return Path.Combine(StateDir, "rescue.flag"); } }
        public static string DeviceFile { get { return Path.Combine(StateDir, "device.json"); } }
        public static string AuthFile { get { return Path.Combine(SecureDir, "auth.json"); } }
        public static string LedgerFile { get { return Path.Combine(SecureDir, "ledger.json"); } }
        public static string LedgerTextFile { get { return Path.Combine(SecureDir, "ledger.txt"); } }
        public static string PairingsFile { get { return Path.Combine(SecureDir, "pairings.json"); } }
        public static string DeviceCertFile { get { return Path.Combine(SecureDir, "device-identity.bin"); } }

        /// <summary>Per-user writable location for UI logs (never contains secrets).</summary>
        public static string UserLogDir(string product)
        {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), product, "logs");
        }

        public static string InstallDir
        {
            get
            {
                try
                {
                    using (var k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(AppInfo.RegistryRoot))
                    {
                        if (k != null)
                        {
                            string v = k.GetValue("InstallDir") as string;
                            if (!string.IsNullOrEmpty(v)) return v;
                        }
                    }
                }
                catch { }
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SecurityGuard");
            }
        }

        public static string WindowsDir { get { return Environment.GetFolderPath(Environment.SpecialFolder.Windows); } }

        public static string HostsFile
        {
            get { return Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts"); }
        }

        /// <summary>Full, normalized, case-preserving path with no trailing separator (null on failure).</summary>
        public static string NormalizePath(string p)
        {
            if (string.IsNullOrWhiteSpace(p)) return null;
            try
            {
                string s = Environment.ExpandEnvironmentVariables(p.Trim().Trim('"'));
                if (s.StartsWith(@"\\?\", StringComparison.Ordinal)) s = s.Substring(4);
                s = Path.GetFullPath(s);
                if (s.Length > 3) s = s.TrimEnd('\\', '/');
                return s;
            }
            catch { return null; }
        }

        /// <summary>True when 'path' equals 'root' or is inside it (case-insensitive, separator-aware).</summary>
        public static bool IsUnder(string path, string root)
        {
            if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(root)) return false;
            string p = path.TrimEnd('\\', '/');
            string r = root.TrimEnd('\\', '/');
            if (p.Equals(r, StringComparison.OrdinalIgnoreCase)) return true;
            return p.StartsWith(r + "\\", StringComparison.OrdinalIgnoreCase);
        }

        public static bool IsUncPath(string p)
        {
            return !string.IsNullOrEmpty(p) && (p.StartsWith(@"\\", StringComparison.Ordinal) && !p.StartsWith(@"\\?\", StringComparison.Ordinal) && !p.StartsWith(@"\\.\", StringComparison.Ordinal));
        }

        public static void EnsureDir(string dir)
        {
            if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
        }
    }
}

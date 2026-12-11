using System;
using System.IO;
using System.Reflection;

namespace SecurityGuard.Common
{
    /// <summary>Product-wide constants. Keep in sync with build.cmd (version) and the installer.</summary>
    public static class AppInfo
    {
#if SG_OLD_VERSION_FOR_UPGRADE_TEST
        // Built only by build.cmd for the upgrade test (install 0.9.0, then upgrade to the real version).
        public const string Version = "0.9.0";
#else
        public const string Version = "1.0.2";
#endif
        public const string NameAr = "حارس الأمن";
        public const string NameEn = "Security Guard";
        public const string FullName = "حارس الأمن — Security Guard";
        public const string Publisher = "Security Guard";

        public const string ServiceName = "SecurityGuardSvc";
        public const string ServiceDisplayName = "Security Guard Protection (حارس الأمن)";
        public const string ServiceDescription = "خدمة حارس الأمن: تطبق إعدادات الرقابة الأسرية الظاهرة وتتحقق منها. إيقافها يرفع حظر التطبيقات فورًا.";

        public const string PipeName = "SecurityGuard.Control.v1";

        /// <summary>Pipe actually used. The SECURITYGUARD_PIPE variable lets a dry-run service run next to an installed one.</summary>
        public static string EffectivePipeName
        {
            get
            {
                string v = Environment.GetEnvironmentVariable("SECURITYGUARD_PIPE");
                return string.IsNullOrEmpty(v) ? PipeName : v;
            }
        }
        public const int TcpPort = 47820;
        public const int DiscoveryPort = 47821;
        public const string DiscoveryRequest = "SG-DISCOVER/1";

        public const string RegistryRoot = @"SOFTWARE\SecurityGuard";
        public const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SecurityGuard";
        public const string RunValueName = "SecurityGuard";

        public const string ServiceExe = "SecurityGuard.Service.exe";
        public const string AppExe = "SecurityGuard.exe";
        public const string ParentExe = "SecurityGuard-Parent.exe";
        public const string RecoveryExe = "SecurityGuard-Recovery.exe";
        public const string RescueExe = "SecurityGuard-Rescue.exe";
        public const string RescueCmd = "SecurityGuard-Rescue.cmd";
        public const string SetupExe = "SecurityGuard-Setup.exe";

        /// <summary>Default recovery number requested by the owner. Only ever accepted together with an elevated (UAC) administrator.</summary>
        public const string DefaultRecoveryCode = "123987";

        public const string BlockedByText = "تم الحظر بواسطة حارس الأمن";

        public static string ExeDirectory
        {
            get
            {
                try { return Path.GetDirectoryName(Assembly.GetEntryAssembly().Location); }
                catch { return AppDomain.CurrentDomain.BaseDirectory; }
            }
        }
    }
}

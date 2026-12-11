using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace SecurityGuard.Common
{
    public class RemoteTool
    {
        public string Id { get; set; }
        public string NameAr { get; set; }
        public string[] ExeNames { get; set; }
        public string[] FolderNames { get; set; }     // relative to Program Files / Program Files (x86)
        public string[] PackagePrefixes { get; set; } // package family name prefixes
    }

    /// <summary>
    /// Everything that must stay runnable no matter what the settings say:
    /// Windows, the shell, WebView2, security/update components, this product (incl. recovery/rescue),
    /// and the approved remote-administration tools. Checked both when rules are validated and at match time.
    /// </summary>
    public class ProtectedComponents
    {
        public static readonly RemoteTool[] RemoteToolCatalog =
        {
            new RemoteTool { Id = "teamviewer", NameAr = "TeamViewer", ExeNames = new[] { "teamviewer.exe", "teamviewer_service.exe", "tv_w32.exe", "tv_x64.exe", "teamviewer_desktop.exe", "teamviewerqs.exe", "teamviewer_setup.exe" }, FolderNames = new[] { "TeamViewer" }, PackagePrefixes = new string[0] },
            new RemoteTool { Id = "anydesk", NameAr = "AnyDesk", ExeNames = new[] { "anydesk.exe" }, FolderNames = new[] { "AnyDesk" }, PackagePrefixes = new string[0] },
            new RemoteTool { Id = "rustdesk", NameAr = "RustDesk", ExeNames = new[] { "rustdesk.exe" }, FolderNames = new[] { "RustDesk" }, PackagePrefixes = new string[0] },
            new RemoteTool { Id = "ultraviewer", NameAr = "UltraViewer", ExeNames = new[] { "ultraviewer_desktop.exe", "ultraviewer_service.exe", "ultraviewer.exe" }, FolderNames = new[] { "UltraViewer" }, PackagePrefixes = new string[0] },
            new RemoteTool { Id = "chromeremote", NameAr = "Chrome Remote Desktop", ExeNames = new[] { "remoting_host.exe", "remoting_desktop.exe", "remoting_native_messaging_host.exe" }, FolderNames = new[] { @"Google\Chrome Remote Desktop" }, PackagePrefixes = new string[0] },
            new RemoteTool { Id = "splashtop", NameAr = "Splashtop", ExeNames = new[] { "srserver.exe", "srservice.exe", "srmanager.exe", "strwinclt.exe" }, FolderNames = new[] { @"Splashtop" }, PackagePrefixes = new string[0] },
            new RemoteTool { Id = "rdp", NameAr = "سطح المكتب البعيد (RDP)", ExeNames = new[] { "mstsc.exe", "rdpclip.exe", "msrdc.exe" }, FolderNames = new string[0], PackagePrefixes = new string[0] },
            new RemoteTool { Id = "quickassist", NameAr = "المساعدة السريعة Quick Assist", ExeNames = new[] { "quickassist.exe" }, FolderNames = new string[0], PackagePrefixes = new[] { "MicrosoftCorporationII.QuickAssist_" } },
        };

        static readonly HashSet<string> AlwaysProtectedExeNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "explorer.exe", "msedgewebview2.exe", "dwm.exe", "csrss.exe", "winlogon.exe", "logonui.exe", "lsass.exe", "services.exe",
            "smss.exe", "wininit.exe", "svchost.exe", "sihost.exe", "ctfmon.exe", "runtimebroker.exe", "searchhost.exe", "searchapp.exe",
            "startmenuexperiencehost.exe", "shellexperiencehost.exe", "textinputhost.exe", "applicationframehost.exe", "consent.exe",
            "taskmgr.exe", "msiexec.exe", "msmpeng.exe", "nissrv.exe", "mpcmdrun.exe", "mpdefendercoreservice.exe", "securityhealthservice.exe",
            "securityhealthsystray.exe", "securityhealthhost.exe", "smartscreen.exe", "wuauclt.exe", "usoclient.exe", "mousocoreworker.exe",
            "tiworker.exe", "trustedinstaller.exe", "officeclicktorun.exe", "microsoftedgeupdate.exe", "msedgeupdate.exe", "conhost.exe",
            "openconsole.exe", "werfault.exe", "wermgr.exe", "audiodg.exe", "fontdrvhost.exe", "dllhost.exe", "rundll32.exe", "lockapp.exe",
            "userinit.exe", "widgets.exe", "phoneexperiencehost.exe", "crossdeviceresume.exe"
        };

        static readonly string[] AlwaysProtectedPackagePrefixes =
        {
            "Microsoft.SecHealthUI_", "Microsoft.Windows.", "MicrosoftWindows.", "Microsoft.WindowsAppRuntime", "Microsoft.VCLibs.",
            "Microsoft.UI.Xaml.", "Microsoft.NET.", "Microsoft.DesktopAppInstaller_", "Microsoft.AAD.BrokerPlugin_", "Microsoft.AccountsControl_",
            "Microsoft.LockApp_", "Microsoft.Win32WebViewHost_", "Microsoft.WebpImageExtension_", "Microsoft.Services.Store.Engagement_",
            "windows.immersivecontrolpanel_", "Windows.CBSPreview_", "Microsoft.ECApp_", "Microsoft.CredDialogHost_", "Microsoft.StorePurchaseApp_",
            "Microsoft.WindowsStore.Engagement", "Microsoft.Edge.GameAssist_"
        };

        readonly List<string> _protectedRoots = new List<string>();
        readonly HashSet<string> _protectedExe = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly List<string> _protectedPackagePrefixes = new List<string>();
        readonly List<string> _dangerousRoots = new List<string>();
        readonly List<string> _protectedRootLabels = new List<string>();

        public ProtectedComponents(IEnumerable<string> approvedRemoteTools, string installDir)
        {
            string win = Paths.WindowsDir;
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            // A 32-bit process would report x86 folders for ProgramFiles; ProgramW6432 always points at the 64-bit one.
            string pf64 = Environment.GetEnvironmentVariable("ProgramW6432");
            if (!string.IsNullOrEmpty(pf64)) pf = pf64;
            var pfs = new List<string>();
            if (!string.IsNullOrEmpty(pf)) pfs.Add(pf);
            if (!string.IsNullOrEmpty(pf86) && !pfs.Contains(pf86, StringComparer.OrdinalIgnoreCase)) pfs.Add(pf86);

            AddRoot(win, "Windows");
            AddRoot(installDir, "حارس الأمن");
            foreach (var p in pfs)
            {
                AddRoot(Path.Combine(p, "SecurityGuard"), "حارس الأمن");
                AddRoot(Path.Combine(p, @"Microsoft\EdgeWebView"), "WebView2");
                AddRoot(Path.Combine(p, @"Microsoft\EdgeUpdate"), "تحديثات Edge/WebView2");
                AddRoot(Path.Combine(p, @"Microsoft\EdgeCore"), "WebView2");
                AddRoot(Path.Combine(p, "Windows Defender"), "Microsoft Defender");
                AddRoot(Path.Combine(p, "Windows Defender Advanced Threat Protection"), "Microsoft Defender");
                AddRoot(Path.Combine(p, "Windows Security"), "أمن Windows");
                AddRoot(Path.Combine(p, @"Common Files\microsoft shared\ClickToRun"), "تحديثات Office");
                AddRoot(Path.Combine(p, "WindowsApps\\Microsoft.SecHealthUI_8wekyb3d8bbwe"), "أمن Windows");
            }
            if (!string.IsNullOrEmpty(pd))
            {
                AddRoot(Path.Combine(pd, @"Microsoft\Windows Defender"), "Microsoft Defender");
                AddRoot(Path.Combine(pd, "SecurityGuard"), "حارس الأمن");
            }

            foreach (var n in AlwaysProtectedExeNames) _protectedExe.Add(n);
            _protectedPackagePrefixes.AddRange(AlwaysProtectedPackagePrefixes);

            var approved = new HashSet<string>(approvedRemoteTools ?? new string[0], StringComparer.OrdinalIgnoreCase);
            approved.Add("rdp"); // part of Windows, always kept
            foreach (var tool in RemoteToolCatalog)
            {
                if (!approved.Contains(tool.Id)) continue;
                foreach (var e in tool.ExeNames) _protectedExe.Add(e);
                foreach (var f in tool.FolderNames)
                    foreach (var p in pfs) AddRoot(Path.Combine(p, f), tool.NameAr);
                _protectedPackagePrefixes.AddRange(tool.PackagePrefixes);
            }

            // Folders that are far too broad to be an app's install root.
            AddDangerous(win);
            foreach (var p in pfs) { AddDangerous(p); AddDangerous(Path.Combine(p, "Common Files")); AddDangerous(Path.Combine(p, "WindowsApps")); AddDangerous(Path.Combine(p, "Microsoft")); }
            if (!string.IsNullOrEmpty(pd)) AddDangerous(pd);
            string users = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) ?? "");
            if (!string.IsNullOrEmpty(users)) AddDangerous(users);
        }

        void AddRoot(string path, string label)
        {
            string n = Paths.NormalizePath(path);
            if (n == null) return;
            if (!_protectedRoots.Contains(n, StringComparer.OrdinalIgnoreCase)) { _protectedRoots.Add(n); _protectedRootLabels.Add(label); }
        }

        void AddDangerous(string path)
        {
            string n = Paths.NormalizePath(path);
            if (n != null) _dangerousRoots.Add(n);
        }

        /// <summary>Returns an Arabic reason if the executable must never be blocked, otherwise null.</summary>
        public string CheckExecutable(string fullPath, string exeName, string packageFamilyName)
        {
            string name = exeName;
            if (string.IsNullOrEmpty(name) && !string.IsNullOrEmpty(fullPath)) { try { name = Path.GetFileName(fullPath); } catch { } }
            if (!string.IsNullOrEmpty(name))
            {
                if (_protectedExe.Contains(name)) return "مكوّن أساسي محمي: " + name;
                if (name.StartsWith("SecurityGuard", StringComparison.OrdinalIgnoreCase)) return "مكوّن من حارس الأمن";
            }
            if (!string.IsNullOrEmpty(fullPath))
            {
                string n = Paths.NormalizePath(fullPath) ?? fullPath;
                for (int i = 0; i < _protectedRoots.Count; i++)
                    if (Paths.IsUnder(n, _protectedRoots[i])) return "داخل مجلد محمي (" + _protectedRootLabels[i] + ")";
            }
            string pkgReason = CheckPackage(packageFamilyName);
            if (pkgReason != null) return pkgReason;
            return null;
        }

        public string CheckPackage(string packageFamilyName)
        {
            if (string.IsNullOrEmpty(packageFamilyName)) return null;
            foreach (var p in _protectedPackagePrefixes)
                if (packageFamilyName.StartsWith(p, StringComparison.OrdinalIgnoreCase)) return "حزمة نظام محمية: " + packageFamilyName;
            return null;
        }

        /// <summary>Reason why a folder is too broad / protected to be used as an install root, or null.</summary>
        public string CheckInstallRoot(string root)
        {
            string n = Paths.NormalizePath(root);
            if (n == null) return "مسار التطبيق غير صالح.";
            if (n.Length <= 3) return "لا يمكن استخدام جذر قرص كامل كمجلد تطبيق: " + n;
            foreach (var d in _dangerousRoots)
                if (n.Equals(d, StringComparison.OrdinalIgnoreCase)) return "المجلد واسع جدًا ويحتوي برامج كثيرة: " + n;
            // user profile root or its AppData roots
            string[] parts = n.Split('\\');
            if (parts.Length >= 2 && parts.Length <= 4 && parts[1].Equals("Users", StringComparison.OrdinalIgnoreCase)) return "لا يمكن حظر مجلد مستخدم كامل أو مجلد رئيسي فيه (مثل سطح المكتب أو التنزيلات): " + n;
            if (parts.Length >= 4 && parts[1].Equals("Users", StringComparison.OrdinalIgnoreCase) && parts[3].Equals("AppData", StringComparison.OrdinalIgnoreCase) && parts.Length <= 6)
            {
                // C:\Users\x\AppData, \Local, \Roaming, \Local\Programs, \Local\Temp are all too broad
                if (parts.Length <= 5) return "المجلد واسع جدًا: " + n;
                if (parts[5].Equals("Programs", StringComparison.OrdinalIgnoreCase) || parts[5].Equals("Temp", StringComparison.OrdinalIgnoreCase) || parts[5].Equals("Microsoft", StringComparison.OrdinalIgnoreCase) || parts[5].Equals("Packages", StringComparison.OrdinalIgnoreCase))
                    return "المجلد واسع جدًا: " + n;
            }
            foreach (var r in _protectedRoots)
            {
                if (Paths.IsUnder(n, r)) return "المجلد محمي: " + n;
                if (Paths.IsUnder(r, n)) return "المجلد يحتوي على مكوّن محمي (" + r + ")";
            }
            return null;
        }

        /// <summary>Executable names that are far too generic to identify an app without a folder.</summary>
        public static bool IsGenericExeName(string name)
        {
            if (string.IsNullOrEmpty(name)) return true;
            string n = name.ToLowerInvariant();
            return n == "setup.exe" || n == "update.exe" || n == "updater.exe" || n == "uninstall.exe" || n == "unins000.exe" || n == "launcher.exe" ||
                   n == "install.exe" || n == "installer.exe" || n == "helper.exe" || n == "crashpad_handler.exe" || n == "app.exe" || n == "main.exe" ||
                   n == "start.exe" || n == "run.exe" || n == "electron.exe" || n == "java.exe" || n == "javaw.exe" || n == "python.exe" || n == "node.exe" || n == "cmd.exe" || n == "powershell.exe";
        }

        public static string FamilyNameFromFullName(string packageFullName)
        {
            if (string.IsNullOrEmpty(packageFullName)) return null;
            string[] p = packageFullName.Split('_');
            if (p.Length < 5) return null;
            return p[0] + "_" + p[p.Length - 1];
        }

        /// <summary>Derives "Name_PublisherId" from a path inside ...\WindowsApps\Name_Version_Arch_Res_PubId\...</summary>
        public static string FamilyNameFromPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            int i = path.IndexOf(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase);
            if (i < 0) return null;
            string rest = path.Substring(i + 13);
            int slash = rest.IndexOf('\\');
            string folder = slash < 0 ? rest : rest.Substring(0, slash);
            return FamilyNameFromFullName(folder);
        }

        public static bool IsValidFamilyName(string pfn)
        {
            if (string.IsNullOrEmpty(pfn)) return false;
            int us = pfn.LastIndexOf('_');
            if (us <= 0) return false;
            string pub = pfn.Substring(us + 1);
            return pub.Length == 13 && pub.All(char.IsLetterOrDigit);
        }
    }
}

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;

namespace SecurityGuard.Common
{
    /// <summary>Builds explicit app rules from what the owner selected (installed app or a single .exe).</summary>
    public static class AppRuleFactory
    {
        public static AppRule FromInstalledApp(InstalledApp app, DateTime now)
        {
            var r = new AppRule
            {
                Id = app.Id,
                DisplayName = app.Name,
                Publisher = app.Publisher,
                Kind = app.Kind,
                PackageFamilyName = app.Kind == AppKinds.Packaged ? app.PackageFamilyName : null,
                InstallRoot = app.Kind == AppKinds.Win32 ? app.InstallRoot : null,
                CompanyName = app.CompanyName,
                ProductName = app.ProductName,
                AddedUtc = now.ToString("o", CultureInfo.InvariantCulture)
            };
            if (app.Kind != AppKinds.Packaged)
            {
                if (!string.IsNullOrEmpty(app.MainExe)) r.ExecutablePaths.Add(app.MainExe);
                foreach (var n in app.ExeNames ?? new List<string>()) if (!r.ExeNames.Contains(n, StringComparer.OrdinalIgnoreCase)) r.ExeNames.Add(n);
            }
            return r;
        }

        /// <summary>A single program file (portable app). versionInfo may be null when the file is on another computer.</summary>
        public static AppRule FromExecutable(string fullPath, FileVersionInfo versionInfo, DateTime now)
        {
            string exe = Path.GetFileName(fullPath);
            var r = new AppRule
            {
                Id = "exe-" + CryptoUtil.ToHex(CryptoUtil.Sha256(CryptoUtil.Utf8(fullPath.ToLowerInvariant()))).Substring(0, 16),
                DisplayName = versionInfo != null && !string.IsNullOrWhiteSpace(versionInfo.FileDescription) ? versionInfo.FileDescription.Trim() : Path.GetFileNameWithoutExtension(exe),
                Publisher = versionInfo == null ? null : versionInfo.CompanyName,
                Kind = AppKinds.Executable,
                CompanyName = versionInfo == null ? null : versionInfo.CompanyName,
                ProductName = versionInfo == null ? null : versionInfo.ProductName,
                AddedUtc = now.ToString("o", CultureInfo.InvariantCulture)
            };
            r.ExecutablePaths.Add(fullPath);
            r.ExeNames.Add(exe);
            return r;
        }
    }
}
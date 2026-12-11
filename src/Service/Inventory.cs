using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using Microsoft.Win32;
using SecurityGuard.Common;

namespace SecurityGuard.Service
{
    /// <summary>Lists really-installed apps (Win32 uninstall entries, Start-menu shortcuts, Store/MSIX packages) with icons.</summary>
    public class AppInventory
    {
        readonly ProtectedComponents _prot;
        readonly List<ProtectedUser> _users;
        readonly List<string> _warnings = new List<string>();
        readonly Stopwatch _budget = Stopwatch.StartNew();
        const int BudgetMs = 45000;

        public AppInventory(ProtectedComponents prot, List<ProtectedUser> users) { _prot = prot; _users = users ?? new List<ProtectedUser>(); }

        public static string ProfilePath(string sid)
        {
            try
            {
                using (var k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + sid))
                {
                    var v = k == null ? null : k.GetValue("ProfileImagePath") as string;
                    return v == null ? null : Environment.ExpandEnvironmentVariables(v);
                }
            }
            catch { return null; }
        }

        public InventoryResult Build()
        {
            var result = new InventoryResult { GeneratedUtc = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture) };
            var apps = new List<InstalledApp>();
            Safe("uninstall-hklm64", () => ReadUninstall(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "machine", apps));
            Safe("uninstall-hklm32", () => ReadUninstall(RegistryHive.LocalMachine, RegistryView.Registry32, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "machine", apps));
            foreach (var u in _users)
            {
                var user = u;
                Safe("uninstall-user", () => ReadUninstall(RegistryHive.Users, RegistryView.Registry64, user.Sid + @"\Software\Microsoft\Windows\CurrentVersion\Uninstall", "user", apps));
            }
            Safe("startmenu", () =>
            {
                var dirs = new List<string> { Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\Start Menu\Programs") };
                foreach (var u in _users)
                {
                    string prof = ProfilePath(u.Sid);
                    if (prof != null) dirs.Add(Path.Combine(prof, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs"));
                }
                ReadShortcuts(dirs, apps);
            });
            foreach (var u in _users)
            {
                var user = u;
                Safe("packages", () => ReadPackages(user.Sid, apps));
            }

            // de-duplicate: same main exe, same package family, or same name+publisher
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var a in apps.OrderBy(x => x.MainExe == null ? 1 : 0).ThenBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase))
            {
                string k1 = a.Kind == AppKinds.Packaged ? "pkg:" + a.PackageFamilyName : (a.MainExe != null ? "exe:" + a.MainExe : null);
                string k2 = "name:" + (a.Name ?? "").Trim().ToLowerInvariant() + "|" + (a.Publisher ?? "").Trim().ToLowerInvariant();
                if ((k1 != null && seen.Contains(k1)) || seen.Contains(k2)) continue;
                if (k1 != null) seen.Add(k1);
                seen.Add(k2);
                a.Id = StableId(k1 ?? k2);
                result.Apps.Add(a);
            }
            result.Warnings.AddRange(_warnings);
            return result;
        }

        void Safe(string stage, Action a)
        {
            if (_budget.ElapsedMilliseconds > BudgetMs) { _warnings.Add("انتهت مهلة قراءة القائمة؛ قد تكون ناقصة (" + stage + ")."); return; }
            try { a(); }
            catch (Exception ex)
            {
                _warnings.Add("تعذّر قراءة جزء من قائمة التطبيقات (" + stage + ").");
                Log.Warn("Inventory", stage, "inventory step failed", ex);
            }
        }

        static string StableId(string key)
        {
            using (var sha = SHA256.Create())
                return "app-" + CryptoUtil.ToHex(sha.ComputeHash(Encoding.UTF8.GetBytes(key.ToLowerInvariant()))).Substring(0, 16);
        }

        static bool IsUninstaller(string exe)
        {
            string n = Path.GetFileName(exe ?? "").ToLowerInvariant();
            return n.StartsWith("unins") || n.StartsWith("uninst") || n.Contains("uninstall") || n == "update.exe";
        }

        static string ExeFromIconSpec(string spec, out int index)
        {
            index = 0;
            if (string.IsNullOrWhiteSpace(spec)) return null;
            string s = spec.Trim();
            int comma = s.LastIndexOf(',');
            if (comma > 0 && !s.Substring(comma + 1).Contains("\\"))
            {
                int.TryParse(s.Substring(comma + 1).Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out index);
                s = s.Substring(0, comma);
            }
            s = Environment.ExpandEnvironmentVariables(s.Trim().Trim('"'));
            return s;
        }

        void ReadUninstall(RegistryHive hive, RegistryView view, string path, string scope, List<InstalledApp> apps)
        {
            using (var b = RegistryKey.OpenBaseKey(hive, view))
            using (var root = b.OpenSubKey(path))
            {
                if (root == null) return;
                foreach (var name in root.GetSubKeyNames())
                {
                    try
                    {
                        using (var k = root.OpenSubKey(name))
                        {
                            if (k == null) continue;
                            string display = Indirect(k.GetValue("DisplayName") as string);
                            if (string.IsNullOrWhiteSpace(display)) continue;
                            if (Convert.ToInt32(k.GetValue("SystemComponent", 0)) == 1) continue;
                            if (k.GetValue("ParentKeyName") != null) continue;
                            string rel = (k.GetValue("ReleaseType") as string ?? "").ToLowerInvariant();
                            if (rel.Contains("update") || rel.Contains("hotfix") || rel.Contains("service pack")) continue;
                            var app = new InstalledApp
                            {
                                Name = display.Trim(),
                                Publisher = (k.GetValue("Publisher") as string ?? "").Trim(),
                                Version = k.GetValue("DisplayVersion") as string,
                                Kind = AppKinds.Win32,
                                Scope = scope
                            };
                            int iconIndex;
                            string iconExe = ExeFromIconSpec(k.GetValue("DisplayIcon") as string, out iconIndex);
                            string loc = k.GetValue("InstallLocation") as string;
                            if (!string.IsNullOrWhiteSpace(loc))
                            {
                                loc = Paths.NormalizePath(loc);
                                if (loc != null && Directory.Exists(loc)) app.InstallRoot = loc;
                            }
                            if (iconExe != null && iconExe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !IsUninstaller(iconExe) && File.Exists(iconExe))
                                app.MainExe = Paths.NormalizePath(iconExe);
                            if (app.MainExe == null && app.InstallRoot != null) app.MainExe = GuessMainExe(app.InstallRoot, app.Name);
                            if (app.InstallRoot == null && app.MainExe != null) app.InstallRoot = Path.GetDirectoryName(app.MainExe);
                            Finish(app, iconExe != null && File.Exists(iconExe) ? iconExe : app.MainExe, iconIndex);
                            apps.Add(app);
                        }
                    }
                    catch (Exception ex) { Log.Warn("Inventory", "uninstall-entry", "skipped entry " + name, ex); }
                }
            }
        }

        static string GuessMainExe(string root, string name)
        {
            try
            {
                var exes = Directory.GetFiles(root, "*.exe", SearchOption.TopDirectoryOnly).Where(e => !IsUninstaller(e)).ToList();
                if (exes.Count == 0) return null;
                string norm = new string((name ?? "").ToLowerInvariant().Where(char.IsLetterOrDigit).ToArray());
                var best = exes.FirstOrDefault(e => norm.Length > 0 && norm.StartsWith(new string(Path.GetFileNameWithoutExtension(e).ToLowerInvariant().Where(char.IsLetterOrDigit).ToArray())));
                return Paths.NormalizePath(best ?? (exes.Count == 1 ? exes[0] : null));
            }
            catch { return null; }
        }

        /// <summary>Fills identity fields, decides whether the entry can be blocked safely, loads the icon.</summary>
        void Finish(InstalledApp app, string iconSource, int iconIndex)
        {
            if (app.MainExe != null)
            {
                app.ExeNames.Add(Path.GetFileName(app.MainExe));
                try
                {
                    var vi = FileVersionInfo.GetVersionInfo(app.MainExe);
                    app.CompanyName = vi.CompanyName;
                    app.ProductName = vi.ProductName;
                }
                catch { /* no version resource: leave empty, the rule then relies on path only */ }
            }
            if (app.InstallRoot != null && _prot.CheckInstallRoot(app.InstallRoot) != null)
            {
                // folder too broad (e.g. "C:\Program Files"): fall back to the exact executable only
                app.InstallRoot = null;
            }
            string prot = _prot.CheckExecutable(app.MainExe ?? (app.InstallRoot == null ? null : Path.Combine(app.InstallRoot, "x.exe")), null, null);
            if (prot != null) { app.Blockable = false; app.NotBlockableReasonAr = "محمي: " + prot; }
            else if (app.MainExe == null && app.InstallRoot == null) { app.Blockable = false; app.NotBlockableReasonAr = "لا يمكن تحديد ملف البرنامج أو مجلده بدقة."; }
            app.IconPng = IconLoader.FromFile(iconSource, iconIndex);
        }

        // ---------------- Start menu shortcuts ----------------
        void ReadShortcuts(List<string> dirs, List<InstalledApp> apps)
        {
            string win = Paths.WindowsDir;
            foreach (var dir in dirs.Where(Directory.Exists))
            {
                foreach (var lnk in Directory.GetFiles(dir, "*.lnk", SearchOption.AllDirectories))
                {
                    if (_budget.ElapsedMilliseconds > BudgetMs) return;
                    try
                    {
                        string target = ShellLink.Resolve(lnk);
                        if (string.IsNullOrEmpty(target) || !target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) continue;
                        target = Paths.NormalizePath(target);
                        if (target == null || Paths.IsUnder(target, win) || IsUninstaller(target) || !File.Exists(target)) continue;
                        if (apps.Any(a => (a.MainExe != null && a.MainExe.Equals(target, StringComparison.OrdinalIgnoreCase)) || (a.InstallRoot != null && Paths.IsUnder(target, a.InstallRoot)))) continue;
                        var app = new InstalledApp { Name = Path.GetFileNameWithoutExtension(lnk), Kind = AppKinds.Win32, Scope = Paths.IsUnder(lnk, dirs[0]) ? "machine" : "user", MainExe = target, InstallRoot = Path.GetDirectoryName(target) };
                        try { app.Publisher = FileVersionInfo.GetVersionInfo(target).CompanyName; } catch { }
                        Finish(app, target, 0);
                        apps.Add(app);
                    }
                    catch { }
                }
            }
        }

        // ---------------- Store / MSIX packages ----------------
        void ReadPackages(string sid, List<InstalledApp> apps)
        {
            string path = sid + @"_Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
            var byFamily = new Dictionary<string, InstalledApp>(StringComparer.OrdinalIgnoreCase);
            var versions = new Dictionary<string, Version>(StringComparer.OrdinalIgnoreCase);
            using (var b = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64))
            using (var root = b.OpenSubKey(path))
            {
                if (root == null) { _warnings.Add("تعذّر قراءة تطبيقات المتجر للمستخدم (لم يسجّل الدخول بعد)."); return; }
                string win = Paths.WindowsDir;
                foreach (var fullName in root.GetSubKeyNames())
                {
                    if (_budget.ElapsedMilliseconds > BudgetMs) break;
                    try
                    {
                        using (var k = root.OpenSubKey(fullName))
                        {
                            string folder = k.GetValue("PackageRootFolder") as string;
                            if (string.IsNullOrEmpty(folder) || Paths.IsUnder(folder, win) || !Directory.Exists(folder)) continue;
                            string pfn = ProtectedComponents.FamilyNameFromFullName(fullName);
                            if (pfn == null || _prot.CheckPackage(pfn) != null) continue;
                            string manifest = Path.Combine(folder, "AppxManifest.xml");
                            if (!File.Exists(manifest)) continue;
                            string exe, logo, manifestName;
                            if (!ParseManifest(manifest, out exe, out logo, out manifestName)) continue;
                            Version ver;
                            Version.TryParse(fullName.Split('_')[1], out ver);
                            Version prev;
                            if (versions.TryGetValue(pfn, out prev) && ver != null && prev >= ver) continue;
                            string display = Indirect(k.GetValue("DisplayName") as string);
                            if (string.IsNullOrWhiteSpace(display) || display.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase) || display.StartsWith("@{", StringComparison.Ordinal))
                                display = manifestName ?? fullName.Split('_')[0];
                            var app = new InstalledApp
                            {
                                Name = display,
                                Publisher = PublisherDisplay(manifest),
                                Version = ver == null ? null : ver.ToString(),
                                Kind = AppKinds.Packaged,
                                Scope = "user",
                                PackageFamilyName = pfn,
                                InstallRoot = folder
                            };
                            if (exe != null) app.ExeNames.Add(Path.GetFileName(exe));
                            app.IconPng = IconLoader.FromPackageLogo(folder, logo);
                            byFamily[pfn] = app;
                            versions[pfn] = ver ?? new Version(0, 0);
                        }
                    }
                    catch { }
                }
            }
            apps.AddRange(byFamily.Values);
        }

        static bool ParseManifest(string file, out string exe, out string logo, out string displayName)
        {
            exe = null; logo = null; displayName = null;
            var doc = new XmlDocument();
            doc.XmlResolver = null;
            using (var r = XmlReader.Create(file, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }))
                doc.Load(r);
            foreach (XmlNode n in doc.GetElementsByTagName("*"))
            {
                if (n.LocalName == "Framework" && n.InnerText.Trim().Equals("true", StringComparison.OrdinalIgnoreCase)) return false;
                if (n.LocalName == "ResourcePackage" && n.InnerText.Trim().Equals("true", StringComparison.OrdinalIgnoreCase)) return false;
            }
            bool anyVisible = false;
            foreach (XmlNode n in doc.GetElementsByTagName("*"))
            {
                if (n.LocalName != "Application" || n.Attributes == null) continue;
                foreach (XmlNode c in n.ChildNodes)
                {
                    if (c.LocalName != "VisualElements" || c.Attributes == null) continue;
                    var entry = c.Attributes["AppListEntry"];
                    if (entry != null && entry.Value.Equals("none", StringComparison.OrdinalIgnoreCase)) continue;
                    anyVisible = true;
                    if (logo == null) { var l = c.Attributes["Square44x44Logo"] ?? c.Attributes["SmallLogo"]; if (l != null) logo = l.Value; }
                    if (displayName == null) { var d = c.Attributes["DisplayName"]; if (d != null && !d.Value.StartsWith("ms-resource:")) displayName = d.Value; }
                    if (exe == null) { var e = n.Attributes["Executable"]; if (e != null) exe = e.Value; }
                }
            }
            return anyVisible;
        }

        static string PublisherDisplay(string manifest)
        {
            try
            {
                var doc = new XmlDocument(); doc.XmlResolver = null;
                using (var r = XmlReader.Create(manifest, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null })) doc.Load(r);
                foreach (XmlNode n in doc.GetElementsByTagName("*"))
                    if (n.LocalName == "PublisherDisplayName" && !n.InnerText.StartsWith("ms-resource:")) return n.InnerText.Trim();
            }
            catch { }
            return null;
        }

        static string Indirect(string s)
        {
            if (string.IsNullOrEmpty(s) || !s.StartsWith("@", StringComparison.Ordinal)) return s;
            try
            {
                var sb = new StringBuilder(1024);
                return NativeMethods.SHLoadIndirectString(s, sb, sb.Capacity, IntPtr.Zero) == 0 ? sb.ToString() : s;
            }
            catch { return s; }
        }
    }

    public static class IconLoader
    {
        public static string FromFile(string file, int index)
        {
            if (string.IsNullOrEmpty(file) || !File.Exists(file)) return null;
            try
            {
                if (file.EndsWith(".ico", StringComparison.OrdinalIgnoreCase))
                    using (var ico = new Icon(file, 32, 32)) return ToPng(ico.ToBitmap());
                var large = new IntPtr[1]; var small = new IntPtr[1];
                int n = NativeMethods.ExtractIconEx(file, index, large, small, 1);
                if (n <= 0 && index != 0) n = NativeMethods.ExtractIconEx(file, 0, large, small, 1);
                try
                {
                    IntPtr h = large[0] != IntPtr.Zero ? large[0] : small[0];
                    if (h == IntPtr.Zero) return null;
                    using (var ico = Icon.FromHandle(h)) return ToPng(ico.ToBitmap());
                }
                finally
                {
                    if (large[0] != IntPtr.Zero) NativeMethods.DestroyIcon(large[0]);
                    if (small[0] != IntPtr.Zero) NativeMethods.DestroyIcon(small[0]);
                }
            }
            catch { return null; }
        }

        public static string FromPackageLogo(string folder, string logoRelative)
        {
            if (string.IsNullOrEmpty(logoRelative)) return null;
            try
            {
                string full = Path.Combine(folder, logoRelative);
                string dir = Path.GetDirectoryName(full);
                string baseName = Path.GetFileNameWithoutExtension(full);
                if (!Directory.Exists(dir)) return null;
                var candidates = Directory.GetFiles(dir, baseName + "*.png");
                string pick = candidates.FirstOrDefault(c => c.IndexOf("targetsize-32.", StringComparison.OrdinalIgnoreCase) >= 0 && c.IndexOf("altform", StringComparison.OrdinalIgnoreCase) < 0)
                              ?? candidates.FirstOrDefault(c => c.IndexOf("targetsize-48", StringComparison.OrdinalIgnoreCase) >= 0)
                              ?? candidates.FirstOrDefault(c => c.IndexOf("scale-100", StringComparison.OrdinalIgnoreCase) >= 0)
                              ?? (File.Exists(full) ? full : candidates.FirstOrDefault());
                if (pick == null) return null;
                using (var img = Image.FromFile(pick)) return ToPng(new Bitmap(img));
            }
            catch { return null; }
        }

        static string ToPng(Bitmap src)
        {
            using (src)
            using (var bmp = new Bitmap(32, 32, PixelFormat.Format32bppArgb))
            {
                using (var g = Graphics.FromImage(bmp))
                {
                    g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                    g.Clear(Color.Transparent);
                    g.DrawImage(src, 0, 0, 32, 32);
                }
                using (var ms = new MemoryStream())
                {
                    bmp.Save(ms, ImageFormat.Png);
                    return Convert.ToBase64String(ms.ToArray());
                }
            }
        }
    }

    /// <summary>Resolves .lnk targets through the shell's IShellLink (no extraction of icons from UNC paths).</summary>
    static class ShellLink
    {
        [ComImport, Guid("00021401-0000-0000-C000-000000000046")]
        class CShellLink { }

        [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("000214F9-0000-0000-C000-000000000046")]
        interface IShellLinkW
        {
            void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cch, IntPtr pfd, int fFlags);
            void GetIDList(out IntPtr ppidl);
            void SetIDList(IntPtr pidl);
            void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cch);
            void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
            void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cch);
            void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
            void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cch);
            void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
            void GetHotkey(out short pwHotkey);
            void SetHotkey(short wHotkey);
            void GetShowCmd(out int piShowCmd);
            void SetShowCmd(int iShowCmd);
            void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cch, out int piIcon);
            void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
            void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, int dwReserved);
            void Resolve(IntPtr hwnd, int fFlags);
            void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
        }

        public static string Resolve(string lnkPath)
        {
            object link = null;
            try
            {
                link = new CShellLink();
                ((System.Runtime.InteropServices.ComTypes.IPersistFile)link).Load(lnkPath, 0);
                var sb = new StringBuilder(1024);
                ((IShellLinkW)link).GetPath(sb, sb.Capacity, IntPtr.Zero, 0x4 /*SLGP_RAWPATH*/);
                string p = sb.ToString();
                return string.IsNullOrEmpty(p) ? null : Environment.ExpandEnvironmentVariables(p);
            }
            catch { return null; }
            finally { if (link != null) Marshal.ReleaseComObject(link); }
        }
    }

    /// <summary>Installed browser extensions of the protected users (to pre-approve them before blocking new installs).</summary>
    public static class ExtensionInventory
    {
        public static ExtensionsResult Build(List<ProtectedUser> users)
        {
            var r = new ExtensionsResult();
            foreach (var u in users ?? new List<ProtectedUser>())
            {
                string prof = AppInventory.ProfilePath(u.Sid);
                if (prof == null) { r.Warnings.Add("تعذّر تحديد مجلد المستخدم " + u.Name); continue; }
                ReadChromium(r, u, Path.Combine(prof, @"AppData\Local\Google\Chrome\User Data"), Browsers.Chrome);
                ReadChromium(r, u, Path.Combine(prof, @"AppData\Local\Microsoft\Edge\User Data"), Browsers.Edge);
                ReadChromium(r, u, Path.Combine(prof, @"AppData\Local\BraveSoftware\Brave-Browser\User Data"), Browsers.Brave);
                ReadFirefox(r, u, Path.Combine(prof, @"AppData\Roaming\Mozilla\Firefox\Profiles"));
            }
            return r;
        }

        static void ReadChromium(ExtensionsResult r, ProtectedUser u, string userData, string browser)
        {
            if (!Directory.Exists(userData)) return;
            try
            {
                foreach (var profile in Directory.GetDirectories(userData).Where(d => { string n = Path.GetFileName(d); return n == "Default" || n.StartsWith("Profile "); }))
                {
                    string ext = Path.Combine(profile, "Extensions");
                    if (!Directory.Exists(ext)) continue;
                    foreach (var idDir in Directory.GetDirectories(ext))
                    {
                        string id = Path.GetFileName(idDir);
                        if (id.Length != 32 || r.Extensions.Any(x => x.Browser == browser && x.ExtensionId == id)) continue;
                        string name = id;
                        try
                        {
                            var ver = Directory.GetDirectories(idDir).OrderByDescending(x => x).FirstOrDefault();
                            if (ver != null) name = ChromiumName(ver) ?? id;
                        }
                        catch { }
                        r.Extensions.Add(new InstalledExtension { Browser = browser, ExtensionId = id, Name = name, Profile = Path.GetFileName(profile), UserName = u.Name });
                    }
                }
            }
            catch (Exception ex) { r.Warnings.Add("تعذّر قراءة إضافات " + browser); Log.Warn("Extensions", browser, "read failed", ex); }
        }

        static string ChromiumName(string versionDir)
        {
            string manifest = Path.Combine(versionDir, "manifest.json");
            if (!File.Exists(manifest)) return null;
            var d = Json.DeserializeObject(File.ReadAllText(manifest)) as Dictionary<string, object>;
            if (d == null || !d.ContainsKey("name")) return null;
            string name = Convert.ToString(d["name"]);
            if (name.StartsWith("__MSG_") && name.EndsWith("__"))
            {
                string key = name.Substring(6, name.Length - 8);
                string loc = d.ContainsKey("default_locale") ? Convert.ToString(d["default_locale"]) : "en";
                foreach (var l in new[] { "ar", loc, "en", "en_US" })
                {
                    string msgs = Path.Combine(versionDir, "_locales", l, "messages.json");
                    if (!File.Exists(msgs)) continue;
                    var m = Json.DeserializeObject(File.ReadAllText(msgs)) as Dictionary<string, object>;
                    if (m == null) continue;
                    foreach (var kv in m)
                        if (kv.Key.Equals(key, StringComparison.OrdinalIgnoreCase))
                        {
                            var entry = kv.Value as Dictionary<string, object>;
                            if (entry != null && entry.ContainsKey("message")) return Convert.ToString(entry["message"]);
                        }
                }
            }
            return name;
        }

        static void ReadFirefox(ExtensionsResult r, ProtectedUser u, string profilesDir)
        {
            if (!Directory.Exists(profilesDir)) return;
            try
            {
                foreach (var p in Directory.GetDirectories(profilesDir))
                {
                    string f = Path.Combine(p, "extensions.json");
                    if (!File.Exists(f)) continue;
                    var d = Json.DeserializeObject(File.ReadAllText(f)) as Dictionary<string, object>;
                    if (d == null || !d.ContainsKey("addons")) continue;
                    var addons = d["addons"] as object[];
                    if (addons == null) continue;
                    foreach (Dictionary<string, object> a in addons.OfType<Dictionary<string, object>>())
                    {
                        string type = a.ContainsKey("type") ? Convert.ToString(a["type"]) : null;
                        string location = a.ContainsKey("location") ? Convert.ToString(a["location"]) : null;
                        if (type != "extension" || location != "app-profile") continue;
                        string id = Convert.ToString(a["id"]);
                        if (r.Extensions.Any(x => x.Browser == Browsers.Firefox && x.ExtensionId == id)) continue;
                        string name = id;
                        var dl = a.ContainsKey("defaultLocale") ? a["defaultLocale"] as Dictionary<string, object> : null;
                        if (dl != null && dl.ContainsKey("name")) name = Convert.ToString(dl["name"]);
                        r.Extensions.Add(new InstalledExtension { Browser = Browsers.Firefox, ExtensionId = id, Name = name, Profile = Path.GetFileName(p), UserName = u.Name });
                    }
                }
            }
            catch (Exception ex) { r.Warnings.Add("تعذّر قراءة إضافات Firefox"); Log.Warn("Extensions", "firefox", "read failed", ex); }
        }
    }
}

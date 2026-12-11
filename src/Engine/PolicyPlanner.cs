using System;
using System.Collections.Generic;
using System.Linq;
using SecurityGuard.Common;

namespace SecurityGuard.Engine
{
    public class PlanContext
    {
        /// <summary>Whether a protected user's registry hive is loaded (signed in).</summary>
        public Func<string, bool> IsUserHiveLoaded { get; set; }
    }

    /// <summary>Pure function: settings -> the exact set of policies the product should own. No I/O.</summary>
    public static class PolicyPlanner
    {
        public class BrowserDef
        {
            public string Id;
            public string NameAr;
            public string PolicyKey; // relative to HKLM or HKU\<sid>
        }

        public static readonly BrowserDef[] ChromiumBrowsers =
        {
            new BrowserDef { Id = Browsers.Chrome, NameAr = "Google Chrome", PolicyKey = @"Software\Policies\Google\Chrome" },
            new BrowserDef { Id = Browsers.Edge, NameAr = "Microsoft Edge", PolicyKey = @"Software\Policies\Microsoft\Edge" },
            new BrowserDef { Id = Browsers.Brave, NameAr = "Brave", PolicyKey = @"Software\Policies\BraveSoftware\Brave" },
        };

        public const string FirefoxKey = @"Software\Policies\Mozilla\Firefox";
        public const string InstallerKey = @"Software\Policies\Microsoft\Windows\Installer";
        public const string AppxKey = @"Software\Policies\Microsoft\Windows\Appx";

        public static List<string> ActiveDomains(GuardSettings s)
        {
            var list = new List<string>();
            if (s == null || !s.ProtectionEnabled || !s.Websites.Enabled) return list;
            foreach (var site in s.Websites.Sites.Where(x => x.Enabled))
                foreach (var d in site.Domains)
                {
                    string err;
                    string n = DomainNormalizer.Normalize(d, out err);
                    if (n != null && !list.Contains(n)) list.Add(n);
                }
            return list;
        }

        public static string FirefoxPattern(string domain)
        {
            bool isIp = domain.Split('.').All(p => p.Length > 0 && p.All(char.IsDigit));
            return isIp ? "*://" + domain + "/*" : "*://*." + domain + "/*";
        }

        public static string FirefoxExtensionSettingsJson(IEnumerable<string> allowedIds)
        {
            var root = new Dictionary<string, object>();
            root["*"] = new Dictionary<string, object>
            {
                { "installation_mode", "blocked" },
                { "blocked_install_message", AppInfo.BlockedByText + ": تثبيت إضافات المتصفح غير المعتمدة ممنوع. اطلب من ولي الأمر اعتماد الإضافة." }
            };
            foreach (var id in allowedIds.Distinct(StringComparer.OrdinalIgnoreCase))
                root[id] = new Dictionary<string, object> { { "installation_mode", "allowed" } };
            return Json.Serialize(root);
        }

        public static DesiredState Plan(GuardSettings s, PlanContext ctx)
        {
            var d = new DesiredState();
            if (s == null || !s.ProtectionEnabled) return d;
            s.Normalize();

            var loadedSids = new List<ProtectedUser>();
            foreach (var u in s.ProtectedUsers)
            {
                bool loaded = ctx != null && ctx.IsUserHiveLoaded != null && ctx.IsUserHiveLoaded(u.Sid);
                if (loaded) loadedSids.Add(u);
            }
            var unloaded = s.ProtectedUsers.Where(u => !loadedSids.Contains(u)).ToList();

            // ---------------- websites ----------------
            var domains = ActiveDomains(s);
            if (domains.Count > 0)
            {
                foreach (var u in loadedSids)
                    foreach (var b in ChromiumBrowsers)
                        d.Lists.Add(new ListPolicy { Hive = Hive.Users, Key = u.Sid + "\\" + b.PolicyKey + @"\URLBlocklist", Entries = new List<string>(domains), Feature = "websites." + b.Id });
                d.Lists.Add(new ListPolicy { Hive = Hive.LocalMachine, Key = FirefoxKey + @"\WebsiteFilter\Block", Entries = domains.Select(FirefoxPattern).ToList(), Feature = "websites.firefox" });
                if (s.Websites.HostsLayer)
                {
                    var hosts = new List<string>();
                    foreach (var dom in domains)
                    {
                        bool isIp = dom.Split('.').All(p => p.All(char.IsDigit));
                        if (isIp) continue;
                        foreach (var h in new[] { dom, "www." + dom, "m." + dom })
                            if (!hosts.Contains(h)) hosts.Add(h);
                    }
                    d.HostsEntries = hosts;
                }
                foreach (var u in unloaded) d.Deferred.Add(new FeatureStatus { Feature = "websites.user", TitleAr = "حظر المواقع (Chrome/Edge/Brave)", State = "pending-logon", Scope = "user", DetailAr = "سيُطبَّق عند تسجيل دخول " + u.Name });
            }

            // ---------------- keywords: SafeSearch / YouTube ----------------
            if (s.Keywords.Enabled)
            {
                foreach (var u in loadedSids)
                    foreach (var b in ChromiumBrowsers)
                    {
                        string k = u.Sid + "\\" + b.PolicyKey;
                        if (s.Keywords.ForceSafeSearch)
                        {
                            d.Scalars.Add(new ScalarPolicy { Hive = Hive.Users, Key = k, Name = "ForceGoogleSafeSearch", Value = RegValue.Dword(1), Feature = "safesearch." + b.Id });
                            if (b.Id == Browsers.Edge)
                                d.Scalars.Add(new ScalarPolicy { Hive = Hive.Users, Key = k, Name = "ForceBingSafeSearch", Value = RegValue.Dword(2), Feature = "safesearch.edge" });
                        }
                        if (s.Keywords.YouTubeRestrict > 0)
                            d.Scalars.Add(new ScalarPolicy { Hive = Hive.Users, Key = k, Name = "ForceYouTubeRestrict", Value = RegValue.Dword(s.Keywords.YouTubeRestrict), Feature = "youtube." + b.Id });
                    }
            }

            // ---------------- software installation ----------------
            if (s.Install.BlockSoftwareInstall)
            {
                d.Scalars.Add(new ScalarPolicy { Hive = Hive.LocalMachine, Key = InstallerKey, Name = "DisableMSI", Value = RegValue.Dword(1), Feature = "install.msi" });
                d.Scalars.Add(new ScalarPolicy { Hive = Hive.LocalMachine, Key = InstallerKey, Name = "DisableUserInstalls", Value = RegValue.Dword(1), Feature = "install.msi" });
                d.Scalars.Add(new ScalarPolicy { Hive = Hive.LocalMachine, Key = AppxKey, Name = "BlockNonAdminUserInstall", Value = RegValue.Dword(1), Feature = "install.msix" });
                d.BlockInstallers = true;
            }

            // ---------------- browser extensions ----------------
            if (s.Install.BlockBrowserExtensions)
            {
                foreach (var u in loadedSids)
                    foreach (var b in ChromiumBrowsers)
                    {
                        string k = u.Sid + "\\" + b.PolicyKey;
                        d.Lists.Add(new ListPolicy { Hive = Hive.Users, Key = k + @"\ExtensionInstallBlocklist", Entries = new List<string> { "*" }, Feature = "extensions." + b.Id });
                        var allow = s.Install.AllowedExtensions.Where(e => e.Browser == b.Id).Select(e => e.ExtensionId).Distinct().ToList();
                        if (allow.Count > 0)
                            d.Lists.Add(new ListPolicy { Hive = Hive.Users, Key = k + @"\ExtensionInstallAllowlist", Entries = allow, Feature = "extensions." + b.Id });
                    }
                var ff = s.Install.AllowedExtensions.Where(e => e.Browser == Browsers.Firefox).Select(e => e.ExtensionId);
                d.Scalars.Add(new ScalarPolicy { Hive = Hive.LocalMachine, Key = FirefoxKey, Name = "ExtensionSettings", Value = RegValue.Str(FirefoxExtensionSettingsJson(ff)), Feature = "extensions.firefox" });
                foreach (var u in unloaded) d.Deferred.Add(new FeatureStatus { Feature = "extensions.user", TitleAr = "منع الإضافات (Chrome/Edge/Brave)", State = "pending-logon", Scope = "user", DetailAr = "سيُطبَّق عند تسجيل دخول " + u.Name });
            }

            // ---------------- applications ----------------
            if (s.Apps.Enabled) d.AppRules = s.Apps.Rules.ToList();
            return d;
        }
    }
}

using System;
using System.Collections.Generic;
using System.Linq;
using SecurityGuard.Common;

namespace SecurityGuard.Engine
{
    public class ScalarPolicy
    {
        public Hive Hive { get; set; }
        public string Key { get; set; }
        public string Name { get; set; }
        public RegValue Value { get; set; }
        public string Feature { get; set; }
    }

    /// <summary>A list policy stored as numbered values "1","2",... (Chrome/Edge/Brave/Firefox convention).</summary>
    public class ListPolicy
    {
        public Hive Hive { get; set; }
        public string Key { get; set; }
        public List<string> Entries { get; set; }
        public string Feature { get; set; }
        public ListPolicy() { Entries = new List<string>(); }
    }

    public class DesiredState
    {
        public List<ScalarPolicy> Scalars { get; set; }
        public List<ListPolicy> Lists { get; set; }
        /// <summary>null = hosts layer off. Otherwise host names to sinkhole.</summary>
        public List<string> HostsEntries { get; set; }
        public List<AppRule> AppRules { get; set; }
        public bool BlockInstallers { get; set; }
        /// <summary>Feature tags that apply to users whose hive is not loaded right now (applied at next sign-in).</summary>
        public List<FeatureStatus> Deferred { get; set; }
        public DesiredState()
        {
            Scalars = new List<ScalarPolicy>();
            Lists = new List<ListPolicy>();
            AppRules = new List<AppRule>();
            Deferred = new List<FeatureStatus>();
        }

        public static DesiredState Empty() { return new DesiredState(); }
    }

    // ---------------- ownership ledger ----------------

    public class OwnedValue
    {
        public Hive Hive { get; set; }
        public string Key { get; set; }
        public string Name { get; set; }
        public RegValue Value { get; set; }
        public string Feature { get; set; }
        public bool IsListEntry { get; set; }
    }

    public class OwnedKey
    {
        public Hive Hive { get; set; }
        public string Key { get; set; }
    }

    /// <summary>Everything this product wrote. Removal/uninstall touches only what is listed here (and still unchanged).</summary>
    public class PolicyLedger
    {
        public List<OwnedValue> Values { get; set; }
        public List<OwnedKey> CreatedKeys { get; set; }
        public bool HostsSectionOwned { get; set; }
        public string UpdatedUtc { get; set; }

        public PolicyLedger() { Values = new List<OwnedValue>(); CreatedKeys = new List<OwnedKey>(); }

        public OwnedValue Find(Hive h, string key, string name)
        {
            return Values.FirstOrDefault(v => v.Hive == h && v.Key.Equals(key, StringComparison.OrdinalIgnoreCase) && v.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        }

        public PolicyLedger Clone() { return Json.Clone(this) ?? new PolicyLedger(); }
    }

    // ---------------- transaction journal ----------------

    public class SnapshotKey
    {
        public Hive Hive { get; set; }
        public string Key { get; set; }
        public bool Existed { get; set; }
        public Dictionary<string, RegValue> Values { get; set; }
        public SnapshotKey() { Values = new Dictionary<string, RegValue>(StringComparer.OrdinalIgnoreCase); }
    }

    public class Journal
    {
        public string TxId { get; set; }
        public string State { get; set; }           // "applying"
        public long TargetRevision { get; set; }
        public string StartedUtc { get; set; }
        public List<SnapshotKey> Snapshot { get; set; }
        public bool HostsSnapshotTaken { get; set; }
        public string HostsContent { get; set; }
        public bool HostsExisted { get; set; }
        public PolicyLedger PreviousLedger { get; set; }
        public List<AppRule> PreviousAppRules { get; set; }
        public bool PreviousBlockInstallers { get; set; }
        public Journal() { Snapshot = new List<SnapshotKey>(); }
    }

    public class VerifyReport
    {
        public bool Ok { get; set; }
        public List<string> Problems { get; set; }
        public List<FeatureStatus> Features { get; set; }
        public VerifyReport() { Problems = new List<string>(); Features = new List<FeatureStatus>(); Ok = true; }
        public void Fail(string p) { Ok = false; Problems.Add(p); }
    }

    /// <summary>The policies this product is ever allowed to write. Anything else is refused by the engine.</summary>
    public static class PolicyCatalog
    {
        static readonly string[] AllowedKeySuffixes =
        {
            @"Software\Policies\Google\Chrome",
            @"Software\Policies\Microsoft\Edge",
            @"Software\Policies\BraveSoftware\Brave",
            @"Software\Policies\Mozilla\Firefox",
            @"Software\Policies\Microsoft\Windows\Installer",
            @"Software\Policies\Microsoft\Windows\Appx",
        };

        static readonly HashSet<string> AllowedScalarNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "ForceGoogleSafeSearch", "ForceYouTubeRestrict", "ForceBingSafeSearch", "ExtensionSettings",
            "DisableMSI", "DisableUserInstalls", "BlockNonAdminUserInstall"
        };

        static readonly HashSet<string> AllowedListNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "URLBlocklist", "ExtensionInstallBlocklist", "ExtensionInstallAllowlist", "Block"
        };

        static string StripSid(Hive h, string key)
        {
            if (h != Hive.Users) return key;
            int i = key.IndexOf('\\');
            return i < 0 ? key : key.Substring(i + 1);
        }

        static bool KeyAllowed(Hive h, string key)
        {
            string k = StripSid(h, key);
            foreach (var s in AllowedKeySuffixes)
                if (k.Equals(s, StringComparison.OrdinalIgnoreCase) || k.StartsWith(s + "\\", StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        public static string CheckScalar(ScalarPolicy p)
        {
            if (p == null || p.Value == null) return "قيمة فارغة";
            if (!KeyAllowed(p.Hive, p.Key)) return "مفتاح خارج نطاق البرنامج: " + p.Key;
            if (!AllowedScalarNames.Contains(p.Name)) return "سياسة غير مسموحة: " + p.Name;
            return null;
        }

        public static string CheckList(ListPolicy l)
        {
            if (l == null) return "قائمة فارغة";
            if (!KeyAllowed(l.Hive, l.Key)) return "مفتاح خارج نطاق البرنامج: " + l.Key;
            string leaf = l.Key.Substring(l.Key.LastIndexOf('\\') + 1);
            if (!AllowedListNames.Contains(leaf)) return "قائمة غير مسموحة: " + leaf;
            bool isExtensionBlocklist = leaf.Equals("ExtensionInstallBlocklist", StringComparison.OrdinalIgnoreCase);
            foreach (var e in l.Entries)
            {
                if (string.IsNullOrWhiteSpace(e)) return "عنصر فارغ في " + leaf;
                // A "*" entry in a URL block list would block the whole web: never allowed.
                if (e.Trim() == "*" && !isExtensionBlocklist) return "عنصر شامل (*) مرفوض في " + leaf;
                if (leaf.Equals("URLBlocklist", StringComparison.OrdinalIgnoreCase) && (e.Contains("*") || e.Contains(" ") || e.Length < 4)) return "عنصر غير آمن في قائمة المواقع: " + e;
                if (leaf.Equals("Block", StringComparison.OrdinalIgnoreCase))
                {
                    // Firefox match pattern: *://*.example.com/*  or  *://1.2.3.4/*
                    if (!e.StartsWith("*://", StringComparison.Ordinal) || !e.EndsWith("/*", StringComparison.Ordinal)) return "نمط Firefox غير آمن: " + e;
                    string host = e.Substring(4, e.Length - 6);
                    if (host.StartsWith("*.", StringComparison.Ordinal)) host = host.Substring(2);
                    if (host.Length < 4 || host.Contains("*") || host.Contains("/") || !host.Contains(".")) return "نمط Firefox غير آمن: " + e;
                }
            }
            if (l.Entries.Count > 5000) return "قائمة كبيرة جدًا: " + leaf;
            return null;
        }
    }
}

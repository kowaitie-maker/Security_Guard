using System;
using System.Collections.Generic;

namespace SecurityGuard.Common
{
    // ------------------------------------------------------------------
    //  Settings model (persisted by the service, edited by the UIs).
    //  Every restrictive feature is OFF by default.
    // ------------------------------------------------------------------

    public class GuardSettings
    {
        public int SchemaVersion { get; set; }
        public long Revision { get; set; }
        public string SavedUtc { get; set; }
        public string SavedBy { get; set; }           // "local-ui", "parent:<name>", "recovery", ...

        /// <summary>Master switch. False = protection paused (all owned policies removed, nothing blocked).</summary>
        public bool ProtectionEnabled { get; set; }
        /// <summary>When set, protection resumes automatically at this UTC time (ISO 8601).</summary>
        public string PausedUntilUtc { get; set; }

        public AppBlockingSettings Apps { get; set; }
        public WebsiteSettings Websites { get; set; }
        public KeywordSettings Keywords { get; set; }
        public InstallSettings Install { get; set; }

        /// <summary>Windows users the per-user protections apply to (app blocking, Chrome/Edge policies, keyword watcher).</summary>
        public List<ProtectedUser> ProtectedUsers { get; set; }
        /// <summary>Remote administration tools that must never be blocked (ids from RemoteTools.Catalog).</summary>
        public List<string> ApprovedRemoteTools { get; set; }

        public GuardSettings()
        {
            SchemaVersion = 1;
            ProtectionEnabled = true;
            Apps = new AppBlockingSettings();
            Websites = new WebsiteSettings();
            Keywords = new KeywordSettings();
            Install = new InstallSettings();
            ProtectedUsers = new List<ProtectedUser>();
            ApprovedRemoteTools = new List<string> { "teamviewer", "rdp", "quickassist" };
        }

        /// <summary>Fills nulls left by older/partial JSON so the rest of the code never sees null collections.</summary>
        public GuardSettings Normalize()
        {
            if (Apps == null) Apps = new AppBlockingSettings();
            if (Apps.Rules == null) Apps.Rules = new List<AppRule>();
            if (Websites == null) Websites = new WebsiteSettings();
            if (Websites.Sites == null) Websites.Sites = new List<SiteEntry>();
            foreach (var s in Websites.Sites) if (s.Domains == null) s.Domains = new List<string>();
            if (Keywords == null) Keywords = new KeywordSettings();
            if (Keywords.Categories == null) Keywords.Categories = new List<KeywordCategory>();
            if (Keywords.Words == null) Keywords.Words = new List<KeywordEntry>();
            if (Install == null) Install = new InstallSettings();
            if (Install.AllowedExtensions == null) Install.AllowedExtensions = new List<AllowedExtension>();
            if (ProtectedUsers == null) ProtectedUsers = new List<ProtectedUser>();
            if (ApprovedRemoteTools == null) ApprovedRemoteTools = new List<string>();
            foreach (var r in Apps.Rules)
            {
                if (r.ExecutablePaths == null) r.ExecutablePaths = new List<string>();
                if (r.ExeNames == null) r.ExeNames = new List<string>();
            }
            return this;
        }
    }

    public class ProtectedUser
    {
        public string Sid { get; set; }
        public string Name { get; set; }
    }

    public class AppBlockingSettings
    {
        /// <summary>Global switch. Turning it on blocks NOTHING by itself; only explicit Rules are blocked.</summary>
        public bool Enabled { get; set; }
        /// <summary>Only apps the owner explicitly selected. Removing a rule unblocks the app.</summary>
        public List<AppRule> Rules { get; set; }
        public AppBlockingSettings() { Rules = new List<AppRule>(); }
    }

    public static class AppKinds
    {
        public const string Win32 = "Win32";          // classic desktop app from the installed list
        public const string Packaged = "Packaged";    // Microsoft Store / MSIX / Appx
        public const string Executable = "Executable"; // single .exe added manually (portable apps)
    }

    public class AppRule
    {
        public string Id { get; set; }
        public string DisplayName { get; set; }
        public string Publisher { get; set; }
        public string Kind { get; set; }
        /// <summary>Packaged apps: stable identity across updates (Name_PublisherId).</summary>
        public string PackageFamilyName { get; set; }
        /// <summary>Win32: folder that holds the app (versioned sub-folders are covered).</summary>
        public string InstallRoot { get; set; }
        public List<string> ExecutablePaths { get; set; }
        public List<string> ExeNames { get; set; }
        /// <summary>From the exe version resource; used to keep blocking when the app moves (both must match + exe name).</summary>
        public string CompanyName { get; set; }
        public string ProductName { get; set; }
        public string AddedUtc { get; set; }

        public AppRule()
        {
            ExecutablePaths = new List<string>();
            ExeNames = new List<string>();
        }
    }

    public class WebsiteSettings
    {
        public bool Enabled { get; set; }
        /// <summary>Optional machine-wide hosts-file layer (covers unsupported browsers/apps; bypassable by DoH/VPN).</summary>
        public bool HostsLayer { get; set; }
        public List<SiteEntry> Sites { get; set; }
        public WebsiteSettings() { Sites = new List<SiteEntry>(); }
    }

    public class SiteEntry
    {
        public string Id { get; set; }
        public string Name { get; set; }
        public bool Enabled { get; set; }
        /// <summary>Registrable domains/hosts. Each one also covers its sub-domains, never look-alike domains.</summary>
        public List<string> Domains { get; set; }
        public bool BuiltIn { get; set; }
        public string Note { get; set; }
        public SiteEntry() { Domains = new List<string>(); Enabled = true; }
    }

    public class KeywordSettings
    {
        public bool Enabled { get; set; }
        /// <summary>Force Google/Bing SafeSearch in Chrome/Edge/Brave (policy).</summary>
        public bool ForceSafeSearch { get; set; }
        /// <summary>0 = off, 1 = moderate, 2 = strict YouTube Restricted Mode.</summary>
        public int YouTubeRestrict { get; set; }
        /// <summary>Read the address bar through UI Automation (in addition to the window title).</summary>
        public bool ReadAddressBar { get; set; }
        public List<KeywordCategory> Categories { get; set; }
        public List<KeywordEntry> Words { get; set; }
        public KeywordSettings()
        {
            Categories = new List<KeywordCategory>();
            Words = new List<KeywordEntry>();
            ForceSafeSearch = true;
            YouTubeRestrict = 1;
            ReadAddressBar = true;
        }
    }

    public class KeywordCategory
    {
        public string Id { get; set; }
        public string Name { get; set; }
        public bool Enabled { get; set; }
        public KeywordCategory() { Enabled = true; }
    }

    public static class MatchModes
    {
        /// <summary>Whole word / whole phrase (token boundaries). Default; avoids "Sussex" matching "sex".</summary>
        public const string Word = "word";
        /// <summary>Last word may continue (e.g. "porn" matches "porno", "pornhub").</summary>
        public const string Prefix = "prefix";
    }

    public class KeywordEntry
    {
        public string Id { get; set; }
        public string Text { get; set; }
        public string CategoryId { get; set; }
        public bool Enabled { get; set; }
        public string Mode { get; set; }
        public bool BuiltIn { get; set; }
        public string Note { get; set; }
        public KeywordEntry() { Enabled = true; Mode = MatchModes.Word; }
    }

    public class InstallSettings
    {
        /// <summary>MSI/MSIX policies (machine-wide) + blocking installer executables started from user folders.</summary>
        public bool BlockSoftwareInstall { get; set; }
        /// <summary>Chrome/Edge/Brave (per user) and Firefox (machine) extension install blocking with allow-list.</summary>
        public bool BlockBrowserExtensions { get; set; }
        public List<AllowedExtension> AllowedExtensions { get; set; }
        public InstallSettings() { AllowedExtensions = new List<AllowedExtension>(); }
    }

    public static class Browsers
    {
        public const string Chrome = "chrome";
        public const string Edge = "edge";
        public const string Brave = "brave";
        public const string Firefox = "firefox";
    }

    public class AllowedExtension
    {
        public string Browser { get; set; }  // chrome / edge / brave / firefox
        public string ExtensionId { get; set; }
        public string Name { get; set; }
    }

    // ------------------------------------------------------------------
    //  Status / results exchanged between service and UIs
    // ------------------------------------------------------------------

    public class FeatureStatus
    {
        public string Feature { get; set; }      // e.g. "websites.chrome"
        public string TitleAr { get; set; }
        public string State { get; set; }        // "applied", "off", "pending-logon", "conflict", "failed", "not-installed"
        public string DetailAr { get; set; }
        public string Scope { get; set; }        // "user" / "machine"
    }

    public class TxResult
    {
        public bool Success { get; set; }
        public string Code { get; set; }
        public string MessageAr { get; set; }
        public string Stage { get; set; }
        public long ConfirmedRevision { get; set; }
        public bool RolledBack { get; set; }
        public bool SafeMode { get; set; }
        public List<FeatureStatus> Features { get; set; }
        public List<string> Warnings { get; set; }
        public List<ValidationIssue> Issues { get; set; }
        public string TechnicalDetails { get; set; }
        public TxResult() { Features = new List<FeatureStatus>(); Warnings = new List<string>(); Issues = new List<ValidationIssue>(); }
    }

    public class ValidationIssue
    {
        public string Severity { get; set; }  // "error" / "warning"
        public string Area { get; set; }      // apps / websites / keywords / install / users
        public string ItemId { get; set; }
        public string MessageAr { get; set; }
    }

    public class ImpactReport
    {
        public List<ValidationIssue> Issues { get; set; }
        public List<string> AppsToBlock { get; set; }
        public List<string> RunningProcessesToClose { get; set; }
        public List<string> MachineWideChanges { get; set; }
        public List<string> UserScopedChanges { get; set; }
        public List<string> ProtectedExclusions { get; set; }
        public bool HasDangerousChanges { get; set; }
        public bool HasErrors { get; set; }
        public ImpactReport()
        {
            Issues = new List<ValidationIssue>();
            AppsToBlock = new List<string>();
            RunningProcessesToClose = new List<string>();
            MachineWideChanges = new List<string>();
            UserScopedChanges = new List<string>();
            ProtectedExclusions = new List<string>();
        }
    }

    public class StatusInfo
    {
        public string ServiceVersion { get; set; }
        /// <summary>False while the service is still loading/applying settings at startup (the pipe answers early on purpose).</summary>
        public bool Ready { get; set; }
        public string DeviceId { get; set; }
        public string DeviceName { get; set; }
        /// <summary>Short fingerprint of the device certificate, shown on both sides while pairing.</summary>
        public string DeviceFingerprint { get; set; }
        public bool ProtectionEnabled { get; set; }
        public string PausedUntilUtc { get; set; }
        public bool SafeMode { get; set; }
        public string SafeModeReasonAr { get; set; }
        public bool RescueActive { get; set; }
        public bool PinConfigured { get; set; }
        public long Revision { get; set; }
        public string LastApplyUtc { get; set; }
        public bool LastApplySuccess { get; set; }
        public string LastApplyMessageAr { get; set; }
        public bool AppsEnabled { get; set; }
        public int BlockedAppCount { get; set; }
        public bool WebsitesEnabled { get; set; }
        public int BlockedSiteCount { get; set; }
        public bool KeywordsEnabled { get; set; }
        public int ActiveKeywordCount { get; set; }
        public bool InstallBlocked { get; set; }
        public bool ExtensionsBlocked { get; set; }
        public int PairedDeviceCount { get; set; }
        public List<string> ProtectedUserNames { get; set; }
        public bool AnyProtectedUserIsAdmin { get; set; }
        public string EnforcementMode { get; set; } // "wmi+sweep", "sweep", "dry-run", "off"
        public List<FeatureStatus> Features { get; set; }
        public string NoticeAr { get; set; }
        public StatusInfo() { Features = new List<FeatureStatus>(); ProtectedUserNames = new List<string>(); }
    }

    public class InstalledApp
    {
        public string Id { get; set; }
        public string Name { get; set; }
        public string Publisher { get; set; }
        public string Version { get; set; }
        public string Kind { get; set; }           // AppKinds
        public string Scope { get; set; }          // machine / user
        public string InstallRoot { get; set; }
        public string MainExe { get; set; }
        public List<string> ExeNames { get; set; }
        public string PackageFamilyName { get; set; }
        public string CompanyName { get; set; }
        public string ProductName { get; set; }
        public string IconPng { get; set; }        // base64 PNG 32x32 (may be null)
        public bool Blockable { get; set; }
        public string NotBlockableReasonAr { get; set; }
        public InstalledApp() { ExeNames = new List<string>(); Blockable = true; }
    }

    public class InventoryResult
    {
        public List<InstalledApp> Apps { get; set; }
        public string GeneratedUtc { get; set; }
        public List<string> Warnings { get; set; }
        public InventoryResult() { Apps = new List<InstalledApp>(); Warnings = new List<string>(); }
    }

    public class InstalledExtension
    {
        public string Browser { get; set; }
        public string ExtensionId { get; set; }
        public string Name { get; set; }
        public string Profile { get; set; }
        public string UserName { get; set; }
    }

    public class ExtensionsResult
    {
        public List<InstalledExtension> Extensions { get; set; }
        public List<string> Warnings { get; set; }
        public ExtensionsResult() { Extensions = new List<InstalledExtension>(); Warnings = new List<string>(); }
    }

    public class BlockEvent
    {
        public string Kind { get; set; }          // app / installer / keyword / website
        public string TitleAr { get; set; }
        public string ReasonAr { get; set; }
        public string AppName { get; set; }
        public string TimeUtc { get; set; }
        public int SessionId { get; set; }
    }

    public class PairedDevice
    {
        public string ParentId { get; set; }
        public string Name { get; set; }
        public string Fingerprint { get; set; }
        public string PairedUtc { get; set; }
        public string LastContactUtc { get; set; }
        public string LastAddress { get; set; }
        /// <summary>Parent RSA public key ("rsa:modulus:exponent"); used to verify the challenge signature on every connection.</summary>
        public string PublicKey { get; set; }
    }

    public class LocalUser
    {
        public string Sid { get; set; }
        public string Name { get; set; }
        public bool SignedIn { get; set; }
        public bool IsAdmin { get; set; }
        public bool IsCaller { get; set; }
    }

    public class PairingState
    {
        public bool Active { get; set; }
        public string Code { get; set; }            // only returned to an authenticated local admin
        public string ExpiresUtc { get; set; }
        public int AttemptsLeft { get; set; }
        public string PendingRequestId { get; set; }
        public string PendingParentName { get; set; }
        public string PendingFingerprint { get; set; }
        public string LastResultAr { get; set; }
    }

    /// <summary>Hashed keyword set handed to the per-session keyword watcher (the plain words never leave the service).</summary>
    public class KeywordWatchConfig
    {
        public bool Enabled { get; set; }
        public bool ReadAddressBar { get; set; }
        public string Salt { get; set; }
        public List<HashedKeyword> Entries { get; set; }
        public List<string> BlockedDomains { get; set; }   // used for browsers without policy support
        public Dictionary<string, string> CategoryNames { get; set; }
        public KeywordWatchConfig() { Entries = new List<HashedKeyword>(); BlockedDomains = new List<string>(); CategoryNames = new Dictionary<string, string>(); }
    }

    public class HashedKeyword
    {
        public string Hash { get; set; }
        public int TokenCount { get; set; }
        public int PrefixLength { get; set; }   // 0 = whole word
        public string CategoryId { get; set; }
    }
}

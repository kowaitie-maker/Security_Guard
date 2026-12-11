using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace SecurityGuard.Common
{
    /// <summary>What the enforcer knows about a starting process. Any field may be null (e.g. no version resource).</summary>
    public class ProcessFacts
    {
        public int ProcessId { get; set; }
        public string ImagePath { get; set; }
        public string ExeName { get; set; }
        public string PackageFamilyName { get; set; }
        public string CompanyName { get; set; }
        public string ProductName { get; set; }
        public string FileDescription { get; set; }
        public string OwnerSid { get; set; }
        public int SessionId { get; set; }
    }

    public class MatchDecision
    {
        public bool Block { get; set; }
        public string Kind { get; set; }        // app / installer
        public string RuleId { get; set; }
        public string AppName { get; set; }
        public string ReasonAr { get; set; }
        public string ProtectedReasonAr { get; set; }
    }

    /// <summary>
    /// Deny-list matcher. With zero rules it never blocks anything. Protected components are excluded
    /// before any rule is consulted, so even a wrong rule cannot block Windows, the shell, remote tools or recovery.
    /// </summary>
    public class AppMatcher
    {
        readonly List<CompiledRule> _rules = new List<CompiledRule>();
        readonly ProtectedComponents _protected;
        readonly bool _blockInstallers;
        readonly Dictionary<string, List<string>> _installerFoldersBySid;

        public string RulesHash { get; private set; }
        public int RuleCount { get { return _rules.Count; } }
        public bool BlocksInstallers { get { return _blockInstallers; } }

        class CompiledRule
        {
            public AppRule Rule;
            public HashSet<string> Paths;
            public HashSet<string> ExeNames;
            public string Root;
        }

        public AppMatcher(IEnumerable<AppRule> rules, ProtectedComponents protectedComponents, bool blockInstallers, Dictionary<string, List<string>> installerFoldersBySid)
        {
            _protected = protectedComponents;
            _blockInstallers = blockInstallers;
            _installerFoldersBySid = installerFoldersBySid ?? new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            if (rules != null)
            {
                foreach (var r in rules)
                {
                    if (r == null) continue;
                    var c = new CompiledRule
                    {
                        Rule = r,
                        Paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                        ExeNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                        Root = Common.Paths.NormalizePath(r.InstallRoot)
                    };
                    foreach (var p in r.ExecutablePaths ?? new List<string>()) { var n = Common.Paths.NormalizePath(p); if (n != null) c.Paths.Add(n); }
                    foreach (var e in r.ExeNames ?? new List<string>()) if (!string.IsNullOrEmpty(e)) c.ExeNames.Add(e);
                    _rules.Add(c);
                }
            }
            RulesHash = ComputeHash(rules, blockInstallers);
        }

        public static string ComputeHash(IEnumerable<AppRule> rules, bool blockInstallers)
        {
            var sb = new StringBuilder();
            sb.Append(blockInstallers ? "I1|" : "I0|");
            if (rules != null)
                foreach (var r in rules.Where(x => x != null).OrderBy(x => x.Id, StringComparer.Ordinal))
                    sb.Append(r.Id).Append('|').Append(r.Kind).Append('|').Append(r.PackageFamilyName).Append('|').Append(r.InstallRoot).Append('|')
                      .Append(string.Join(";", (r.ExecutablePaths ?? new List<string>()).OrderBy(x => x, StringComparer.OrdinalIgnoreCase))).Append('|')
                      .Append(string.Join(";", (r.ExeNames ?? new List<string>()).OrderBy(x => x, StringComparer.OrdinalIgnoreCase))).Append('\n');
            using (var sha = SHA256.Create())
                return CryptoUtil.ToHex(sha.ComputeHash(Encoding.UTF8.GetBytes(sb.ToString()))).Substring(0, 16);
        }

        public MatchDecision Evaluate(ProcessFacts p)
        {
            var d = new MatchDecision();
            if (p == null) return d;
            string path = Common.Paths.NormalizePath(p.ImagePath) ?? p.ImagePath;
            string exe = p.ExeName;
            if (string.IsNullOrEmpty(exe) && !string.IsNullOrEmpty(path)) { try { exe = Path.GetFileName(path); } catch { } }
            string pfn = p.PackageFamilyName;
            if (string.IsNullOrEmpty(pfn)) pfn = ProtectedComponents.FamilyNameFromPath(path);

            string prot = _protected.CheckExecutable(path, exe, pfn);
            if (prot != null) { d.ProtectedReasonAr = prot; return d; }

            foreach (var c in _rules)
            {
                if (Matches(c, path, exe, pfn, p))
                {
                    d.Block = true;
                    d.Kind = "app";
                    d.RuleId = c.Rule.Id;
                    d.AppName = c.Rule.DisplayName;
                    d.ReasonAr = "التطبيق «" + (c.Rule.DisplayName ?? exe) + "» محظور من قِبل ولي الأمر.";
                    return d;
                }
            }

            if (_blockInstallers && IsInstallerFromUserFolder(path, exe, p))
            {
                d.Block = true;
                d.Kind = "installer";
                d.AppName = exe;
                d.ReasonAr = "تثبيت البرامج ممنوع على هذا الحساب (" + exe + ").";
            }
            return d;
        }

        static bool Matches(CompiledRule c, string path, string exe, string pfn, ProcessFacts p)
        {
            var r = c.Rule;
            if (r.Kind == AppKinds.Packaged)
            {
                return !string.IsNullOrEmpty(pfn) && !string.IsNullOrEmpty(r.PackageFamilyName) && pfn.Equals(r.PackageFamilyName, StringComparison.OrdinalIgnoreCase);
            }
            if (string.IsNullOrEmpty(path)) return false;
            if (c.Paths.Contains(path)) return true;
            if (c.Root != null && Common.Paths.IsUnder(path, c.Root)) return true;
            // The app was moved/reinstalled elsewhere: same exe name AND same publisher AND same product (all non-empty).
            if (!string.IsNullOrEmpty(exe) && c.ExeNames.Contains(exe) &&
                !string.IsNullOrWhiteSpace(r.CompanyName) && !string.IsNullOrWhiteSpace(r.ProductName) &&
                !ProtectedComponents.IsGenericExeName(exe) &&
                string.Equals((p.CompanyName ?? "").Trim(), r.CompanyName.Trim(), StringComparison.OrdinalIgnoreCase) &&
                string.Equals((p.ProductName ?? "").Trim(), r.ProductName.Trim(), StringComparison.OrdinalIgnoreCase) &&
                r.ProductName.IndexOf("Windows", StringComparison.OrdinalIgnoreCase) < 0)
                return true;
            return false;
        }

        static readonly string[] InstallerWords = { "setup", "install", "installer", "تثبيت", "مثبت" };

        bool IsInstallerFromUserFolder(string path, string exe, ProcessFacts p)
        {
            if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(p.OwnerSid)) return false;
            List<string> folders;
            if (!_installerFoldersBySid.TryGetValue(p.OwnerSid, out folders)) return false;
            bool inFolder = false;
            foreach (var f in folders) if (Common.Paths.IsUnder(path, f)) { inFolder = true; break; }
            if (!inFolder) return false;
            string hay = ((exe ?? "") + " " + (p.FileDescription ?? "") + " " + (p.ProductName ?? "")).ToLowerInvariant();
            foreach (var w in InstallerWords) if (hay.Contains(w)) return true;
            return false;
        }
    }
}

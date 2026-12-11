using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace SecurityGuard.Common
{
    public class ValidationResult
    {
        public List<ValidationIssue> Issues { get; private set; }
        public ValidationResult() { Issues = new List<ValidationIssue>(); }
        public bool HasErrors { get { return Issues.Any(i => i.Severity == "error"); } }
        public bool HasWarnings { get { return Issues.Any(i => i.Severity == "warning"); } }
        public void Error(string area, string id, string msg) { Issues.Add(new ValidationIssue { Severity = "error", Area = area, ItemId = id, MessageAr = msg }); }
        public void Warning(string area, string id, string msg) { Issues.Add(new ValidationIssue { Severity = "warning", Area = area, ItemId = id, MessageAr = msg }); }
        public string Summary()
        {
            return string.Join("\n", Issues.Select(i => (i.Severity == "error" ? "• خطأ: " : "• تنبيه: ") + i.MessageAr));
        }
    }

    /// <summary>
    /// Rejects incomplete or overly broad settings BEFORE anything touches Windows.
    /// Principle: when in doubt, refuse to add a restriction (never "block everything" on bad data).
    /// </summary>
    public static class SettingsValidator
    {
        public const int MaxAppRules = 500;
        public const int MaxDomains = 3000;
        public const int MaxKeywords = 3000;

        static readonly Regex SidPattern = new Regex(@"^S-1-5-21-\d+-\d+-\d+-\d+$|^S-1-12-1-\d+-\d+-\d+-\d+$", RegexOptions.Compiled);
        static readonly Regex ExtensionIdChromium = new Regex("^[a-p]{32}$", RegexOptions.Compiled);

        /// <summary>Common words that would block education/health content if used alone.</summary>
        static readonly HashSet<string> GeneralWords = new HashSet<string>(StringComparer.Ordinal)
        {
            "sex", "sexual", "sexy", "gender", "breast", "breasts", "body", "girl", "girls", "boy", "boys", "woman", "women", "man", "men", "love",
            "kiss", "bet", "game", "games", "chat", "video", "videos", "live", "hot", "free", "adult", "adults", "dating", "nude", "naked", "teen",
            "gambling", "pornography", "drug", "drugs", "health", "education", "medical", "anatomy", "cancer", "bra", "slots", "slot", "poker",
            "جنس", "الجنس", "جنسي", "جنسيه", "ثدي", "صدر", "حب", "بنات", "بنت", "شباب", "فيديو", "العاب", "لعبه", "دردشه", "شات", "قمار", "القمار",
            "رهان", "مراهنه", "تعارف", "بلوغ", "عاري", "ساخن", "صحه", "تعليم", "طب", "تشريح", "سرطان"
        };

        public static bool IsGeneralWord(string text)
        {
            var tokens = TextNormalizer.NormalizeAndTokenize(text);
            if (tokens.Count != 1) return false;
            return GeneralWords.Contains(tokens[0]);
        }

        public static ValidationResult Validate(GuardSettings s, ProtectedComponents prot)
        {
            var r = new ValidationResult();
            if (s == null) { r.Error("all", null, "لا توجد إعدادات."); return r; }
            s.Normalize();

            // ---- users ----
            foreach (var u in s.ProtectedUsers)
            {
                if (u == null || string.IsNullOrEmpty(u.Sid) || !SidPattern.IsMatch(u.Sid))
                    r.Error("users", u == null ? null : u.Sid, "معرّف مستخدم Windows غير صالح: " + (u == null ? "(فارغ)" : (u.Name ?? u.Sid)));
            }
            bool needsUsers = (s.Apps.Enabled && s.Apps.Rules.Count > 0) || s.Keywords.Enabled ||
                              (s.Websites.Enabled && s.Websites.Sites.Any(x => x.Enabled)) || s.Install.BlockBrowserExtensions;
            if (needsUsers && s.ProtectedUsers.Count == 0)
                r.Error("users", null, "لم يُحدَّد مستخدم Windows المحمي. اختر الحساب الذي ستُطبَّق عليه الحماية.");

            foreach (var t in s.ApprovedRemoteTools)
                if (!ProtectedComponents.RemoteToolCatalog.Any(x => x.Id == t))
                    r.Error("users", t, "أداة إدارة عن بعد غير معروفة: " + t);
            if (!s.ApprovedRemoteTools.Contains("teamviewer"))
                r.Warning("users", "teamviewer", "TeamViewer ليس ضمن أدوات الإدارة عن بعد المعتمدة؛ قد يُحظر إذا اخترته صراحة.");

            // ---- apps ----
            if (s.Apps.Rules.Count > MaxAppRules) r.Error("apps", null, "عدد التطبيقات المحظورة كبير جدًا (" + s.Apps.Rules.Count + ").");
            var ids = new HashSet<string>(StringComparer.Ordinal);
            foreach (var rule in s.Apps.Rules)
            {
                string name = rule.DisplayName ?? rule.Id ?? "(بدون اسم)";
                if (string.IsNullOrEmpty(rule.Id)) { r.Error("apps", null, "قاعدة تطبيق بلا معرّف: " + name); continue; }
                if (!ids.Add(rule.Id)) { r.Error("apps", rule.Id, "قاعدة مكررة: " + name); continue; }
                if (rule.Kind == AppKinds.Packaged)
                {
                    if (!ProtectedComponents.IsValidFamilyName(rule.PackageFamilyName)) { r.Error("apps", rule.Id, "هوية تطبيق المتجر ناقصة أو غير صالحة: " + name); continue; }
                    string pr = prot.CheckPackage(rule.PackageFamilyName);
                    if (pr != null) r.Error("apps", rule.Id, "لا يمكن حظر «" + name + "»: " + pr);
                }
                else if (rule.Kind == AppKinds.Win32 || rule.Kind == AppKinds.Executable)
                {
                    bool hasPath = rule.ExecutablePaths.Any(p => Paths.NormalizePath(p) != null);
                    bool hasRoot = !string.IsNullOrWhiteSpace(rule.InstallRoot);
                    if (!hasPath && !hasRoot) { r.Error("apps", rule.Id, "لا يوجد مسار ملف تنفيذي أو مجلد للتطبيق «" + name + "»؛ لن يُنشأ حظر ببيانات ناقصة."); continue; }
                    if (rule.Kind == AppKinds.Executable && hasRoot) { r.Error("apps", rule.Id, "قاعدة الملف التنفيذي اليدوية لا تقبل مجلدًا كاملًا: " + name); continue; }
                    if (hasRoot)
                    {
                        string rootReason = prot.CheckInstallRoot(rule.InstallRoot);
                        if (rootReason != null) r.Error("apps", rule.Id, "لا يمكن حظر «" + name + "»: " + rootReason);
                    }
                    foreach (var p in rule.ExecutablePaths)
                    {
                        string n = Paths.NormalizePath(p);
                        if (n == null) { r.Error("apps", rule.Id, "مسار غير صالح في «" + name + "»: " + p); continue; }
                        if (!n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) { r.Error("apps", rule.Id, "المسار ليس ملفًا تنفيذيًا: " + n); continue; }
                        string pr = prot.CheckExecutable(n, null, null);
                        if (pr != null) r.Error("apps", rule.Id, "لا يمكن حظر «" + name + "»: " + pr);
                    }
                    foreach (var e in rule.ExeNames)
                    {
                        string pr = prot.CheckExecutable(null, e, null);
                        if (pr != null) r.Error("apps", rule.Id, "لا يمكن حظر «" + name + "»: " + pr);
                    }
                }
                else r.Error("apps", rule.Id, "نوع تطبيق غير معروف: " + rule.Kind);
            }

            // ---- websites ----
            int domainCount = 0;
            var siteIds = new HashSet<string>(StringComparer.Ordinal);
            foreach (var site in s.Websites.Sites)
            {
                if (string.IsNullOrEmpty(site.Id) || !siteIds.Add(site.Id)) { r.Error("websites", site.Id, "موقع بمعرّف مكرر أو فارغ: " + site.Name); continue; }
                if (site.Domains.Count == 0) r.Warning("websites", site.Id, "الموقع «" + site.Name + "» لا يحتوي نطاقات.");
                foreach (var d in site.Domains)
                {
                    domainCount++;
                    string err;
                    string norm = DomainNormalizer.Normalize(d, out err);
                    if (norm == null) r.Error("websites", site.Id, err);
                    else if (norm != d) r.Error("websites", site.Id, "النطاق غير مُوحَّد (" + d + ")؛ يجب حفظه بالصيغة " + norm);
                }
            }
            if (domainCount > MaxDomains) r.Error("websites", null, "عدد النطاقات كبير جدًا.");
            if (s.Websites.HostsLayer && !s.Websites.Enabled) r.Warning("websites", null, "طبقة ملف hosts لا تعمل إلا عند تفعيل حظر المواقع.");

            // ---- keywords ----
            var catIds = new HashSet<string>(s.Keywords.Categories.Select(c => c.Id));
            if (s.Keywords.Words.Count > MaxKeywords) r.Error("keywords", null, "عدد الكلمات كبير جدًا.");
            if (s.Keywords.YouTubeRestrict < 0 || s.Keywords.YouTubeRestrict > 2) r.Error("keywords", null, "قيمة وضع YouTube المقيّد غير صالحة.");
            var kwIds = new HashSet<string>(StringComparer.Ordinal);
            foreach (var w in s.Keywords.Words)
            {
                if (string.IsNullOrEmpty(w.Id) || !kwIds.Add(w.Id)) { r.Error("keywords", w.Id, "كلمة بمعرّف مكرر أو فارغ: " + w.Text); continue; }
                var tokens = TextNormalizer.NormalizeAndTokenize(w.Text);
                if (tokens.Count == 0) { r.Error("keywords", w.Id, "العبارة فارغة بعد التوحيد: " + w.Text); continue; }
                int letters = tokens.Sum(t => t.Length);
                if (letters < 3) { r.Error("keywords", w.Id, "العبارة قصيرة جدًا وستسبب حظرًا خاطئًا: " + w.Text); continue; }
                if (w.Mode != MatchModes.Word && w.Mode != MatchModes.Prefix) r.Error("keywords", w.Id, "نوع مطابقة غير معروف: " + w.Text);
                if (w.Mode == MatchModes.Prefix && tokens[tokens.Count - 1].Length < 4) r.Error("keywords", w.Id, "مطابقة البادئة تحتاج 4 أحرف على الأقل: " + w.Text);
                if (!string.IsNullOrEmpty(w.CategoryId) && !catIds.Contains(w.CategoryId)) r.Error("keywords", w.Id, "فئة غير موجودة للكلمة: " + w.Text);
                if (w.Enabled && IsGeneralWord(w.Text)) r.Warning("keywords", w.Id, "«" + w.Text + "» كلمة عامة وقد تمنع محتوى تعليميًا أو صحيًا.");
            }

            // ---- extensions ----
            foreach (var e in s.Install.AllowedExtensions)
            {
                if (e.Browser == Browsers.Firefox) { if (string.IsNullOrWhiteSpace(e.ExtensionId) || e.ExtensionId.Contains("\"")) r.Error("install", e.ExtensionId, "معرّف إضافة Firefox غير صالح."); }
                else if (e.Browser == Browsers.Chrome || e.Browser == Browsers.Edge || e.Browser == Browsers.Brave) { if (!ExtensionIdChromium.IsMatch(e.ExtensionId ?? "")) r.Error("install", e.ExtensionId, "معرّف إضافة غير صالح: " + e.ExtensionId); }
                else r.Error("install", e.ExtensionId, "متصفح غير معروف: " + e.Browser);
            }
            return r;
        }
    }
}

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace SecurityGuard.Common
{
    /// <summary>
    /// Turns user input (URLs, hosts, Arabic IDNs, "*.example.com") into a canonical ASCII host.
    /// Matching is always "host == domain || host ends with '.' + domain" — never substring matching,
    /// so "facebook.com" never blocks "notfacebook.com".
    /// </summary>
    public static class DomainNormalizer
    {
        static readonly HashSet<string> SecondLevelSuffixLabels = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { "com", "net", "org", "gov", "edu", "co", "ac", "ne", "or", "go", "mil", "sch", "gob", "nic", "ltd", "plc", "info", "biz", "name", "med" };

        public static string Normalize(string input, out string errorAr)
        {
            errorAr = null;
            if (string.IsNullOrWhiteSpace(input)) { errorAr = "النطاق فارغ."; return null; }
            string s = input.Trim().Trim('"', '\'', '<', '>');
            s = s.Replace('。', '.').Replace('．', '.').Replace('｡', '.'); // ideographic full stops

            string host;
            try
            {
                string candidate = s;
                if (candidate.StartsWith("*.", StringComparison.Ordinal)) candidate = candidate.Substring(2);
                if (candidate.StartsWith(".", StringComparison.Ordinal)) candidate = candidate.Substring(1);
                if (candidate.IndexOf("://", StringComparison.Ordinal) < 0) candidate = "http://" + candidate;
                Uri uri;
                if (!Uri.TryCreate(candidate, UriKind.Absolute, out uri)) { errorAr = "صيغة النطاق غير صحيحة: " + input; return null; }
                host = uri.Host;
                if (string.IsNullOrEmpty(host)) { errorAr = "لا يوجد اسم نطاق في: " + input; return null; }
                host = Uri.UnescapeDataString(host);
            }
            catch (Exception)
            {
                errorAr = "صيغة النطاق غير صحيحة: " + input; return null;
            }

            host = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (host.StartsWith("[", StringComparison.Ordinal)) { errorAr = "عناوين IPv6 غير مدعومة في القائمة."; return null; }

            IPAddress ip;
            if (IPAddress.TryParse(host, out ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && host.Count(c => c == '.') == 3)
                return host;

            try
            {
                var idn = new IdnMapping();
                idn.UseStd3AsciiRules = true;
                host = idn.GetAscii(host).ToLowerInvariant();
            }
            catch (Exception)
            {
                errorAr = "النطاق يحتوي على أحرف غير مسموحة: " + input; return null;
            }

            if (host.Length > 253) { errorAr = "النطاق أطول من المسموح."; return null; }
            string[] labels = host.Split('.');
            if (labels.Length < 2) { errorAr = "أدخل نطاقًا كاملًا مثل example.com وليس امتدادًا فقط: " + input; return null; }
            foreach (var l in labels)
            {
                if (l.Length == 0 || l.Length > 63) { errorAr = "جزء من النطاق غير صالح: " + input; return null; }
                if (l.StartsWith("-", StringComparison.Ordinal) || l.EndsWith("-", StringComparison.Ordinal)) { errorAr = "جزء من النطاق يبدأ أو ينتهي بشرطة: " + input; return null; }
                foreach (char c in l)
                    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) { errorAr = "النطاق يحتوي على رموز غير مسموحة: " + input; return null; }
            }
            string tld = labels[labels.Length - 1];
            if (tld.All(char.IsDigit)) { errorAr = "النطاق غير صالح: " + input; return null; }
            if (labels.Length == 2 && SecondLevelSuffixLabels.Contains(labels[0]) && tld.Length == 2)
            {
                errorAr = "هذا امتداد عام (مثل com.sa أو co.uk) وحظره سيحظر آلاف المواقع: " + input; return null;
            }
            return host;
        }

        public static bool HostMatches(string host, string domain)
        {
            if (string.IsNullOrEmpty(host) || string.IsNullOrEmpty(domain)) return false;
            host = host.TrimEnd('.').ToLowerInvariant();
            domain = domain.ToLowerInvariant();
            return host == domain || host.EndsWith("." + domain, StringComparison.Ordinal);
        }

        /// <summary>Display form (Unicode) of a punycode host, for the UI.</summary>
        public static string ToUnicode(string asciiHost)
        {
            try { return new IdnMapping().GetUnicode(asciiHost); }
            catch { return asciiHost; }
        }
    }

    /// <summary>Normalization shared by keyword definitions and observed text (titles / URLs).</summary>
    public static class TextNormalizer
    {
        public static string Normalize(string input)
        {
            if (string.IsNullOrEmpty(input)) return string.Empty;
            string s = input;
            // URL decoding (twice, to undo double-encoding), '+' means space in query strings.
            for (int i = 0; i < 2; i++)
            {
                if (s.IndexOf('%') < 0) break;
                try { s = Uri.UnescapeDataString(s); } catch { break; }
            }
            s = s.Replace('+', ' ');
            try { s = s.Normalize(NormalizationForm.FormKC); } catch { }
            s = s.ToLowerInvariant();

            var sb = new StringBuilder(s.Length);
            foreach (char c in s)
            {
                if (IsArabicDiacritic(c) || c == 'ـ') continue;                // tashkeel / tatweel
                if ((c >= '​' && c <= '‏') || (c >= '‪' && c <= '‮') || (c >= '⁦' && c <= '⁩') || c == '﻿' || c == '­')
                    continue;                                                         // invisible / bidi controls
                switch (c)
                {
                    case 'أ': case 'إ': case 'آ': case 'ٱ': case 'ٲ': case 'ٳ': sb.Append('ا'); break;
                    case 'ى': case 'ی': case 'ئ': sb.Append('ي'); break;
                    case 'ؤ': sb.Append('و'); break;
                    case 'ة': sb.Append('ه'); break;
                    case 'ک': sb.Append('ك'); break;
                    default:
                        if (c >= '٠' && c <= '٩') sb.Append((char)('0' + (c - '٠')));
                        else if (c >= '۰' && c <= '۹') sb.Append((char)('0' + (c - '۰')));
                        else sb.Append(c);
                        break;
                }
            }
            return sb.ToString();
        }

        static bool IsArabicDiacritic(char c)
        {
            return (c >= 'ؐ' && c <= 'ؚ') || (c >= 'ً' && c <= 'ٟ') || c == 'ٰ' || (c >= 'ۖ' && c <= 'ۭ');
        }

        static int ScriptOf(char c)
        {
            if (c >= '؀' && c <= 'ۿ') return 1;   // Arabic
            if (c >= 'ݐ' && c <= 'ݿ') return 1;
            if (c >= 'ࢠ' && c <= 'ࣿ') return 1;
            if (char.IsDigit(c)) return 0;                    // digits join either script
            return 2;
        }

        /// <summary>Splits normalized text into word tokens. A change between Arabic and Latin script is a boundary.</summary>
        public static List<string> Tokenize(string normalized)
        {
            var tokens = new List<string>();
            if (string.IsNullOrEmpty(normalized)) return tokens;
            var cur = new StringBuilder();
            int curScript = -1;
            foreach (char c in normalized)
            {
                if (char.IsLetterOrDigit(c))
                {
                    int sc = ScriptOf(c);
                    if (cur.Length > 0 && sc != 0 && curScript > 0 && sc != curScript)
                    {
                        tokens.Add(cur.ToString()); cur.Clear(); curScript = -1;
                    }
                    cur.Append(c);
                    if (sc != 0) curScript = sc;
                }
                else if (cur.Length > 0)
                {
                    tokens.Add(cur.ToString()); cur.Clear(); curScript = -1;
                }
            }
            if (cur.Length > 0) tokens.Add(cur.ToString());
            return tokens;
        }

        public static List<string> NormalizeAndTokenize(string input)
        {
            return Tokenize(Normalize(input));
        }
    }

    public class KeywordMatch
    {
        public string CategoryId { get; set; }
        public int TokenIndex { get; set; }
    }

    /// <summary>
    /// Matches word sequences using salted hashes so the per-session watcher never holds the plain keyword list.
    /// </summary>
    public class KeywordMatcher
    {
        readonly string _salt;
        readonly Dictionary<string, string> _hashToCategory = new Dictionary<string, string>(StringComparer.Ordinal);
        // token count -> set of prefix lengths in use (0 = whole words)
        readonly Dictionary<int, HashSet<int>> _shapes = new Dictionary<int, HashSet<int>>();

        public int Count { get { return _hashToCategory.Count; } }

        public KeywordMatcher(KeywordWatchConfig config)
        {
            _salt = config.Salt ?? "";
            foreach (var e in config.Entries)
            {
                if (e == null || e.TokenCount <= 0 || string.IsNullOrEmpty(e.Hash)) continue;
                _hashToCategory[Key(e.TokenCount, e.PrefixLength, e.Hash)] = e.CategoryId;
                HashSet<int> set;
                if (!_shapes.TryGetValue(e.TokenCount, out set)) { set = new HashSet<int>(); _shapes[e.TokenCount] = set; }
                set.Add(e.PrefixLength);
            }
        }

        static string Key(int n, int prefix, string hash) { return n + "|" + prefix + "|" + hash; }

        /// <summary>Builds the hashed config from plain settings (runs inside the service only).</summary>
        public static KeywordWatchConfig Compile(KeywordSettings settings, string salt, IList<string> blockedDomains)
        {
            var cfg = new KeywordWatchConfig { Salt = salt, Enabled = settings != null && settings.Enabled, ReadAddressBar = settings != null && settings.ReadAddressBar };
            if (blockedDomains != null) cfg.BlockedDomains.AddRange(blockedDomains);
            if (settings == null) return cfg;
            var enabledCats = new HashSet<string>(settings.Categories.Where(c => c.Enabled).Select(c => c.Id));
            foreach (var c in settings.Categories) cfg.CategoryNames[c.Id] = c.Name;
            if (!settings.Enabled) return cfg;
            foreach (var w in settings.Words)
            {
                if (w == null || !w.Enabled) continue;
                if (!string.IsNullOrEmpty(w.CategoryId) && !enabledCats.Contains(w.CategoryId)) continue;
                var h = HashEntry(w.Text, w.Mode, salt);
                if (h == null) continue;
                h.CategoryId = w.CategoryId;
                cfg.Entries.Add(h);
            }
            return cfg;
        }

        public static HashedKeyword HashEntry(string text, string mode, string salt)
        {
            var tokens = TextNormalizer.NormalizeAndTokenize(text);
            if (tokens.Count == 0) return null;
            int prefix = 0;
            if (mode == MatchModes.Prefix) prefix = tokens[tokens.Count - 1].Length;
            return new HashedKeyword { Hash = HashTokens(tokens, 0, tokens.Count, prefix, salt), TokenCount = tokens.Count, PrefixLength = prefix };
        }

        static string HashTokens(IList<string> tokens, int start, int count, int prefixLen, string salt)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < count; i++)
            {
                if (i > 0) sb.Append(' ');
                string t = tokens[start + i];
                if (i == count - 1 && prefixLen > 0) t = t.Substring(0, prefixLen);
                sb.Append(t);
            }
            using (var sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(Encoding.UTF8.GetBytes(salt + "\u0001" + sb));
                return Convert.ToBase64String(h, 0, 16);
            }
        }

        public KeywordMatch Match(string text)
        {
            if (_hashToCategory.Count == 0 || string.IsNullOrEmpty(text)) return null;
            var tokens = TextNormalizer.NormalizeAndTokenize(text);
            for (int i = 0; i < tokens.Count; i++)
            {
                foreach (var shape in _shapes)
                {
                    int n = shape.Key;
                    if (i + n > tokens.Count) continue;
                    foreach (int prefix in shape.Value)
                    {
                        if (prefix > 0 && tokens[i + n - 1].Length < prefix) continue;
                        string hash = HashTokens(tokens, i, n, prefix, _salt);
                        string cat;
                        if (_hashToCategory.TryGetValue(Key(n, prefix, hash), out cat))
                            return new KeywordMatch { CategoryId = cat, TokenIndex = i };
                    }
                }
            }
            return null;
        }
    }
}

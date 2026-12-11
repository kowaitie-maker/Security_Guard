using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Numerics;
using SecurityGuard.Common;
using SecurityGuard.Engine;

namespace SecurityGuard.Tests
{
    public static class DomainTests
    {
        static string N(string s) { string e; return DomainNormalizer.Normalize(s, out e); }

        [Test]
        public static void Urls_and_hosts_are_canonicalized()
        {
            Assert.Equal("facebook.com", N("https://www.Facebook.com/profile?id=1").Replace("www.", ""), "url -> host");
            Assert.Equal("www.facebook.com", N("https://www.Facebook.com/x"), "keeps exact host");
            Assert.Equal("facebook.com", N("*.facebook.com"), "wildcard prefix stripped");
            Assert.Equal("facebook.com", N(".facebook.com."), "dots stripped");
            Assert.Equal("facebook.com", N("  FACEBOOK.COM  "), "trim + lower");
            Assert.Equal("1.2.3.4", N("http://1.2.3.4/path"), "ipv4");
        }

        [Test]
        public static void Arabic_idn_becomes_punycode()
        {
            Assert.Equal("xn--mgbh0fb.xn--wgbh1c", N("مثال.مصر"), "arabic idn");
            Assert.Equal("xn--mgbh0fb.xn--wgbh1c", N("https://مثال.مصر/صفحة"), "arabic url");
            Assert.Equal("مثال.مصر", DomainNormalizer.ToUnicode("xn--mgbh0fb.xn--wgbh1c"), "display back");
        }

        [Test]
        public static void Overly_broad_or_invalid_entries_rejected()
        {
            Assert.Null(N("com"), "tld only");
            Assert.Null(N("com.sa"), "public suffix");
            Assert.Null(N("co.uk"), "public suffix");
            Assert.Null(N("*"), "wildcard");
            Assert.Null(N(""), "empty");
            Assert.Null(N("exa mple.com"), "space");
            Assert.NotNull(N("pinterest.com.au"), "3-label ok");
        }

        [Test]
        public static void No_lookalike_or_substring_matches()
        {
            Assert.True(DomainNormalizer.HostMatches("facebook.com", "facebook.com"), "exact");
            Assert.True(DomainNormalizer.HostMatches("m.facebook.com", "facebook.com"), "subdomain");
            Assert.False(DomainNormalizer.HostMatches("notfacebook.com", "facebook.com"), "lookalike");
            Assert.False(DomainNormalizer.HostMatches("facebook.com.evil.example", "facebook.com"), "suffix trick");
            Assert.False(DomainNormalizer.HostMatches("x.company", "x.com"), "x.com vs x.company");
            Assert.False(DomainNormalizer.HostMatches("t.com", "t.co"), "t.co vs t.com");
        }

        [Test]
        public static void Default_site_list_is_valid_and_canonical()
        {
            var sites = DefaultSites.All();
            Assert.Equal(17, sites.Count, "17 platforms");
            foreach (var s in sites)
                foreach (var d in s.Domains)
                    Assert.Equal(d, N(d), "canonical " + d);
            var all = sites.SelectMany(s => s.Domains).ToList();
            Assert.Equal(all.Count, all.Distinct().Count(), "no duplicate domains");
            foreach (var shared in new[] { "googlevideo.com", "facebook.net", "t.me", "whatsapp.com", "bsky.social", "google.com", "telegram.org" })
                Assert.False(all.Contains(shared), "shared infra not in default list: " + shared);
        }
    }

    public static class KeywordTests
    {
        static KeywordMatcher Matcher(params KeywordEntry[] words)
        {
            var ks = new KeywordSettings { Enabled = true };
            ks.Categories.Add(new KeywordCategory { Id = "c", Name = "test" });
            int i = 0;
            foreach (var w in words) { w.Id = "w" + (i++); w.CategoryId = "c"; ks.Words.Add(w); }
            return new KeywordMatcher(KeywordMatcher.Compile(ks, "salt", null));
        }

        [Test]
        public static void Arabic_diacritics_alef_taa_and_case_are_normalized()
        {
            Assert.Equal("افلام اباحيه", TextNormalizer.Normalize("أفلامٌ إباحيّة"), "arabic normalization");
            Assert.Equal("سكس", TextNormalizer.Normalize("سـكـس"), "tatweel removed");
            Assert.Equal("porn", TextNormalizer.Normalize("PoRn"), "case");
            Assert.Equal("سكس", TextNormalizer.Normalize("%D8%B3%D9%83%D8%B3"), "url-encoded arabic");
            Assert.Equal("123", TextNormalizer.Normalize("١٢٣"), "arabic-indic digits");
            Assert.Equal("سكس", TextNormalizer.Normalize("س\u200Bك\u200Cس"), "zero-width chars removed");
        }

        [Test]
        public static void Matches_queries_titles_and_urls()
        {
            var m = Matcher(new KeywordEntry { Text = "سكس" }, new KeywordEntry { Text = "online casino" }, new KeywordEntry { Text = "pornhub" });
            Assert.NotNull(m.Match("https://www.google.com/search?q=%D8%A7%D9%81%D9%84%D8%A7%D9%85+%D8%B3%D9%83%D8%B3"), "encoded arabic query");
            Assert.NotNull(m.Match("Best ONLINE   Casino bonus - Google Search"), "phrase with spacing/case");
            Assert.NotNull(m.Match("https://pornhub.com/view"), "site name in url");
            Assert.NotNull(m.Match("سِكْس - بحث Google"), "diacritics in title");
        }

        [Test]
        public static void Word_boundaries_prevent_false_positives()
        {
            var m = Matcher(new KeywordEntry { Text = "xxx" }, new KeywordEntry { Text = "casino" }, new KeywordEntry { Text = "porn" });
            Assert.Null(m.Match("Sussex University - Essex County"), "no substring match");
            Assert.Null(m.Match("Casinos? no: Casinoville history"), "casino != casinoville");
            Assert.Null(m.Match("Pornography addiction research (BBC)"), "word mode does not match longer word");
            Assert.NotNull(m.Match("casino royale"), "whole word matches");
        }

        [Test]
        public static void Prefix_mode_only_extends_last_word()
        {
            var m = Matcher(new KeywordEntry { Text = "erotic", Mode = MatchModes.Prefix });
            Assert.NotNull(m.Match("erotica stories"), "prefix extends");
            Assert.Null(m.Match("neuroerotic"), "prefix does not match inside word");
        }

        [Test]
        public static void Disabled_words_and_categories_are_ignored()
        {
            var ks = new KeywordSettings { Enabled = true };
            ks.Categories.Add(new KeywordCategory { Id = "a", Name = "A", Enabled = false });
            ks.Categories.Add(new KeywordCategory { Id = "b", Name = "B", Enabled = true });
            ks.Words.Add(new KeywordEntry { Id = "1", Text = "roulette", CategoryId = "a" });
            ks.Words.Add(new KeywordEntry { Id = "2", Text = "blackjack", CategoryId = "b", Enabled = false });
            var m = new KeywordMatcher(KeywordMatcher.Compile(ks, "s", null));
            Assert.Equal(0, m.Count, "nothing active");
            ks.Enabled = false;
            ks.Categories[0].Enabled = true;
            Assert.Equal(0, new KeywordMatcher(KeywordMatcher.Compile(ks, "s", null)).Count, "global switch off");
        }

        [Test]
        public static void Watch_config_does_not_contain_plain_words()
        {
            var s = DefaultSites.CreateDefaultSettings();
            s.Keywords.Enabled = true;
            var cfg = KeywordMatcher.Compile(s.Keywords, "random-salt", null);
            string json = Json.Serialize(cfg);
            Assert.NotContains("pornhub", json, "hashed only");
            Assert.NotContains("سكس", json, "hashed only (arabic)");
            Assert.True(cfg.Entries.Count > 50, "entries compiled");
        }

        [Test]
        public static void Default_keywords_are_valid()
        {
            var s = DefaultSites.CreateDefaultSettings();
            s.Keywords.Enabled = true;
            var v = SettingsValidator.Validate(s, new ProtectedComponents(s.ApprovedRemoteTools, null));
            Assert.False(v.Issues.Any(i => i.Area == "keywords" && i.Severity == "error"), "no keyword errors: " + v.Summary());
            Assert.False(v.Issues.Any(i => i.Area == "keywords" && i.Severity == "warning"), "no general-word warnings in defaults: " + v.Summary());
        }

        [Test]
        public static void General_words_produce_warning()
        {
            var s = DefaultSites.CreateDefaultSettings();
            s.Keywords.Words.Add(new KeywordEntry { Id = "x1", Text = "Sex", CategoryId = DefaultKeywords.CatAdult });
            s.Keywords.Words.Add(new KeywordEntry { Id = "x2", Text = "جِنس", CategoryId = DefaultKeywords.CatAdult });
            var v = SettingsValidator.Validate(s, new ProtectedComponents(s.ApprovedRemoteTools, null));
            Assert.Equal(2, v.Issues.Count(i => i.Severity == "warning" && i.Area == "keywords"), "two warnings");
        }
    }

    public static class MatcherTests
    {
        const string Sid = "S-1-5-21-1-2-3-1001";
        static ProtectedComponents Prot() { return new ProtectedComponents(new[] { "teamviewer", "rdp", "quickassist" }, @"C:\Program Files\SecurityGuard"); }

        static AppRule Discord()
        {
            return new AppRule { Id = "discord", DisplayName = "Discord", Kind = AppKinds.Win32, InstallRoot = @"C:\Users\child\AppData\Local\Discord", ExeNames = { "Discord.exe" }, CompanyName = "Discord Inc.", ProductName = "Discord" };
        }

        [Test]
        public static void Only_selected_app_is_blocked()
        {
            var m = new AppMatcher(new[] { Discord() }, Prot(), false, null);
            Assert.True(m.Evaluate(new ProcessFacts { ImagePath = @"C:\Users\child\AppData\Local\Discord\app-1.0.9001\Discord.exe", OwnerSid = Sid }).Block, "discord blocked");
            Assert.False(m.Evaluate(new ProcessFacts { ImagePath = @"C:\Users\child\AppData\Local\DiscordPTB\app-1.0\DiscordPTB.exe", OwnerSid = Sid }).Block, "sibling folder not blocked");
            Assert.False(m.Evaluate(new ProcessFacts { ImagePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe", OwnerSid = Sid }).Block, "chrome allowed");
            Assert.False(m.Evaluate(new ProcessFacts { ImagePath = @"C:\Windows\explorer.exe", OwnerSid = Sid }).Block, "explorer allowed");
        }

        [Test]
        public static void App_update_with_new_version_folder_stays_blocked()
        {
            var m = new AppMatcher(new[] { Discord() }, Prot(), false, null);
            Assert.True(m.Evaluate(new ProcessFacts { ImagePath = @"C:\Users\child\AppData\Local\Discord\app-1.0.9999\Discord.exe" }).Block, "new version folder");
        }

        [Test]
        public static void Moved_app_matched_by_publisher_and_product()
        {
            var m = new AppMatcher(new[] { Discord() }, Prot(), false, null);
            Assert.True(m.Evaluate(new ProcessFacts { ImagePath = @"D:\Apps\Discord\Discord.exe", CompanyName = "Discord Inc.", ProductName = "Discord" }).Block, "moved + same identity");
            Assert.False(m.Evaluate(new ProcessFacts { ImagePath = @"D:\Apps\Other\Discord.exe", CompanyName = "Someone", ProductName = "Other" }).Block, "same exe name, different identity");
            Assert.False(m.Evaluate(new ProcessFacts { ImagePath = @"D:\Apps\Discord\Discord.exe" }).Block, "no version info -> not matched (avoid guessing)");
        }

        [Test]
        public static void Store_app_matched_by_family_name_across_versions()
        {
            var rule = new AppRule { Id = "tt", DisplayName = "TikTok", Kind = AppKinds.Packaged, PackageFamilyName = "BytedancePte.Ltd.TikTok_6yccndn6064se" };
            var m = new AppMatcher(new[] { rule }, Prot(), false, null);
            Assert.True(m.Evaluate(new ProcessFacts { ImagePath = @"C:\Program Files\WindowsApps\BytedancePte.Ltd.TikTok_1.0.1.0_x64__6yccndn6064se\TikTok.exe" }).Block, "v1 via path");
            Assert.True(m.Evaluate(new ProcessFacts { ImagePath = @"C:\Program Files\WindowsApps\BytedancePte.Ltd.TikTok_2.5.0.0_x64__6yccndn6064se\TikTok.exe" }).Block, "v2 via path");
            Assert.True(m.Evaluate(new ProcessFacts { PackageFamilyName = "BytedancePte.Ltd.TikTok_6yccndn6064se", ImagePath = @"C:\x\y.exe" }).Block, "via API family name");
        }

        [Test]
        public static void Protected_components_win_over_any_rule()
        {
            var bad = new List<AppRule>
            {
                new AppRule { Id = "tv", DisplayName = "TeamViewer", Kind = AppKinds.Win32, InstallRoot = @"C:\Program Files\TeamViewer", ExeNames = { "TeamViewer.exe" } },
                new AppRule { Id = "wv", DisplayName = "WebView", Kind = AppKinds.Executable, ExecutablePaths = { @"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\120.0\msedgewebview2.exe" } },
                new AppRule { Id = "sg", DisplayName = "Recovery", Kind = AppKinds.Executable, ExecutablePaths = { @"D:\share\SecurityGuard-Recovery.exe" } },
                new AppRule { Id = "ex", DisplayName = "Explorer", Kind = AppKinds.Executable, ExecutablePaths = { @"C:\Windows\explorer.exe" } },
                new AppRule { Id = "sec", DisplayName = "Windows Security", Kind = AppKinds.Packaged, PackageFamilyName = "Microsoft.SecHealthUI_8wekyb3d8bbwe" },
            };
            var m = new AppMatcher(bad, Prot(), true, null);
            foreach (var p in new[] { @"C:\Program Files\TeamViewer\TeamViewer.exe", @"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\120.0\msedgewebview2.exe", @"D:\share\SecurityGuard-Recovery.exe", @"C:\Windows\explorer.exe", @"C:\Program Files\WindowsApps\Microsoft.SecHealthUI_1000.1_x64__8wekyb3d8bbwe\SecHealthUI.exe" })
            {
                var d = m.Evaluate(new ProcessFacts { ImagePath = p, OwnerSid = Sid });
                Assert.False(d.Block, "must never block " + p);
                Assert.NotNull(d.ProtectedReasonAr, "reason reported for " + p);
            }
            var v = SettingsValidator.Validate(new GuardSettings { ProtectedUsers = { new ProtectedUser { Sid = Sid, Name = "c" } }, Apps = new AppBlockingSettings { Enabled = true, Rules = bad } }, Prot());
            Assert.Equal(5, v.Issues.Where(i => i.Severity == "error" && i.Area == "apps").Select(i => i.ItemId).Distinct().Count(), "validator rejects all five: " + v.Summary());
        }

        [Test]
        public static void Unapproved_remote_tool_is_not_protected()
        {
            var prot = new ProtectedComponents(new[] { "teamviewer" }, null);
            Assert.Null(prot.CheckExecutable(@"C:\Program Files (x86)\AnyDesk\AnyDesk.exe", null, null), "anydesk not approved -> blockable");
            Assert.NotNull(prot.CheckExecutable(@"C:\Program Files\TeamViewer\TeamViewer.exe", null, null), "teamviewer protected");
            Assert.NotNull(prot.CheckExecutable(@"C:\Windows\System32\mstsc.exe", null, null), "rdp always protected");
        }

        [Test]
        public static void Broad_install_roots_rejected()
        {
            var prot = Prot();
            foreach (var root in new[] { @"C:\", @"C:\Program Files", @"C:\Program Files (x86)", @"C:\Users", @"C:\Users\child", @"C:\Users\child\Desktop", @"C:\Users\child\AppData\Local", @"C:\Users\child\AppData\Local\Programs", @"C:\Program Files\Common Files", @"C:\ProgramData", @"C:\Windows\System32", @"C:\Program Files (x86)\Microsoft" })
                Assert.NotNull(prot.CheckInstallRoot(root), "too broad: " + root);
            foreach (var root in new[] { @"C:\Program Files\Mozilla Firefox", @"C:\Users\child\AppData\Local\Discord", @"C:\Program Files (x86)\Steam", @"C:\Users\child\AppData\Local\Programs\Microsoft VS Code" })
                Assert.Null(prot.CheckInstallRoot(root), "acceptable: " + root);
        }

        [Test]
        public static void Incomplete_rule_data_is_rejected_not_broadened()
        {
            var s = new GuardSettings();
            s.ProtectedUsers.Add(new ProtectedUser { Sid = Sid, Name = "c" });
            s.Apps.Enabled = true;
            s.Apps.Rules.Add(new AppRule { Id = "x", DisplayName = "NoPath", Kind = AppKinds.Win32 });
            s.Apps.Rules.Add(new AppRule { Id = "y", DisplayName = "NoPfn", Kind = AppKinds.Packaged });
            var v = SettingsValidator.Validate(s, Prot());
            Assert.Equal(2, v.Issues.Count(i => i.Severity == "error"), v.Summary());
        }

        [Test]
        public static void Installer_heuristic_limited_to_user_folders()
        {
            var folders = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase) { { Sid, new List<string> { @"C:\Users\child\Downloads", @"C:\Users\child\Desktop" } } };
            var m = new AppMatcher(null, Prot(), true, folders);
            Assert.True(m.Evaluate(new ProcessFacts { ImagePath = @"C:\Users\child\Downloads\DiscordSetup.exe", OwnerSid = Sid }).Block, "installer in downloads");
            Assert.True(m.Evaluate(new ProcessFacts { ImagePath = @"C:\Users\child\Desktop\tool.exe", FileDescription = "Game Installer", OwnerSid = Sid }).Block, "installer by description");
            Assert.False(m.Evaluate(new ProcessFacts { ImagePath = @"C:\Users\child\Downloads\portable-game.exe", OwnerSid = Sid }).Block, "non-installer allowed");
            Assert.False(m.Evaluate(new ProcessFacts { ImagePath = @"C:\Users\child\AppData\Local\Temp\GoogleUpdateSetup.exe", OwnerSid = Sid }).Block, "updates from temp allowed");
            Assert.False(m.Evaluate(new ProcessFacts { ImagePath = @"C:\Users\admin\Downloads\setup.exe", OwnerSid = "S-1-5-21-1-2-3-500" }).Block, "other users unaffected");
        }
    }

    public static class SecurityTests
    {
        [Test]
        public static void Pin_hash_roundtrip_and_salt_uniqueness()
        {
            var h1 = PinHasher.Create("482915", 2000);
            var h2 = PinHasher.Create("482915", 2000);
            Assert.True(PinHasher.Verify("482915", h1), "correct pin");
            Assert.False(PinHasher.Verify("482916", h1), "wrong pin");
            Assert.False(h1.Salt == h2.Salt, "random salt");
            Assert.False(h1.Hash == h2.Hash, "different hash per salt");
            Assert.NotContains("482915", Json.Serialize(h1), "pin not stored");
        }

        [Test]
        public static void Production_iteration_count_is_strong()
        {
            Assert.True(PinHasher.DefaultIterations >= 600000, "PBKDF2-SHA256 >= 600k");
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var h = PinHasher.Create("482915");
            Assert.True(PinHasher.Verify("482915", h), "verify");
            Console.WriteLine("      (PBKDF2 600k create+verify: " + sw.ElapsedMilliseconds + " ms)");
        }

        [Test]
        public static void Weak_pins_and_recovery_number_rejected()
        {
            Assert.NotNull(PinHasher.WeakPinReasonAr("123456"), "sequence");
            Assert.NotNull(PinHasher.WeakPinReasonAr("000000"), "repeat");
            Assert.NotNull(PinHasher.WeakPinReasonAr("123987"), "recovery number cannot be the pin");
            Assert.NotNull(PinHasher.WeakPinReasonAr("12345"), "length");
            Assert.NotNull(PinHasher.WeakPinReasonAr("12a456"), "digits only");
            Assert.Null(PinHasher.WeakPinReasonAr("482915"), "ok");
        }

        [Test]
        public static void Throttle_grows_but_never_locks_forever()
        {
            Assert.Equal(0, AttemptThrottle.DelayAfterFailures(4), "4 free attempts");
            Assert.Equal(30, AttemptThrottle.DelayAfterFailures(5), "then 30s");
            Assert.Equal(60, AttemptThrottle.DelayAfterFailures(6), "doubles");
            Assert.Equal(900, AttemptThrottle.DelayAfterFailures(50), "capped at 15 min");
            Assert.Equal(900, AttemptThrottle.DelayAfterFailures(int.MaxValue), "no overflow");
        }

        [Test]
        public static void Auth_store_throttles_and_recovers()
        {
            string dir = TempDir.Create();
            try
            {
                var now = new DateTime(2026, 12, 10, 12, 0, 0, DateTimeKind.Utc);
                var store = new AuthStore(Path.Combine(dir, "auth.json"), () => now, 2000);
                Assert.Null(store.SetPin("482915"), "set pin");
                for (int i = 0; i < 4; i++) Assert.Equal(ErrorCodes.PinWrong, store.VerifyPin("111112").Code, "wrong " + i);
                var r5 = store.VerifyPin("111112");
                Assert.Equal(30, r5.RetryAfterSeconds, "5th failure -> 30s");
                Assert.Equal(ErrorCodes.PinThrottled, store.VerifyPin("482915").Code, "even correct pin waits");
                now = now.AddSeconds(31);
                Assert.True(store.VerifyPin("482915").Ok, "correct pin after wait");
                // persisted across restart
                var store2 = new AuthStore(Path.Combine(dir, "auth.json"), () => now, 2000);
                Assert.True(store2.VerifyPin("482915").Ok, "persisted");
                Assert.True(store2.VerifyRecoveryCode("123987").Ok, "default recovery number");
                Assert.False(store2.VerifyRecoveryCode("123988").Ok, "wrong recovery number");
                string raw = File.ReadAllText(Path.Combine(dir, "auth.json"));
                Assert.NotContains("482915", raw, "pin not in file");
                Assert.NotContains("123987", raw, "recovery number not in file");
            }
            finally { TempDir.Delete(dir); }
        }

        [Test]
        public static void Pairing_codes_are_well_formed_and_random()
        {
            var seen = new HashSet<string>();
            for (int i = 0; i < 500; i++)
            {
                string c = PairingCode.Generate();
                Assert.True(PairingCode.IsWellFormed(c), "well formed " + c);
                Assert.False(c.IndexOfAny("01OIL".ToCharArray()) >= 0, "no ambiguous chars " + c);
                seen.Add(c);
            }
            Assert.True(seen.Count > 495, "random");
            Assert.True(PairingCode.IsWellFormed("ab3-xyz"), "user typing: lower case and dash accepted");
        }

        static bool IsProbablePrime(BigInteger n, int rounds)
        {
            if (n < 2) return false;
            foreach (int p in new[] { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29 }) { if (n == p) return true; if (n % p == 0) return false; }
            BigInteger d = n - 1; int r = 0;
            while (d.IsEven) { d /= 2; r++; }
            var rng = new Random(12345);
            for (int i = 0; i < rounds; i++)
            {
                var bytes = new byte[n.ToByteArray().Length];
                rng.NextBytes(bytes); bytes[bytes.Length - 1] &= 0x7f;
                BigInteger a = new BigInteger(bytes) % (n - 4) + 2;
                BigInteger x = BigInteger.ModPow(a, d, n);
                if (x == 1 || x == n - 1) continue;
                bool comp = true;
                for (int j = 1; j < r; j++) { x = BigInteger.ModPow(x, 2, n); if (x == n - 1) { comp = false; break; } }
                if (comp) return false;
            }
            return true;
        }

        [Test]
        public static void Srp_group_is_a_safe_prime()
        {
            Assert.Equal(2048, Srp.ToBytesUnsigned(Srp.N).Length * 8, "2048-bit");
            Assert.True(IsProbablePrime(Srp.N, 16), "N prime");
            Assert.True(IsProbablePrime((Srp.N - 1) / 2, 16), "(N-1)/2 prime (safe prime)");
        }

        [Test]
        public static void Srp_succeeds_with_right_code_fails_with_wrong_or_mitm()
        {
            string code = "K7M2QX";
            byte[] salt = CryptoUtil.RandomBytes(16);
            var verifier = Srp.ComputeVerifier(salt, code);
            byte[] certHash = CryptoUtil.RandomBytes(32);

            // honest run
            var server = new Srp.ServerSession(salt, verifier);
            var client = new Srp.ClientSession();
            byte[] kc = client.ComputeKey(salt, "k7m-2qx", server.B);   // user typing variant
            byte[] ks = server.ComputeKey(client.A);
            Assert.True(CryptoUtil.ConstantTimeEquals(kc, ks), "same key");
            byte[] m1 = Srp.ComputeM1(client.A, server.B, kc, certHash);
            Assert.True(CryptoUtil.ConstantTimeEquals(m1, Srp.ComputeM1(client.A, server.B, ks, certHash)), "server accepts M1");

            // wrong code
            var server2 = new Srp.ServerSession(salt, verifier);
            var client2 = new Srp.ClientSession();
            byte[] kBad = client2.ComputeKey(salt, "K7M2QY", server2.B);
            byte[] kS2 = server2.ComputeKey(client2.A);
            Assert.False(CryptoUtil.ConstantTimeEquals(Srp.ComputeM1(client2.A, server2.B, kBad, certHash), Srp.ComputeM1(client2.A, server2.B, kS2, certHash)), "wrong code rejected");

            // TLS man-in-the-middle: client saw a different certificate hash than the server's own
            byte[] mitmCert = CryptoUtil.RandomBytes(32);
            Assert.False(CryptoUtil.ConstantTimeEquals(Srp.ComputeM1(client.A, server.B, kc, mitmCert), Srp.ComputeM1(client.A, server.B, ks, certHash)), "cert binding detects MITM");

            // invalid A values
            Assert.Null(new Srp.ServerSession(salt, verifier).ComputeKey(BigInteger.Zero), "A=0 rejected");
            Assert.Null(new Srp.ServerSession(salt, verifier).ComputeKey(Srp.N), "A=N rejected");
        }
    }

    public static class LoggingTests
    {
        [Test]
        public static void Secrets_never_reach_the_log_file()
        {
            string dir = TempDir.Create();
            try
            {
                Log.Init(dir, "testlog");
                Log.Info("Login", "pin=482915 token=abcdef0123456789abcdef0123456789abcdef0123456789");
                Log.Error("Pair", "srp", ErrorCodes.PairCodeInvalid, "رمز الربط: K7M2QX خاطئ", new Exception("Password: hunter2xyz"),
                    new Dictionary<string, object> { { "Pin", "482915" }, { "PairingCode", "K7M2QX" }, { "NewPin", "771122" }, { "Device", "laptop" } });
                Log.Info("Recovery", "{\"RecoveryCode\":\"123987\",\"NewPin\":\"771122\"}");
                string text = File.ReadAllText(Path.Combine(dir, "testlog.log"));
                foreach (var secret in new[] { "482915", "K7M2QX", "771122", "hunter2xyz", "123987", "abcdef0123456789abcdef" })
                    Assert.NotContains(secret, text, "secret leaked: " + secret);
                Assert.Contains("laptop", text, "non-secret data kept");
                var entries = Log.ReadRecent(Path.Combine(dir, "testlog.log"), 10, "ERROR");
                Assert.Equal(1, entries.Count, "error filter");
                Assert.NotContains("K7M2QX", entries[0].ToDetailsText(), "copy-details redacted");
            }
            finally { TempDir.Delete(dir); }
        }
    }

    public static class StorageTests
    {
        [Test]
        public static void Corrupted_settings_fall_back_to_backup_then_lkg()
        {
            string dir = TempDir.Create();
            try
            {
                var store = new SettingsStore(Path.Combine(dir, "settings.json"), Path.Combine(dir, "lkg.json"));
                var s1 = DefaultSites.CreateDefaultSettings(); s1.Revision = 1;
                var s2 = DefaultSites.CreateDefaultSettings(); s2.Revision = 2; s2.Websites.Enabled = true;
                store.Save(s1); store.SaveLkg(s1); store.Save(s2);
                Assert.Equal(2L, store.Load().Revision, "latest");
                File.WriteAllText(Path.Combine(dir, "settings.json"), "{ torn write");
                Assert.Equal(1L, store.Load().Revision, "backup used");
                Assert.NotNull(store.LastLoadProblemAr, "problem reported");
                File.WriteAllText(Path.Combine(dir, "settings.json.bak"), "garbage");
                Assert.Equal(1L, store.Load().Revision, "lkg used");
                // tampered payload with valid JSON but wrong checksum
                string good = SettingsStore.Wrap(s2);
                File.WriteAllText(Path.Combine(dir, "settings.json"), good.Replace("\\\"Enabled\\\":true", "\\\"Enabled\\\":false"));
                Assert.Equal("lkg", store.Load() == null ? "none" : store.LastLoadSource, "checksum mismatch detected");
            }
            finally { TempDir.Delete(dir); }
        }

        [Test]
        public static void Empty_inventory_or_missing_version_info_is_harmless()
        {
            var m = new AppMatcher(new List<AppRule>(), new ProtectedComponents(null, null), false, null);
            Assert.False(m.Evaluate(new ProcessFacts()).Block, "empty facts");
            Assert.False(m.Evaluate(null).Block, "null facts");
            Assert.False(m.Evaluate(new ProcessFacts { ImagePath = null, ExeName = null, CompanyName = null }).Block, "no file info");
        }
    }
}

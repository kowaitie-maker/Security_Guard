using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using SecurityGuard.Common;
using SecurityGuard.Engine;

namespace SecurityGuard.Tests
{
    /// <summary>Rescue / recovery tools that must work when the service or the UI does not.</summary>
    public static class ToolsTests
    {
        const string Sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
        const string OriginalHosts = "127.0.0.1 localhost\r\n# keep me\r\n10.0.0.5 nas.local\r\n";

        static GuardSettings Everything()
        {
            var s = DefaultSites.CreateDefaultSettings();
            s.ProtectedUsers.Add(new ProtectedUser { Sid = Sid, Name = "child" });
            s.Websites.Enabled = true; s.Websites.HostsLayer = true;
            s.Keywords.Enabled = true; s.Install.BlockSoftwareInstall = true; s.Install.BlockBrowserExtensions = true;
            s.Apps.Enabled = true;
            s.Apps.Rules.Add(new AppRule { Id = "a1", DisplayName = "Game", Kind = AppKinds.Executable, ExecutablePaths = { @"C:\Games\game.exe" }, ExeNames = { "game.exe" } });
            return s;
        }

        [Test]
        public static void Offline_rescue_removes_everything_owned_keeps_foreign_and_sets_flag()
        {
            string dir = TempDir.Create();
            try
            {
                var reg = new MemoryRegistry();
                reg.LoadedSids.Add(Sid);
                var hosts = new MemoryHostsFile { Content = OriginalHosts };
                var store = new MemoryEngineStateStore();
                reg.SetValue(Hive.LocalMachine, @"Software\Policies\Google\Chrome", "HomepageLocation", RegValue.Str("https://school.example"));
                var engine = new PolicyEngine(reg, hosts, store, new AppEnforcerState());
                var plan = PolicyPlanner.Plan(Everything(), new PlanContext { IsUserHiveLoaded = sid => reg.IsUserHiveLoaded(sid) });
                Assert.True(engine.Apply(plan, 1).Success, "apply everything");
                engine.Commit(null);
                Assert.True(reg.CountValuesUnder(@"HKLM\Software\Policies") > 1, "machine policies written");

                string flag = Path.Combine(dir, "state", "rescue.flag");
                var rep = OfflineTools.RemoveEverythingOwned(reg, hosts, store, flag, "test");
                Assert.True(rep.Ok, "offline rescue ok: " + string.Join(",", rep.Remaining));
                Assert.True(File.Exists(flag), "rescue flag written (service will stay fail-open after restart)");
                Assert.Equal(OriginalHosts, hosts.Content, "hosts restored byte-for-byte");
                Assert.Equal(1, reg.CountValuesUnder(@"HKLM\Software\Policies"), "only the foreign machine policy is left");
                Assert.Equal("https://school.example", reg.GetValue(Hive.LocalMachine, @"Software\Policies\Google\Chrome", "HomepageLocation").Text, "foreign value intact");
                Assert.Equal(0, reg.CountValuesUnder(@"HKU\" + Sid), "user policies removed");
                Assert.Equal(0, store.Ledger.Values.Count, "ledger empty");

                var again = OfflineTools.RemoveEverythingOwned(reg, hosts, store, flag, "test-2");
                Assert.True(again.Ok, "running rescue twice is harmless");
                Assert.Equal(OriginalHosts, hosts.Content, "still original");
            }
            finally { TempDir.Delete(dir); }
        }

        [Test]
        public static void Offline_rescue_finishes_an_interrupted_save_first()
        {
            var reg = new MemoryRegistry();
            reg.LoadedSids.Add(Sid);
            var hosts = new MemoryHostsFile { Content = OriginalHosts };
            var store = new MemoryEngineStateStore();
            var engine = new PolicyEngine(reg, hosts, store, new AppEnforcerState());
            var plan = PolicyPlanner.Plan(Everything(), new PlanContext { IsUserHiveLoaded = sid => reg.IsUserHiveLoaded(sid) });
            Assert.True(engine.Apply(plan, 1).Success, "apply (journal open, not committed = crash before commit)");
            var rep = OfflineTools.RemoveEverythingOwned(reg, hosts, store, null, "test");
            Assert.True(rep.Ok, "rescue after crash ok: " + string.Join(",", rep.Remaining));
            Assert.Equal(0, reg.CountValuesUnder(@"HKLM\Software\Policies"), "nothing of ours left");
            Assert.Equal(OriginalHosts, hosts.Content, "hosts clean");
        }

        /// <summary>SecurityGuard-Rescue.cmd removes hosts lines with findstr /v on these three strings; it must give back the original file.</summary>
        [Test]
        public static void Hosts_lines_are_tagged_so_the_cmd_rescue_can_strip_them()
        {
            var reg = new MemoryRegistry();
            reg.LoadedSids.Add(Sid);
            var hosts = new MemoryHostsFile { Content = OriginalHosts };
            var engine = new PolicyEngine(reg, hosts, new MemoryEngineStateStore(), new AppEnforcerState());
            var plan = PolicyPlanner.Plan(Everything(), new PlanContext { IsUserHiveLoaded = sid => reg.IsUserHiveLoaded(sid) });
            Assert.True(engine.Apply(plan, 1).Success, "apply");
            string text = hosts.Content;
            Assert.True(text.All(ch => ch < 128), "hosts file content is pure ASCII (findstr / legacy tools)");
            var lines = text.Split(new[] { "\r\n" }, StringSplitOptions.None);
            int begin = Array.FindIndex(lines, l => l.Contains("SecurityGuard BEGIN"));
            int end = Array.FindIndex(lines, l => l.Contains("SecurityGuard END"));
            Assert.True(begin >= 0 && end > begin, "markers present");
            for (int i = begin + 1; i < end; i++)
                if (lines[i].Trim().Length > 0 && !lines[i].TrimStart().StartsWith("#"))
                    Assert.Contains("#SG-managed", lines[i], "every managed entry is tagged: " + lines[i]);
            // emulate: findstr /v /c:"SecurityGuard BEGIN" /c:"SecurityGuard END" /c:"#SG-managed"
            var kept = lines.Where(l => !l.Contains("SecurityGuard BEGIN") && !l.Contains("SecurityGuard END") && !l.Contains("#SG-managed")).ToList();
            string stripped = string.Join("\r\n", kept);
            string original = OriginalHosts.TrimEnd('\r', '\n');
            Assert.True(stripped.Replace("\r\n\r\n", "\r\n").TrimEnd('\r', '\n').Contains(original), "foreign lines survive the cmd rescue");
            Assert.NotContains("0.0.0.0", stripped, "no blocking entry survives the cmd rescue");
        }

        [Test]
        public static void Offline_pin_reset_needs_the_recovery_number_and_a_strong_pin()
        {
            string dir = TempDir.Create();
            try
            {
                string path = Path.Combine(dir, "auth.json");
                var auth = new AuthStore(path, null, PinHasher.DefaultIterations);
                Assert.Null(auth.SetPin("482913"), "initial pin");
                var wrong = OfflineTools.ResetPinOffline(path, "000000", "735184");
                Assert.False(wrong.Ok, "wrong recovery number refused");
                var weak = OfflineTools.ResetPinOffline(path, AppInfo.DefaultRecoveryCode, "123456");
                Assert.False(weak.Ok, "weak new pin refused");
                var ok = OfflineTools.ResetPinOffline(path, AppInfo.DefaultRecoveryCode, "735184");
                Assert.True(ok.Ok, "reset with recovery number: " + ok.MessageAr);
                var check = new AuthStore(path, null, PinHasher.DefaultIterations);
                Assert.True(check.VerifyPin("735184").Ok, "new pin works");
                Assert.False(check.VerifyPin("482913").Ok, "old pin no longer works");
                Assert.NotContains("735184", File.ReadAllText(path), "pin is not stored in clear text");
            }
            finally { TempDir.Delete(dir); }
        }

        [Test]
        public static void Manual_exe_rule_blocks_only_that_program_and_validates()
        {
            var rule = AppRuleFactory.FromExecutable(@"C:\Users\child\Downloads\game\game.exe", null, DateTime.UtcNow);
            Assert.Equal(AppKinds.Executable, rule.Kind, "kind");
            Assert.Null(rule.InstallRoot, "never a whole folder");
            var s = DefaultSites.CreateDefaultSettings();
            s.ProtectedUsers.Add(new ProtectedUser { Sid = Sid, Name = "child" });
            s.Apps.Enabled = true;
            s.Apps.Rules.Add(rule);
            var prot = new ProtectedComponents(s.ApprovedRemoteTools, null);
            Assert.False(SettingsValidator.Validate(s, prot).HasErrors, "rule is valid");
            var m = new AppMatcher(new[] { rule }, prot, false, null);
            Assert.True(m.Evaluate(new ProcessFacts { ImagePath = @"C:\Users\child\Downloads\game\game.exe", OwnerSid = Sid }).Block, "that program blocked");
            Assert.False(m.Evaluate(new ProcessFacts { ImagePath = @"C:\Users\child\Downloads\game\launcher.exe", OwnerSid = Sid }).Block, "neighbour not blocked");
            Assert.False(m.Evaluate(new ProcessFacts { ImagePath = @"C:\Windows\explorer.exe", OwnerSid = Sid }).Block, "windows not blocked");
            var same = AppRuleFactory.FromExecutable(@"C:\USERS\child\Downloads\game\GAME.exe", null, DateTime.UtcNow);
            Assert.Equal(rule.Id, same.Id, "same file gives same id (no duplicates)");
        }

        [Test]
        public static void Rule_from_installed_app_never_carries_both_package_and_folder()
        {
            var store = new InstalledApp { Id = "pkg:x", Name = "TikTok", Kind = AppKinds.Packaged, PackageFamilyName = "BytedancePte.Ltd.TikTok_6yccndn6064se", InstallRoot = @"C:\Program Files\WindowsApps\x", Blockable = true };
            var r1 = AppRuleFactory.FromInstalledApp(store, DateTime.UtcNow);
            Assert.Null(r1.InstallRoot, "packaged rule has no folder");
            Assert.Equal(0, r1.ExecutablePaths.Count, "packaged rule has no exe paths");
            var win = new InstalledApp { Id = "w:x", Name = "Discord", Kind = AppKinds.Win32, InstallRoot = @"C:\Users\child\AppData\Local\Discord", MainExe = @"C:\Users\child\AppData\Local\Discord\Update.exe", ExeNames = new List<string> { "Discord.exe" }, Blockable = true };
            var r2 = AppRuleFactory.FromInstalledApp(win, DateTime.UtcNow);
            Assert.Null(r2.PackageFamilyName, "win32 rule has no package");
            Assert.True(r2.ExeNames.Contains("Discord.exe"), "exe names copied");
        }
    }
}

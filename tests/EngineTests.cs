using System;
using System.Collections.Generic;
using System.Linq;
using SecurityGuard.Common;
using SecurityGuard.Engine;

namespace SecurityGuard.Tests
{
    /// <summary>Transaction engine: apply / verify / rollback / safe mode / ownership.</summary>
    public static class EngineTests
    {
        const string Sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";

        class Rig
        {
            public MemoryRegistry Reg = new MemoryRegistry();
            public MemoryHostsFile Hosts = new MemoryHostsFile { Content = "127.0.0.1 localhost\r\n# keep me\r\n" };
            public MemoryEngineStateStore Store = new MemoryEngineStateStore();
            public AppEnforcerState Enforcer = new AppEnforcerState();
            public PolicyEngine Engine;
            public Rig(bool userLoaded)
            {
                if (userLoaded) Reg.LoadedSids.Add(Sid);
                Engine = new PolicyEngine(Reg, Hosts, Store, Enforcer);
            }
            public DesiredState Plan(GuardSettings s)
            {
                return PolicyPlanner.Plan(s, new PlanContext { IsUserHiveLoaded = sid => Reg.IsUserHiveLoaded(sid) });
            }
        }

        static GuardSettings Settings()
        {
            var s = DefaultSites.CreateDefaultSettings();
            s.ProtectedUsers.Add(new ProtectedUser { Sid = Sid, Name = "child" });
            return s;
        }

        [Test]
        public static void Defaults_apply_nothing()
        {
            var rig = new Rig(true);
            var s = Settings();
            var d = rig.Plan(s);
            Assert.Equal(0, d.Scalars.Count, "no scalar policies by default");
            Assert.Equal(0, d.Lists.Count, "no list policies by default");
            Assert.Equal(0, d.AppRules.Count, "no app rules by default");
            var o = rig.Engine.Apply(d, 1);
            Assert.True(o.Success, "apply of empty state");
            Assert.Equal(0, rig.Reg.SetCount, "registry untouched");
        }

        [Test]
        public static void App_switch_on_without_selection_blocks_nothing()
        {
            var rig = new Rig(true);
            var s = Settings();
            s.Apps.Enabled = true;   // global switch only
            var o = rig.Engine.Apply(rig.Plan(s), 1);
            Assert.True(o.Success, "apply");
            Assert.Equal(0, rig.Enforcer.CurrentRules.Count, "enforcer has zero rules");
            var m = new AppMatcher(rig.Enforcer.CurrentRules, new ProtectedComponents(s.ApprovedRemoteTools, null), false, null);
            foreach (var exe in new[] { @"C:\Program Files\Google\Chrome\Application\chrome.exe", @"C:\Games\game.exe", @"C:\Users\child\AppData\Local\Discord\app-1.0\Discord.exe" })
                Assert.False(m.Evaluate(new ProcessFacts { ImagePath = exe, OwnerSid = Sid }).Block, "nothing blocked: " + exe);
        }

        [Test]
        public static void Websites_apply_and_verify_then_disable_removes_only_ours()
        {
            var rig = new Rig(true);
            // A foreign (other admin) policy that must survive everything.
            rig.Reg.SetValue(Hive.LocalMachine, @"Software\Policies\Google\Chrome", "HomepageLocation", RegValue.Str("https://school.example"));
            rig.Reg.SetValue(Hive.LocalMachine, @"Software\Policies\Mozilla\Firefox\WebsiteFilter\Block", "1", RegValue.Str("*://*.foreign.example/*"));
            var s = Settings();
            s.Websites.Enabled = true;
            var o = rig.Engine.Apply(rig.Plan(s), 1);
            Assert.True(o.Success, "apply websites: " + string.Join(" | ", o.Problems));
            var chrome = rig.Reg.GetValueNames(Hive.Users, Sid + @"\Software\Policies\Google\Chrome\URLBlocklist");
            Assert.True(chrome.Length > 40, "chrome list written");
            var ff = rig.Reg.GetValueNames(Hive.LocalMachine, @"Software\Policies\Mozilla\Firefox\WebsiteFilter\Block");
            Assert.Equal("*://*.foreign.example/*", rig.Reg.GetValue(Hive.LocalMachine, @"Software\Policies\Mozilla\Firefox\WebsiteFilter\Block", "1").Text, "foreign firefox entry keeps #1");
            Assert.True(ff.Length > 40, "firefox entries appended");

            s.Websites.Enabled = false;
            o = rig.Engine.Apply(rig.Plan(s), 2);
            Assert.True(o.Success, "disable websites");
            Assert.Equal(0, rig.Reg.GetValueNames(Hive.Users, Sid + @"\Software\Policies\Google\Chrome\URLBlocklist").Length, "chrome list removed");
            Assert.False(rig.Reg.KeyExists(Hive.Users, Sid + @"\Software\Policies\Google\Chrome\URLBlocklist"), "created key removed");
            Assert.Equal(1, rig.Reg.GetValueNames(Hive.LocalMachine, @"Software\Policies\Mozilla\Firefox\WebsiteFilter\Block").Length, "only foreign firefox entry left");
            Assert.Equal("https://school.example", rig.Reg.GetValue(Hive.LocalMachine, @"Software\Policies\Google\Chrome", "HomepageLocation").Text, "foreign chrome policy intact");
            Assert.Equal(0, rig.Store.Ledger.Values.Count, "ledger empty");
        }

        [Test]
        public static void Browsers_are_notified_after_commit_and_removal()
        {
            var rig = new Rig(true);
            int notified = 0;
            rig.Engine.PoliciesChanged = () => notified++;
            var s = Settings();
            s.Websites.Enabled = true;
            var o = rig.Engine.Apply(rig.Plan(s), 1);
            Assert.True(o.Success, "apply");
            Assert.Equal(0, notified, "not notified before the settings are committed");
            rig.Engine.Commit(o.TxId);
            Assert.Equal(1, notified, "notified after commit");
            rig.Engine.RemoveAllOwned();
            Assert.Equal(2, notified, "notified after removal (rescue/uninstall)");
            rig.Engine.PoliciesChanged = () => { throw new InvalidOperationException("refresh failed"); };
            o = rig.Engine.Apply(rig.Plan(s), 2);
            rig.Engine.Commit(o.TxId);   // a failing notification must never break saving
            Assert.True(rig.Reg.GetValueNames(Hive.Users, Sid + @"\Software\Policies\Google\Chrome\URLBlocklist").Length > 0, "policy stays applied");
        }

        [Test]
        public static void Foreign_scalar_is_never_overwritten()
        {
            var rig = new Rig(true);
            rig.Reg.SetValue(Hive.LocalMachine, PolicyPlanner.InstallerKey, "DisableMSI", RegValue.Dword(0)); // other admin explicitly allows MSI
            var s = Settings();
            s.Install.BlockSoftwareInstall = true;
            var o = rig.Engine.Apply(rig.Plan(s), 1);
            Assert.True(o.Success, "apply");
            Assert.Equal(0L, rig.Reg.GetValue(Hive.LocalMachine, PolicyPlanner.InstallerKey, "DisableMSI").Number, "foreign value kept");
            Assert.True(o.Warnings.Any(w => w.Contains("DisableMSI")), "conflict reported");
            Assert.True(o.Features.Any(f => f.Feature == "install.msi" && f.State == "conflict"), "feature marked conflict");
            s.Install.BlockSoftwareInstall = false;
            rig.Engine.Apply(rig.Plan(s), 2);
            Assert.NotNull(rig.Reg.GetValue(Hive.LocalMachine, PolicyPlanner.InstallerKey, "DisableMSI"), "foreign value still there after disabling");
        }

        [Test]
        public static void Apply_failure_rolls_back_to_exact_previous_state()
        {
            var rig = new Rig(true);
            var s = Settings();
            s.Websites.Enabled = true;
            Assert.True(rig.Engine.Apply(rig.Plan(s), 1).Success, "first apply");
            var before = Json.Serialize(rig.Reg.Keys.OrderBy(k => k.Key).Select(k => new { k.Key, V = k.Value.Values.OrderBy(v => v.Key).Select(v => v.Key + "=" + v.Value) }));
            var ledgerBefore = Json.Serialize(rig.Store.Ledger.Values);

            s.Install.BlockSoftwareInstall = true;
            s.Websites.Sites[0].Enabled = false;
            rig.Reg.FailSet = (key, name) => key.Contains(@"Windows\Appx");   // fail in the middle
            var o = rig.Engine.Apply(rig.Plan(s), 2);
            Assert.False(o.Success, "apply must fail");
            Assert.True(o.RolledBack, "rolled back");
            Assert.False(o.SafeMode, "no safe mode needed");
            rig.Reg.FailSet = null;
            var after = Json.Serialize(rig.Reg.Keys.OrderBy(k => k.Key).Select(k => new { k.Key, V = k.Value.Values.OrderBy(v => v.Key).Select(v => v.Key + "=" + v.Value) }));
            Assert.Equal(before, after, "registry identical to before the failed save");
            Assert.Equal(ledgerBefore, Json.Serialize(rig.Store.Ledger.Values), "ledger restored");
            Assert.Null(rig.Store.Journal, "journal cleared");
        }

        [Test]
        public static void Verify_failure_rolls_back()
        {
            var rig = new Rig(true);
            var s = Settings();
            s.Keywords.Enabled = true;
            rig.Reg.TamperRead = (key, name, v) => name == "ForceYouTubeRestrict" ? RegValue.Dword(0) : v; // value "does not stick"
            var o = rig.Engine.Apply(rig.Plan(s), 1);
            Assert.False(o.Success, "verify must fail");
            Assert.Equal("verify", o.Stage, "stage");
            Assert.True(o.RolledBack, "rolled back");
            rig.Reg.TamperRead = null;
            Assert.Equal(0, rig.Reg.CountValuesUnder(@"HKU\" + Sid + @"\Software\Policies"), "nothing left behind");
        }

        [Test]
        public static void Rollback_failure_enters_safe_mode_and_removes_everything_owned()
        {
            var rig = new Rig(true);
            var s = Settings();
            s.Websites.Enabled = true;
            s.Apps.Enabled = true;
            s.Apps.Rules.Add(new AppRule { Id = "a1", DisplayName = "Game", Kind = AppKinds.Executable, ExecutablePaths = { @"C:\Games\game.exe" }, ExeNames = { "game.exe" } });
            Assert.True(rig.Engine.Apply(rig.Plan(s), 1).Success, "first apply");
            Assert.Equal(1, rig.Enforcer.CurrentRules.Count, "rule active");

            // Second save: websites off (our list entries get deleted first), keywords on.
            // Writing an Edge scalar fails -> rollback must re-create Firefox item "1" -> that also fails.
            s.Keywords.Enabled = true;
            s.Websites.Enabled = false;
            rig.Reg.FailSet = (key, name) => (key.Contains("Edge") && name == "ForceYouTubeRestrict") || (key.Contains(@"Mozilla\Firefox\WebsiteFilter") && name == "1");
            var o = rig.Engine.Apply(rig.Plan(s), 2);
            Assert.False(o.Success, "must fail");
            Assert.True(o.SafeMode, "safe mode: " + string.Join(" | ", o.Problems));
            Assert.Equal(0, rig.Enforcer.CurrentRules.Count, "app blocking off (fail open)");
            rig.Reg.FailSet = null;
            int remaining = rig.Reg.CountValuesUnder(@"HKU\" + Sid + @"\Software\Policies");
            Assert.Equal(0, remaining, "no owned user policies left");
        }

        [Test]
        public static void Crash_during_save_is_recovered_at_startup()
        {
            var rig = new Rig(true);
            var s = Settings();
            s.Websites.Enabled = true;
            Assert.True(rig.Engine.Apply(rig.Plan(s), 1).Success, "first apply");
            rig.Engine.Commit(null);
            var snapshotBefore = rig.Reg.CountValuesUnder("HK");

            s.Install.BlockSoftwareInstall = true;
            s.Websites.Sites.ForEach(x => x.Enabled = false);
            rig.Engine.CrashAfterWrites = 5;
            Assert.Throws<SimulatedCrashException>(() => rig.Engine.Apply(rig.Plan(s), 2), "simulated crash");
            Assert.NotNull(rig.Store.Journal, "journal left behind by the crash");

            // "service restarts": new engine instance over the same registry/store, settings revision is still 1
            var engine2 = new PolicyEngine(rig.Reg, rig.Hosts, rig.Store, new AppEnforcerState());
            var rec = engine2.RecoverInterruptedTransaction(1);
            Assert.True(rec.HadJournal && rec.Restored, "restored: " + rec.MessageAr);
            Assert.Null(rig.Store.Journal, "journal cleared");
            Assert.Equal(snapshotBefore, rig.Reg.CountValuesUnder("HK"), "registry back to the committed state");
        }

        [Test]
        public static void Committed_journal_is_not_rolled_back()
        {
            var rig = new Rig(true);
            var s = Settings();
            s.Websites.Enabled = true;
            var o = rig.Engine.Apply(rig.Plan(s), 7);
            Assert.True(o.Success, "apply");
            // crash between "settings saved" and "journal cleared": settings revision == 7
            var rec = new PolicyEngine(rig.Reg, rig.Hosts, rig.Store, rig.Enforcer).RecoverInterruptedTransaction(7);
            Assert.True(rec.WasCommitted, "treated as committed");
            Assert.True(rig.Reg.GetValueNames(Hive.Users, Sid + @"\Software\Policies\Google\Chrome\URLBlocklist").Length > 0, "policies kept");
        }

        [Test]
        public static void User_not_signed_in_is_deferred_not_failed()
        {
            var rig = new Rig(false);
            var s = Settings();
            s.Websites.Enabled = true;
            var o = rig.Engine.Apply(rig.Plan(s), 1);
            Assert.True(o.Success, "apply succeeds");
            Assert.True(o.Features.Any(f => f.State == "pending-logon"), "reported as pending sign-in");
            Assert.True(rig.Reg.CountValuesUnder(@"HKLM\Software\Policies\Mozilla") > 0, "machine-wide part applied");
        }

        [Test]
        public static void Hosts_section_only_touches_marked_lines()
        {
            var rig = new Rig(true);
            var s = Settings();
            s.Websites.Enabled = true;
            s.Websites.HostsLayer = true;
            Assert.True(rig.Engine.Apply(rig.Plan(s), 1).Success, "apply hosts");
            Assert.Contains("0.0.0.0 facebook.com", rig.Hosts.Content, "entry added");
            Assert.Contains("# keep me", rig.Hosts.Content, "foreign line kept");
            Assert.NotContains("0.0.0.0 notfacebook.com", rig.Hosts.Content, "no look-alike");
            s.Websites.HostsLayer = false;
            Assert.True(rig.Engine.Apply(rig.Plan(s), 2).Success, "remove hosts layer");
            Assert.Equal("127.0.0.1 localhost\r\n# keep me\r\n", rig.Hosts.Content, "hosts restored byte-for-byte");
        }

        [Test]
        public static void Remove_all_owned_keeps_foreign_and_reports()
        {
            var rig = new Rig(true);
            rig.Reg.SetValue(Hive.Users, Sid + @"\Software\Policies\Google\Chrome", "BookmarkBarEnabled", RegValue.Dword(1));
            var s = Settings();
            s.Websites.Enabled = true; s.Keywords.Enabled = true; s.Install.BlockSoftwareInstall = true; s.Install.BlockBrowserExtensions = true;
            Assert.True(rig.Engine.Apply(rig.Plan(s), 1).Success, "apply all");
            var rep = rig.Engine.RemoveAllOwned();
            Assert.True(rep.Ok, "removal ok: " + string.Join(",", rep.Remaining));
            Assert.Equal(1, rig.Reg.CountValuesUnder(@"HKU\" + Sid), "only the foreign value remains");
            Assert.Equal(0, rig.Reg.CountValuesUnder(@"HKLM\Software\Policies"), "machine policies cleaned");
        }

        [Test]
        public static void Planner_never_emits_wildcard_url_entries()
        {
            var s = Settings();
            s.Websites.Enabled = true;
            s.Websites.Sites.Add(new SiteEntry { Id = "bad", Name = "bad", Domains = { "*" } });
            var d = PolicyPlanner.Plan(s, new PlanContext { IsUserHiveLoaded = x => true });
            Assert.False(d.Lists.Any(l => l.Entries.Contains("*") && !l.Key.EndsWith("ExtensionInstallBlocklist")), "no '*' URL entry");
            // and the engine refuses one even if a buggy planner produced it
            var rig = new Rig(true);
            var evil = new DesiredState();
            evil.Lists.Add(new ListPolicy { Hive = Hive.Users, Key = Sid + @"\Software\Policies\Google\Chrome\URLBlocklist", Entries = { "*" } });
            var o = rig.Engine.Apply(evil, 1);
            Assert.False(o.Success, "refused");
            Assert.Equal(0, rig.Reg.SetCount, "nothing written");
        }

        [Test]
        public static void Engine_refuses_policies_outside_catalog()
        {
            var rig = new Rig(true);
            var evil = new DesiredState();
            evil.Scalars.Add(new ScalarPolicy { Hive = Hive.LocalMachine, Key = @"Software\Microsoft\Windows\CurrentVersion\Policies\System", Name = "EnableLUA", Value = RegValue.Dword(0) });
            var o = rig.Engine.Apply(evil, 1);
            Assert.False(o.Success, "refused");
            Assert.Equal(0, rig.Reg.SetCount, "nothing written");
        }

        [Test]
        public static void Firefox_list_renumbered_when_our_item_1_is_removed()
        {
            var rig = new Rig(true);
            var s = Settings();
            s.Websites.Enabled = true;
            s.Websites.Sites.ForEach(x => x.Enabled = x.Id == "site-kick");
            Assert.True(rig.Engine.Apply(rig.Plan(s), 1).Success, "apply");
            // another admin appends after us
            rig.Reg.SetValue(Hive.LocalMachine, @"Software\Policies\Mozilla\Firefox\WebsiteFilter\Block", "2", RegValue.Str("*://*.other.example/*"));
            s.Websites.Enabled = false;
            var o = rig.Engine.Apply(rig.Plan(s), 2);
            Assert.True(o.Success, "disable");
            Assert.Equal("*://*.other.example/*", rig.Reg.GetValue(Hive.LocalMachine, @"Software\Policies\Mozilla\Firefox\WebsiteFilter\Block", "1").Text, "foreign item moved to #1 so Firefox keeps reading it");
        }

        [Test]
        public static void Extensions_policy_keeps_existing_extensions_allowed()
        {
            var rig = new Rig(true);
            var s = Settings();
            s.Install.BlockBrowserExtensions = true;
            s.Install.AllowedExtensions.Add(new AllowedExtension { Browser = Browsers.Chrome, ExtensionId = "cjpalhdlnbpafiamejdnhcphjbkeiagm", Name = "uBlock Origin" });
            s.Install.AllowedExtensions.Add(new AllowedExtension { Browser = Browsers.Firefox, ExtensionId = "uBlock0@raymondhill.net", Name = "uBlock Origin" });
            Assert.True(rig.Engine.Apply(rig.Plan(s), 1).Success, "apply");
            Assert.Equal("cjpalhdlnbpafiamejdnhcphjbkeiagm", rig.Reg.GetValue(Hive.Users, Sid + @"\Software\Policies\Google\Chrome\ExtensionInstallAllowlist", "1").Text, "allowlisted");
            string ffJson = rig.Reg.GetValue(Hive.LocalMachine, PolicyPlanner.FirefoxKey, "ExtensionSettings").Text;
            Assert.Contains("uBlock0@raymondhill.net", ffJson, "firefox allow entry");
            Assert.Contains("blocked_install_message", ffJson, "custom block message");
        }
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Threading;
using SecurityGuard.Common;
using SecurityGuard.Engine;

namespace SecurityGuard.Tests
{
    /// <summary>Service controller: save flow, PIN, recovery, rescue, pause, authorisation of local vs. network callers.</summary>
    public static class ControllerTests
    {
        public const string Sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
        public const string Pin = "482913";

        public class TestHost : IGuardHost
        {
            public List<BlockEvent> Fallbacks = new List<BlockEvent>();
            public bool DryRun { get { return true; } }
            public string EnforcementMode { get { return "test"; } }
            public InventoryResult BuildInventory(ProtectedComponents prot, List<ProtectedUser> users) { return new InventoryResult(); }
            public ExtensionsResult BuildExtensions(List<ProtectedUser> users) { return new ExtensionsResult(); }
            public List<LocalUser> ListUsers(string callerSid) { return new List<LocalUser> { new LocalUser { Sid = Sid, Name = "child", SignedIn = true } }; }
            public bool IsUserAdmin(string sid) { return false; }
            public List<string> FindRunningMatches(AppMatcher matcher, HashSet<string> sids) { return new List<string>(); }
            public Dictionary<string, List<string>> InstallerFolders(IEnumerable<ProtectedUser> users) { return new Dictionary<string, List<string>>(); }
            public void ShowBlockFallback(BlockEvent e) { Fallbacks.Add(e); }
        }

        public class Rig : IDisposable
        {
            public string Dir = TempDir.Create();
            public MemoryRegistry Reg = new MemoryRegistry();
            public MemoryHostsFile Hosts = new MemoryHostsFile { Content = "127.0.0.1 localhost\r\n" };
            public MemoryEngineStateStore State = new MemoryEngineStateStore();
            public TestHost Host = new TestHost();
            public DateTime Now = new DateTime(2026, 12, 10, 10, 0, 0, DateTimeKind.Utc);
            public GuardController Ctl;
            public PolicyEngine Engine;
            public AppEnforcerState Enforcer;

            public Rig() { Reg.LoadedSids.Add(Sid); Boot(); }

            /// <summary>(Re)creates the controller on the same disk/registry state = service restart.</summary>
            public void Boot()
            {
                Enforcer = new AppEnforcerState();
                Engine = new PolicyEngine(Reg, Hosts, State, Enforcer);
                var store = new SettingsStore(Path.Combine(Dir, "settings.json"), Path.Combine(Dir, "lkg.json"));
                var auth = new AuthStore(Path.Combine(Dir, "auth.json"), () => Now, 1000);
                var paired = new PairedDeviceStore(Path.Combine(Dir, "pairings.json"));
                Ctl = new GuardController(Reg, Engine, Enforcer, store, auth, paired, Host, () => Now, null,
                                          Path.Combine(Dir, "safemode.json"), Path.Combine(Dir, "rescue.flag"));
                Ctl.Start();
            }

            public int OwnedValueCount { get { return Reg.Keys.Sum(k => k.Value.Values.Count); } }

            public static CallerContext Ui(int session) { return new CallerContext { Source = "pipe", SessionId = session, UserSid = Sid }; }
            public static CallerContext Admin(int session) { return new CallerContext { Source = "pipe", SessionId = session, UserSid = Sid, IsElevatedAdmin = true }; }
            public static CallerContext Net(string parentId) { return new CallerContext { Source = "net", ParentId = parentId, SessionId = -1 }; }

            public Response Call(string op, object body, CallerContext c, string token)
            {
                return Ctl.Handle(new Request { Id = Guid.NewGuid().ToString("N"), Op = op, Body = body == null ? null : Json.Serialize(body), Token = token }, c);
            }

            public string SetPinAndLogin()
            {
                var r = Call(Ops.InitialSetPin, new PinChangeBody { NewPin = Pin }, Admin(1), null);
                Assert.True(r.Ok, "initial pin: " + r.MessageAr);
                return Login(Pin, 1);
            }

            public string Login(string pin, int session)
            {
                var r = Call(Ops.Login, new LoginBody { Pin = pin }, Ui(session), null);
                Assert.True(r.Ok, "login: " + r.MessageAr);
                return r.BodyAs<LoginResult>().Token;
            }

            public GuardSettings Settings(string token) { return Call(Ops.GetSettings, null, Ui(1), token).BodyAs<GuardSettings>(); }

            public TxResult Save(string token, GuardSettings s, bool ack)
            {
                var r = Call(Ops.SaveSettings, new SaveBody { Settings = s, ExpectedRevision = s.Revision, AcknowledgeWarnings = ack }, Ui(1), token);
                return r.BodyAs<TxResult>();
            }

            public void Dispose() { TempDir.Delete(Dir); }
        }

        static GuardSettings WithWebsites(GuardSettings s)
        {
            if (!s.ProtectedUsers.Any()) s.ProtectedUsers.Add(new ProtectedUser { Sid = Sid, Name = "child" });
            s.Websites.Enabled = true;
            return s;
        }

        [Test]
        public static void First_start_saves_defaults_and_blocks_nothing()
        {
            using (var rig = new Rig())
            {
                var st = rig.Ctl.GetStatus();
                Assert.Equal(1L, st.Revision, "defaults committed as revision 1");
                Assert.Equal(0, rig.OwnedValueCount, "no registry value written");
                Assert.False(st.WebsitesEnabled || st.AppsEnabled || st.KeywordsEnabled || st.InstallBlocked || st.ExtensionsBlocked, "every feature off");
                Assert.True(st.BlockedSiteCount >= 17, "ready-made site list present (but inactive)");
                Assert.True(File.Exists(Path.Combine(rig.Dir, "settings.json")), "settings saved");
                Assert.Equal(0, rig.Ctl.CurrentMatcher.RuleCount, "matcher has no rules");
            }
        }

        [Test]
        public static void Pin_login_is_throttled_and_token_is_bound_to_the_session()
        {
            using (var rig = new Rig())
            {
                Assert.Equal(ErrorCodes.PinNotSet, rig.Call(Ops.Login, new LoginBody { Pin = Pin }, Rig.Ui(1), null).Code, "no pin yet");
                Assert.Equal(ErrorCodes.NotElevated, rig.Call(Ops.InitialSetPin, new PinChangeBody { NewPin = Pin }, Rig.Ui(1), null).Code, "initial pin needs UAC");
                string tok = rig.SetPinAndLogin();
                Assert.Equal(ErrorCodes.NotAuthorized, rig.Call(Ops.InitialSetPin, new PinChangeBody { NewPin = "715264" }, Rig.Admin(1), null).Code, "initial pin only once");
                Assert.True(rig.Call(Ops.GetSettings, null, Rig.Ui(1), tok).Ok, "token works in its session");
                Assert.Equal(ErrorCodes.NotAuthorized, rig.Call(Ops.GetSettings, null, Rig.Ui(2), tok).Code, "token refused from another session");
                Assert.Equal(ErrorCodes.NotAuthorized, rig.Call(Ops.GetSettings, null, Rig.Ui(1), null).Code, "no token, no settings");
                for (int i = 0; i < 4; i++) Assert.Equal(ErrorCodes.PinWrong, rig.Call(Ops.Login, new LoginBody { Pin = "000001" }, Rig.Ui(1), null).Code, "wrong pin " + i);
                var th = rig.Call(Ops.Login, new LoginBody { Pin = "000001" }, Rig.Ui(1), null);
                Assert.True(th.Code == ErrorCodes.PinThrottled || th.Code == ErrorCodes.PinWrong, "5th wrong");
                var blocked = rig.Call(Ops.Login, new LoginBody { Pin = Pin }, Rig.Ui(1), null);
                Assert.Equal(ErrorCodes.PinThrottled, blocked.Code, "even the right pin waits during the delay");
                Assert.True(blocked.RetryAfterSeconds > 0 && blocked.RetryAfterSeconds <= AttemptThrottle.MaxDelaySeconds, "finite delay");
                rig.Now = rig.Now.AddSeconds(blocked.RetryAfterSeconds + 1);
                Assert.True(rig.Call(Ops.Login, new LoginBody { Pin = Pin }, Rig.Ui(1), null).Ok, "after the delay the right pin works (no permanent lock)");
                rig.Now = rig.Now.AddMinutes(GuardController.TokenMinutes + 1);
                Assert.Equal(ErrorCodes.NotAuthorized, rig.Call(Ops.GetSettings, null, Rig.Ui(1), tok).Code, "token expires");
            }
        }

        [Test]
        public static void Save_needs_current_revision_and_confirmation_of_warnings()
        {
            using (var rig = new Rig())
            {
                string tok = rig.SetPinAndLogin();
                var s = rig.Settings(tok);
                long rev = s.Revision;
                s.ProtectedUsers.Add(new ProtectedUser { Sid = Sid, Name = "child" });
                s.Keywords.Enabled = true;
                s.Keywords.Words.Add(new KeywordEntry { Id = "w-chat", Text = "chat", CategoryId = DefaultKeywords.CatRandomChat });

                var stale = Json.Clone(s); stale.Revision = rev - 1;
                Assert.Equal(ErrorCodes.RevisionConflict, rig.Save(tok, stale, true).Code, "stale revision refused");
                var r = rig.Save(tok, s, false);
                Assert.Equal(ErrorCodes.NeedsConfirmation, r.Code, "general word needs confirmation");
                Assert.True(r.Issues.Any(i => i.Severity == "warning"), "warning returned to the UI");
                Assert.Equal(rev, rig.Ctl.GetStatus().Revision, "nothing saved");
                Assert.Equal(0, rig.OwnedValueCount, "nothing applied");
                r = rig.Save(tok, s, true);
                Assert.True(r.Success, "saved after confirmation: " + r.MessageAr);
                Assert.Equal(rev + 1, r.ConfirmedRevision, "confirmed revision");
                Assert.True(r.Features.Count > 0, "per-feature state returned");
                Assert.True(rig.OwnedValueCount > 0, "SafeSearch policies written");
            }
        }

        [Test]
        public static void Validation_error_changes_nothing()
        {
            using (var rig = new Rig())
            {
                string tok = rig.SetPinAndLogin();
                var s = WithWebsites(rig.Settings(tok));
                s.Apps.Enabled = true;
                s.Apps.Rules.Add(new AppRule { Id = "bad", DisplayName = "Explorer", Kind = AppKinds.Win32, ExecutablePaths = { @"C:\Windows\explorer.exe" }, ExeNames = { "explorer.exe" } });
                var r = rig.Save(tok, s, true);
                Assert.Equal(ErrorCodes.Validation, r.Code, "rule against Windows refused");
                Assert.True(r.Issues.Any(i => i.Severity == "error" && i.ItemId == "bad"), "issue points at the rule");
                Assert.Equal(0, rig.OwnedValueCount, "websites were not applied either (all-or-nothing)");
            }
        }

        [Test]
        public static void Failed_save_keeps_previous_settings_and_reports_rollback()
        {
            using (var rig = new Rig())
            {
                string tok = rig.SetPinAndLogin();
                var s = WithWebsites(rig.Settings(tok));
                long rev = s.Revision;
                rig.Reg.FailSet = (key, name) => key.Contains(@"Mozilla\Firefox");
                var r = rig.Save(tok, s, true);
                rig.Reg.FailSet = null;
                Assert.False(r.Success, "save failed");
                Assert.Equal(ErrorCodes.RolledBack, r.Code, "reported as rolled back");
                Assert.True(r.RolledBack, "flag");
                Assert.Equal(rev, rig.Ctl.GetStatus().Revision, "revision unchanged");
                Assert.False(rig.Settings(tok).Websites.Enabled, "settings unchanged");
                Assert.Equal(0, rig.OwnedValueCount, "registry back to the previous (empty) state");
                Assert.False(rig.Ctl.GetStatus().LastApplySuccess, "status shows the failure");
                rig.Boot();
                Assert.Equal(rev, rig.Ctl.GetStatus().Revision, "after restart still the previous revision");
                Assert.Equal(0, rig.OwnedValueCount, "after restart nothing applied");
            }
        }

        [Test]
        public static void Recovery_needs_uac_and_code_and_keeps_settings()
        {
            using (var rig = new Rig())
            {
                string tok = rig.SetPinAndLogin();
                Assert.True(rig.Save(tok, WithWebsites(rig.Settings(tok)), true).Success, "websites on");
                long rev = rig.Ctl.GetStatus().Revision;
                int values = rig.OwnedValueCount;

                var body = new RecoveryBody { RecoveryCode = AppInfo.DefaultRecoveryCode, NewPin = "759301" };
                Assert.Equal(ErrorCodes.NotElevated, rig.Call(Ops.RecoveryResetPin, body, Rig.Ui(1), null).Code, "code alone is not enough");
                Assert.Equal(ErrorCodes.NotAuthorized, rig.Call(Ops.RecoveryResetPin, body, Rig.Net("p1"), null).Code, "never over the network");
                Assert.Equal(ErrorCodes.RecoveryCodeWrong, rig.Call(Ops.RecoveryResetPin, new RecoveryBody { RecoveryCode = "111111", NewPin = "759301" }, Rig.Admin(1), null).Code, "UAC alone is not enough");
                Assert.Equal(ErrorCodes.PinFormat, rig.Call(Ops.RecoveryResetPin, new RecoveryBody { RecoveryCode = AppInfo.DefaultRecoveryCode, NewPin = "123456" }, Rig.Admin(1), null).Code, "weak new pin refused");
                Assert.True(rig.Call(Ops.RecoveryResetPin, body, Rig.Admin(1), null).Ok, "UAC + code resets the pin");
                Assert.Equal(ErrorCodes.NotAuthorized, rig.Call(Ops.GetSettings, null, Rig.Ui(1), tok).Code, "old sessions closed");
                Assert.Equal(ErrorCodes.PinWrong, rig.Call(Ops.Login, new LoginBody { Pin = Pin }, Rig.Ui(1), null).Code, "old pin no longer works");
                rig.Login("759301", 1);
                Assert.Equal(rev, rig.Ctl.GetStatus().Revision, "settings untouched");
                Assert.Equal(values, rig.OwnedValueCount, "policies untouched (no reset, no reboot)");
            }
        }

        [Test]
        public static void Rescue_removes_everything_and_survives_restart_until_admin_reenables()
        {
            using (var rig = new Rig())
            {
                string tok = rig.SetPinAndLogin();
                var s = WithWebsites(rig.Settings(tok));
                s.Websites.HostsLayer = true;
                Assert.True(rig.Save(tok, s, true).Success, "websites + hosts on");
                Assert.True(rig.OwnedValueCount > 0 && HostsSection.HasSection(rig.Hosts.Content), "applied");
                rig.Reg.SetValue(Hive.LocalMachine, @"Software\Policies\Google\Chrome", "HomepageLocation", RegValue.Str("https://school.example"));

                Assert.Equal(ErrorCodes.NotElevated, rig.Call(Ops.Rescue, null, Rig.Ui(1), tok).Code, "rescue needs UAC");
                var r = rig.Call(Ops.Rescue, null, Rig.Admin(1), null);
                Assert.True(r.Ok && r.BodyAs<RescueResult>().Success, "rescue ok");
                Assert.Equal(1, rig.OwnedValueCount, "only the foreign policy is left");
                Assert.False(HostsSection.HasSection(rig.Hosts.Content), "hosts section removed");
                Assert.Contains("localhost", rig.Hosts.Content, "foreign hosts lines kept");

                rig.Boot();
                Assert.True(rig.Ctl.GetStatus().RescueActive, "rescue survives restart");
                Assert.Equal(1, rig.OwnedValueCount, "restart does not re-apply");
                tok = rig.Login(Pin, 1);
                var t = rig.Call(Ops.RetryAfterSafeMode, null, Rig.Ui(1), tok).BodyAs<TxResult>();
                Assert.True(t.Success, "admin re-enables: " + t.MessageAr);
                Assert.False(rig.Ctl.GetStatus().RescueActive, "rescue cleared");
                Assert.True(rig.OwnedValueCount > 1 && HostsSection.HasSection(rig.Hosts.Content), "protection back");
            }
        }

        [Test]
        public static void Safe_mode_persists_and_fails_open_after_restart()
        {
            using (var rig = new Rig())
            {
                string tok = rig.SetPinAndLogin();
                var s = WithWebsites(rig.Settings(tok));
                s.Apps.Enabled = true;
                s.Apps.Rules.Add(new AppRule { Id = "a1", DisplayName = "Game", Kind = AppKinds.Executable, ExecutablePaths = { @"C:\Games\game.exe" }, ExeNames = { "game.exe" } });
                Assert.True(rig.Save(tok, s, true).Success, "websites + one app on");
                Assert.Equal(1, rig.Ctl.CurrentMatcher.RuleCount, "app rule active");

                // Next save: websites off, keywords on. Writing an Edge value fails, and the rollback
                // cannot re-create Firefox item "1" either -> the engine must fail open (safe mode).
                s = rig.Settings(tok);
                s.Websites.Enabled = false;
                s.Keywords.Enabled = true;
                rig.Reg.FailSet = (key, name) => (key.Contains("Edge") && name == "ForceYouTubeRestrict") || (key.Contains(@"Mozilla\Firefox\WebsiteFilter") && name == "1");
                var r = rig.Save(tok, s, true);
                rig.Reg.FailSet = null;
                Assert.False(r.Success, "failed");
                Assert.True(r.SafeMode, "safe mode reached");
                Assert.Equal(ErrorCodes.SafeMode, r.Code, "safe mode code");
                Assert.True(rig.Ctl.GetStatus().SafeMode, "status shows safe mode");
                Assert.Equal(0, rig.Ctl.CurrentMatcher.RuleCount, "app blocking stopped (fail open)");
                Assert.Equal(0, rig.Reg.CountValuesUnder(@"HKU\" + Sid + @"\Software\Policies"), "no owned user policy left");
                Assert.True(rig.Settings(tok).Websites.Enabled, "committed settings are still the previous ones");

                rig.Boot();
                Assert.True(rig.Ctl.GetStatus().SafeMode, "safe mode survives restart");
                Assert.Equal(0, rig.Ctl.CurrentMatcher.RuleCount, "still nothing blocked after restart");
                Assert.Equal(0, rig.Reg.CountValuesUnder(@"HKU\" + Sid + @"\Software\Policies"), "restart does not re-apply");
                tok = rig.Login(Pin, 1);
                var t = rig.Call(Ops.RetryAfterSafeMode, null, Rig.Ui(1), tok);
                Assert.True(t.Ok, "retry: " + t.MessageAr);
                Assert.False(rig.Ctl.GetStatus().SafeMode, "safe mode cleared after a verified apply");
                Assert.Equal(1, rig.Ctl.CurrentMatcher.RuleCount, "protection back");
            }
        }
        [Test]
        public static void Pause_removes_restrictions_and_resumes_automatically()
        {
            using (var rig = new Rig())
            {
                string tok = rig.SetPinAndLogin();
                Assert.True(rig.Save(tok, WithWebsites(rig.Settings(tok)), true).Success, "on");
                int on = rig.OwnedValueCount;
                var r = rig.Call(Ops.PauseProtection, new PauseBody { Minutes = 30 }, Rig.Ui(1), tok);
                Assert.True(r.Ok, "pause: " + r.MessageAr);
                Assert.Equal(0, rig.OwnedValueCount, "paused = nothing applied");
                Assert.False(rig.Ctl.GetStatus().ProtectionEnabled, "status paused");
                Assert.Equal(ErrorCodes.Validation, rig.Call(Ops.PauseProtection, new PauseBody { Minutes = 0 }, Rig.Ui(1), tok).Code, "invalid duration");
                rig.Now = rig.Now.AddMinutes(31);
                rig.Ctl.Maintenance();
                Assert.Equal(on, rig.OwnedValueCount, "resumed automatically");
                Assert.True(rig.Ctl.GetStatus().ProtectionEnabled, "status resumed");
                Assert.Null(rig.Ctl.CurrentSettings.PausedUntilUtc, "pause cleared");
            }
        }

        [Test]
        public static void Network_callers_are_limited_and_must_be_paired()
        {
            using (var rig = new Rig())
            {
                string tok = rig.SetPinAndLogin();
                Assert.Equal(ErrorCodes.NetUnknownParent, rig.Call(Ops.GetStatus, null, Rig.Net("p1"), null).Code, "unpaired parent refused");
                rig.Ctl.Paired.Add(new PairedDevice { ParentId = "p1", Name = "parent", PublicKey = "rsa:AA==:AQAB" });
                Assert.True(rig.Call(Ops.GetStatus, null, Rig.Net("p1"), null).Ok, "paired parent reads status");
                foreach (var op in new[] { Ops.Rescue, Ops.RecoveryResetPin, Ops.UninstallCleanup, Ops.StartPairing, Ops.DecidePairing, Ops.InitialSetPin, Ops.AuthorizeUiExit, Ops.Login })
                    Assert.Equal(ErrorCodes.NotAuthorized, rig.Call(op, null, Rig.Net("p1"), null).Code, "net cannot call " + op);
                var s = WithWebsites(rig.Call(Ops.GetSettings, null, Rig.Net("p1"), null).BodyAs<GuardSettings>());
                var r = rig.Call(Ops.SaveSettings, new SaveBody { Settings = s, ExpectedRevision = s.Revision, AcknowledgeWarnings = true }, Rig.Net("p1"), null);
                Assert.True(r.Ok, "paired parent saves");
                Assert.Equal(s.Revision + 1, r.BodyAs<TxResult>().ConfirmedRevision, "device confirms the new revision");
                Assert.Contains("parent:", rig.Ctl.CurrentSettings.SavedBy, "saved-by recorded");
                Assert.True(rig.Call(Ops.RevokeDevice, new RevokeBody { ParentId = "p1" }, Rig.Ui(1), tok).Ok, "local admin revokes");
                Assert.Equal(ErrorCodes.NetUnknownParent, rig.Call(Ops.GetStatus, null, Rig.Net("p1"), null).Code, "revoked parent refused");
            }
        }

        [Test]
        public static void Block_message_falls_back_when_no_tray_listens_and_is_deduplicated()
        {
            using (var rig = new Rig())
            {
                var seen = new List<GuardEvent>();
                rig.Ctl.EventRaised += e => { if (e.Kind == "block") seen.Add(e); };
                rig.Ctl.HasSubscriber = s => false;
                var p = new ProcessFacts { SessionId = 3, ExeName = "game.exe" };
                var d = new MatchDecision { Block = true, Kind = "app", AppName = "Game", ReasonAr = "تطبيق محظور" };
                rig.Ctl.ReportAppBlocked(p, d);
                rig.Ctl.ReportAppBlocked(p, d);
                Assert.Equal(1, rig.Host.Fallbacks.Count, "fallback message shown once");
                Assert.Equal(AppInfo.BlockedByText, rig.Host.Fallbacks[0].TitleAr, "Arabic block title");
                rig.Now = rig.Now.AddSeconds(11);
                rig.Ctl.HasSubscriber = s => true;
                rig.Ctl.ReportAppBlocked(p, d);
                Assert.Equal(1, rig.Host.Fallbacks.Count, "tray listening: no fallback");
                Assert.Equal(2, seen.Count, "events raised");
            }
        }

        [Test]
        public static void Keyword_config_only_for_protected_users_and_contains_no_plain_words()
        {
            using (var rig = new Rig())
            {
                string tok = rig.SetPinAndLogin();
                var s = rig.Settings(tok);
                s.ProtectedUsers.Add(new ProtectedUser { Sid = Sid, Name = "child" });
                s.Keywords.Enabled = true;
                Assert.True(rig.Save(tok, s, true).Success, "keywords on");
                var cfg = rig.Call(Ops.GetKeywordWatchConfig, null, Rig.Ui(1), null);
                Assert.True(cfg.Ok && cfg.BodyAs<KeywordWatchConfig>().Enabled, "enabled for the protected user");
                Assert.NotContains("porn", cfg.Body, "plain words never leave the service");
                var other = new CallerContext { Source = "pipe", SessionId = 4, UserSid = "S-1-5-21-9-9-9-500" };
                Assert.False(rig.Call(Ops.GetKeywordWatchConfig, null, other, null).BodyAs<KeywordWatchConfig>().Enabled, "not for other users");
            }
        }
    }

    /// <summary>Real TLS over loopback: pairing, pinning, challenge authentication, man-in-the-middle and impostor rejection.</summary>
    public static class NetworkTests
    {
        class Device : IDisposable
        {
            public ControllerTests.Rig Rig = new ControllerTests.Rig();
            public DeviceIdentity Id;
            public NetServer Server;
            public string Token;
            public Device()
            {
                Id = DeviceIdentity.LoadOrCreate(Path.Combine(Rig.Dir, "id.bin"), Path.Combine(Rig.Dir, "device.json"));
                Rig.Ctl.Device = Id.Info;
                Server = new NetServer(Rig.Ctl, Id, 0, -1, IPAddress.Loopback);
                Server.Start();
                Token = Rig.SetPinAndLogin();
            }
            public string StartCode()
            {
                var r = Rig.Call(Ops.StartPairing, null, ControllerTests.Rig.Ui(1), Token);
                Assert.True(r.Ok, "start pairing");
                return r.BodyAs<PairingState>().Code;
            }
            public Thread AutoDecide(bool approve)
            {
                var t = new Thread(() =>
                {
                    for (int i = 0; i < 300; i++)
                    {
                        var st = Rig.Ctl.Pairing.GetState(false);
                        if (st.PendingRequestId != null)
                        {
                            Rig.Call(Ops.DecidePairing, new DecideBody { RequestId = st.PendingRequestId, Approve = approve }, ControllerTests.Rig.Ui(1), Token);
                            return;
                        }
                        Thread.Sleep(50);
                    }
                }) { IsBackground = true };
                t.Start();
                return t;
            }
            public void Dispose() { Server.Dispose(); Rig.Dispose(); }
        }

        static GuardException Fails(Action a, string msg) { return Assert.Throws<GuardException>(a, msg); }

        [Test]
        public static void Pairing_over_tls_then_authenticated_commands_are_confirmed_by_the_device()
        {
            using (var dev = new Device())
            {
                var parent = ParentIdentity.Create("هاتف الأب");
                string code = dev.StartCode();
                Assert.True(PairingCode.IsWellFormed(code), "code format");

                // wrong code: refused, one attempt consumed, nothing paired
                var gx = Fails(() => { using (var c = NetClient.Connect("127.0.0.1", dev.Server.BoundPort, null, 10000)) c.Pair(parent, code == "222222" ? "333333" : "222222", null, 5000); }, "wrong code");
                Assert.Equal(ErrorCodes.PairCodeInvalid, gx.Code, "wrong code reported");
                Assert.Equal(PairingManager.MaxWrongProofs - 1, dev.Rig.Ctl.Pairing.GetState(false).AttemptsLeft, "attempt consumed");

                // right code, owner approves on the device
                dev.AutoDecide(true);
                PairOutcome outcome;
                string shownName = null;
                using (var c = NetClient.Connect("127.0.0.1", dev.Server.BoundPort, null, 10000))
                    outcome = c.Pair(parent, code.ToLowerInvariant(), (name, fp) => shownName = name, 20000);
                Assert.Equal(Convert.ToBase64String(dev.Id.CertHash), outcome.CertHash, "parent pins the real device certificate");
                Assert.Equal(dev.Rig.Ctl.Device.DeviceName, shownName, "device name shown before approval");
                Assert.Equal(1, dev.Rig.Ctl.Paired.Count, "paired after approval");
                Assert.Equal(parent.Fingerprint, dev.Rig.Ctl.Paired.List()[0].Fingerprint, "same fingerprint on both sides");

                // single use
                gx = Fails(() => { using (var c = NetClient.Connect("127.0.0.1", dev.Server.BoundPort, null, 10000)) c.Pair(ParentIdentity.Create("x"), code, null, 5000); }, "code reuse");
                Assert.Equal(ErrorCodes.PairNoActiveCode, gx.Code, "code is single-use");

                // authenticated session with pinning
                byte[] pin = Convert.FromBase64String(outcome.CertHash);
                using (var c = NetClient.Connect("127.0.0.1", dev.Server.BoundPort, pin, 10000))
                {
                    c.Authenticate(parent);
                    var st = c.Call(Ops.GetStatus, null);
                    Assert.True(st.Ok, "status over the network");
                    var s = c.Call(Ops.GetSettings, null).BodyAs<GuardSettings>();
                    s.ProtectedUsers.Add(new ProtectedUser { Sid = ControllerTests.Sid, Name = "child" });
                    s.Websites.Enabled = true;
                    var save = c.Call(Ops.SaveSettings, new SaveBody { Settings = s, ExpectedRevision = s.Revision, AcknowledgeWarnings = true });
                    Assert.True(save.Ok, "remote save: " + save.MessageAr);
                    var tx = save.BodyAs<TxResult>();
                    Assert.Equal(s.Revision + 1, tx.ConfirmedRevision, "confirmed by the device");
                    Assert.True(tx.Features.Any(f => f.State == "applied"), "device reports verified features");
                    Assert.Equal(ErrorCodes.NotAuthorized, c.Call(Ops.Rescue, null).Code, "rescue not available remotely");
                }
                Assert.NotNull(dev.Rig.Ctl.Paired.List()[0].LastContactUtc, "last contact recorded");
            }
        }

        [Test]
        public static void Owner_rejection_and_too_many_wrong_codes()
        {
            using (var dev = new Device())
            {
                string code = dev.StartCode();
                dev.AutoDecide(false);
                var gx = Fails(() => { using (var c = NetClient.Connect("127.0.0.1", dev.Server.BoundPort, null, 10000)) c.Pair(ParentIdentity.Create("p"), code, null, 20000); }, "rejected");
                Assert.Equal(ErrorCodes.PairRejected, gx.Code, "owner rejected");
                Assert.Equal(0, dev.Rig.Ctl.Paired.Count, "nothing paired");

                code = dev.StartCode();
                string last = null;
                for (int i = 0; i < PairingManager.MaxWrongProofs; i++)
                {
                    var e = Fails(() => { using (var c = NetClient.Connect("127.0.0.1", dev.Server.BoundPort, null, 10000)) c.Pair(ParentIdentity.Create("p"), "ZZZZZ" + i, null, 5000); }, "wrong " + i);
                    last = e.Code;
                }
                Assert.Equal(ErrorCodes.PairTooMany, last, "code cancelled after too many wrong attempts");
                var gx2 = Fails(() => { using (var c = NetClient.Connect("127.0.0.1", dev.Server.BoundPort, null, 10000)) c.Pair(ParentIdentity.Create("p"), code, null, 5000); }, "correct code after cancel");
                Assert.Equal(ErrorCodes.PairNoActiveCode, gx2.Code, "even the right code is now useless");
            }
        }

        [Test]
        public static void Fake_device_unknown_parent_and_impostor_key_are_rejected()
        {
            using (var dev = new Device())
            using (var fake = new Device())
            {
                var parent = ParentIdentity.Create("parent");
                string code = dev.StartCode();
                dev.AutoDecide(true);
                PairOutcome o;
                using (var c = NetClient.Connect("127.0.0.1", dev.Server.BoundPort, null, 10000)) o = c.Pair(parent, code, null, 20000);
                byte[] pin = Convert.FromBase64String(o.CertHash);

                // a different device (other certificate) on the address the parent remembers
                var gx = Fails(() => NetClient.Connect("127.0.0.1", fake.Server.BoundPort, pin, 10000).Dispose(), "fake device");
                Assert.Equal(ErrorCodes.NetIdentityMismatch, gx.Code, "pinned certificate mismatch");

                // unknown parent
                gx = Fails(() => { using (var c = NetClient.Connect("127.0.0.1", dev.Server.BoundPort, pin, 10000)) c.Authenticate(ParentIdentity.Create("stranger")); }, "stranger");
                Assert.Equal(ErrorCodes.NetUnknownParent, gx.Code, "unknown parent");

                // same parent id, different key (stolen id, no private key)
                var impostor = ParentIdentity.Create("parent");
                impostor.ParentId = parent.ParentId;
                gx = Fails(() => { using (var c = NetClient.Connect("127.0.0.1", dev.Server.BoundPort, pin, 10000)) c.Authenticate(impostor); }, "impostor");
                Assert.Equal(ErrorCodes.NetIdentityMismatch, gx.Code, "signature check fails");

                // revoked
                dev.Rig.Ctl.Paired.Remove(parent.ParentId);
                gx = Fails(() => { using (var c = NetClient.Connect("127.0.0.1", dev.Server.BoundPort, pin, 10000)) c.Authenticate(parent); }, "revoked");
                Assert.Equal(ErrorCodes.NetUnknownParent, gx.Code, "revoked parent refused");
            }
        }

        /// <summary>
        /// An attacker on the LAN terminates TLS with its own certificate and relays every message to the real device.
        /// The parent's SRP proof is bound to the certificate it saw, so the real device rejects it and nothing is paired.
        /// </summary>
        [Test]
        public static void Tls_man_in_the_middle_relay_cannot_pair()
        {
            using (var dev = new Device())
            {
                string dir = TempDir.Create();
                try
                {
                    var mitmId = DeviceIdentity.LoadOrCreate(Path.Combine(dir, "id.bin"), Path.Combine(dir, "d.json"));
                    var listener = new TcpListener(IPAddress.Loopback, 0);
                    listener.Start();
                    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                    var relay = new Thread(() =>
                    {
                        try
                        {
                            using (var inbound = listener.AcceptTcpClient())
                            using (var sIn = new SslStream(inbound.GetStream(), false))
                            using (var outbound = new TcpClient("127.0.0.1", dev.Server.BoundPort))
                            using (var sOut = new SslStream(outbound.GetStream(), false, (a, b, cc, d) => true))
                            {
                                sIn.AuthenticateAsServer(mitmId.Certificate, false, SslProtocols.Tls12, false);
                                sOut.AuthenticateAsClient("x", null, SslProtocols.Tls12, false);
                                var up = new Thread(() => { try { while (true) { var m = Framing.Read<NetMessage>(sIn); if (m == null) return; Framing.Write(sOut, m); } } catch { } }) { IsBackground = true };
                                up.Start();
                                try { while (true) { var m = Framing.Read<NetMessage>(sOut); if (m == null) return; Framing.Write(sIn, m); } } catch { }
                            }
                        }
                        catch { }
                    }) { IsBackground = true };
                    relay.Start();

                    string code = dev.StartCode();
                    dev.AutoDecide(true);
                    var gx = Fails(() => { using (var c = NetClient.Connect("127.0.0.1", port, null, 10000)) c.Pair(ParentIdentity.Create("victim"), code, null, 10000); }, "mitm");
                    Assert.Equal(ErrorCodes.PairCodeInvalid, gx.Code, "device rejects the relayed proof");
                    Assert.Equal(0, dev.Rig.Ctl.Paired.Count, "nothing paired");
                    listener.Stop();
                }
                finally { TempDir.Delete(dir); }
            }
        }
    }
}

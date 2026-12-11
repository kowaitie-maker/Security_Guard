using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using SecurityGuard.Common;

namespace SecurityGuard.Engine
{
    /// <summary>Who is calling. Filled by the pipe server (local) or the TLS server (paired parent).</summary>
    public class CallerContext
    {
        public string Source { get; set; }          // "pipe" / "net" / "internal"
        public bool IsElevatedAdmin { get; set; }   // local caller whose token is elevated (UAC approved)
        public int SessionId { get; set; }
        public string UserSid { get; set; }
        public string ParentId { get; set; }
        public string ParentName { get; set; }
        public string Address { get; set; }
        public bool IsNet { get { return Source == "net"; } }
        public bool IsLocal { get { return Source == "pipe" || Source == "internal"; } }
        public string Describe() { return IsNet ? "parent:" + (ParentName ?? ParentId) : (IsElevatedAdmin ? "local-admin" : "local-ui"); }
    }

    /// <summary>Everything the controller needs from the real machine (the service implements it; tests use a fake).</summary>
    public interface IGuardHost
    {
        bool DryRun { get; }
        string EnforcementMode { get; }
        InventoryResult BuildInventory(ProtectedComponents prot, List<ProtectedUser> users);
        ExtensionsResult BuildExtensions(List<ProtectedUser> users);
        List<LocalUser> ListUsers(string callerSid);
        bool IsUserAdmin(string sid);
        /// <summary>Names of running processes of the protected users that the given matcher would close.</summary>
        List<string> FindRunningMatches(AppMatcher matcher, HashSet<string> sids);
        Dictionary<string, List<string>> InstallerFolders(IEnumerable<ProtectedUser> users);
        /// <summary>Show a block message in a session where no tray app listens (WTSSendMessage).</summary>
        void ShowBlockFallback(BlockEvent e);
    }

    public class GuardEvent
    {
        public string Kind { get; set; }      // "block" / "status" / "pairing" / "settings"
        public int SessionId { get; set; }     // -1 = all sessions
        public object Body { get; set; }
    }

    /// <summary>
    /// The protection service's brain. All state changes go through ApplySettings:
    ///   validate -> (warnings need explicit confirmation) -> plan -> transactional apply + verify ->
    ///   save settings -> save last-known-good -> commit.  Any failure restores the previous state.
    /// </summary>
    public class GuardController
    {
        public const int TokenMinutes = 15;
        public const int MaxPauseMinutes = 24 * 60;

        readonly IRegistry _reg;
        readonly PolicyEngine _engine;
        readonly AppEnforcerState _enforcer;
        readonly SettingsStore _store;
        readonly AuthStore _auth;
        readonly IGuardHost _host;
        readonly Func<DateTime> _now;
        readonly string _installDir;
        readonly string _safeModeFile, _rescueFlagFile;
        readonly object _apply = new object();
        readonly object _sync = new object();

        GuardSettings _settings;        // committed settings (treat as immutable; replaced on save)
        volatile bool _ready;
        HashSet<string> _appliedLoadedSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool _appliedWhilePaused;
        DateTime _lastFullApply = DateTime.MinValue;
        TxResult _lastApply;
        string _lastApplyUtc;
        string _noticeAr;
        SafeModeState _safe;
        bool _rescue;
        AppMatcher _matcher;
        HashSet<string> _protectedSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        InventoryResult _inventory;
        DateTime _inventoryTime;
        readonly string _keywordSalt = CryptoUtil.RandomHex(16);
        readonly Dictionary<string, Token> _tokens = new Dictionary<string, Token>();
        readonly Dictionary<string, DateTime> _recentBlocks = new Dictionary<string, DateTime>();
        readonly HashSet<int> _exitAuthorizedSessions = new HashSet<int>();

        public PairingManager Pairing { get; private set; }
        public PairedDeviceStore Paired { get; private set; }
        public DeviceInfo Device { get; set; }
        public string DeviceFingerprint { get; set; }

        public event Action<GuardEvent> EventRaised;
        /// <summary>Checks whether any local subscriber listens in a session (set by the pipe server).</summary>
        public Func<int, bool> HasSubscriber { get; set; }

        class Token { public string UserSid; public int SessionId; public DateTime Expires; }

        public class SafeModeState
        {
            public bool Active { get; set; }
            public string ReasonAr { get; set; }
            public string SinceUtc { get; set; }
        }

        public GuardController(IRegistry reg, PolicyEngine engine, AppEnforcerState enforcer, SettingsStore store, AuthStore auth,
                               PairedDeviceStore paired, IGuardHost host, Func<DateTime> utcNow, string installDir,
                               string safeModeFile, string rescueFlagFile)
        {
            _reg = reg; _engine = engine; _enforcer = enforcer; _store = store; _auth = auth; _host = host;
            _now = utcNow ?? (() => DateTime.UtcNow);
            _installDir = installDir;
            _safeModeFile = safeModeFile; _rescueFlagFile = rescueFlagFile;
            Paired = paired;
            Pairing = new PairingManager(_now);
            Pairing.StateChanged += s => Raise("pairing", -1, s);
            _enforcer.Changed += RebuildMatcher;
            Device = new DeviceInfo { DeviceId = "local", DeviceName = Environment.MachineName };
        }

        // =====================================================================
        //  STARTUP / MAINTENANCE
        // =====================================================================
        public void Start()
        {
            try { StartCore(); }
            finally { _ready = true; Raise("status", -1, null); }
        }

        void StartCore()
        {
            lock (_apply)
            {
                _settings = _store.Load();
                if (_settings == null)
                {
                    _settings = DefaultSites.CreateDefaultSettings();
                    _settings.Revision = 0;
                    Log.Info("Startup", "لا توجد إعدادات محفوظة؛ تُستخدم الإعدادات الافتراضية (كل القيود متوقفة).");
                }
                else if (_store.LastLoadProblemAr != null)
                {
                    _noticeAr = _store.LastLoadProblemAr;
                    Log.Warn("Startup", "load", _store.LastLoadProblemAr, null);
                }
                _settings.Normalize();

                var rec = _engine.RecoverInterruptedTransaction(_settings.Revision);
                if (rec.HadJournal)
                {
                    Log.Warn("Startup", "recover", rec.MessageAr, null);
                    _noticeAr = rec.MessageAr;
                    if (rec.SafeMode) SetSafeMode(rec.MessageAr);
                }

                _safe = JsonFile.Load<SafeModeState>(_safeModeFile);
                _rescue = System.IO.File.Exists(_rescueFlagFile);
                RebuildMatcher();

                if (_rescue || (_safe != null && _safe.Active))
                {
                    // Fail open and stay open until the administrator explicitly re-enables protection.
                    var rep = _engine.RemoveAllOwned();
                    Log.Warn("Startup", _rescue ? "rescue" : "safe-mode", (_rescue ? "وضع الإنقاذ مفعّل" : "الوضع الآمن مفعّل") + "؛ لن تُطبَّق القيود حتى يعيد المسؤول تفعيلها. المتبقي: " + rep.Remaining.Count, null);
                    return;
                }

                if (_settings.Revision == 0)
                {
                    var first = Json.Clone(_settings);
                    var r = ApplyLocked(first, 0, true, "first-run", false);
                    if (!r.Success) Log.Warn("Startup", "first-run", r.MessageAr, null);
                }
                else
                {
                    var r = ReapplyLocked("startup");
                    if (!r.Success) Log.Warn("Startup", "apply", r.MessageAr, null);
                }
            }
        }

        /// <summary>Called every ~30 s: resumes after a pause, applies per-user policies when a protected user signs in, repairs drift.</summary>
        public void Maintenance()
        {
            if (!Monitor.TryEnter(_apply)) return;
            try
            {
                CleanupTokens();
                if (_rescue || (_safe != null && _safe.Active))
                {
                    // Fail-open state: values for users who were signed out at rescue time are removed once their hive loads.
                    if (_engine.CurrentLedger.Values.Count > 0 || _engine.CurrentLedger.HostsSectionOwned) _engine.RemoveAllOwned();
                    return;
                }
                if (_settings == null) return;

                DateTime until;
                if (_settings.PausedUntilUtc != null && TryParseUtc(_settings.PausedUntilUtc, out until) && _now() >= until)
                {
                    var s = Json.Clone(_settings);
                    s.PausedUntilUtc = null;
                    var r = ApplyLocked(s, _settings.Revision, true, "pause-expired", false);
                    Log.Info("Maintenance", r.Success ? "انتهت مدة الإيقاف المؤقت وأُعيد تفعيل الحماية." : "انتهت مدة الإيقاف المؤقت لكن تعذّر إعادة التطبيق: " + r.MessageAr);
                    return;
                }

                var loaded = LoadedProtectedSids(_settings);
                bool hiveChange = !loaded.SetEquals(_appliedLoadedSids);
                bool periodic = (_now() - _lastFullApply).TotalMinutes >= 10;
                if (hiveChange || periodic)
                {
                    var r = ReapplyLocked(hiveChange ? "user-signin" : "periodic");
                    if (!r.Success) Log.Warn("Maintenance", "reapply", r.MessageAr, null);
                }
            }
            catch (Exception ex) { Log.Error("Maintenance", "run", ErrorCodes.Internal, "خطأ أثناء الصيانة الدورية.", ex); }
            finally { Monitor.Exit(_apply); }
        }

        HashSet<string> LoadedProtectedSids(GuardSettings s)
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var u in s.ProtectedUsers) if (u.Sid != null && _reg.IsUserHiveLoaded(u.Sid)) set.Add(u.Sid);
            return set;
        }

        TxResult ReapplyLocked(string reason)
        {
            return ApplyLocked(Json.Clone(_settings), _settings.Revision, true, reason, true);
        }

        // =====================================================================
        //  THE ONLY WAY STATE CHANGES
        // =====================================================================
        public TxResult ApplySettings(GuardSettings proposed, long expectedRevision, bool acknowledgeWarnings, string savedBy)
        {
            lock (_apply) return ApplyLocked(proposed, expectedRevision, acknowledgeWarnings, savedBy, false);
        }

        TxResult ApplyLocked(GuardSettings proposed, long expectedRevision, bool ack, string savedBy, bool sameRevision)
        {
            var res = new TxResult();
            try
            {
                if (proposed == null) return Fail(res, ErrorCodes.Validation, "validate", "لم تُرسل إعدادات.");
                proposed.Normalize();
                long current = _settings == null ? 0 : _settings.Revision;
                if (expectedRevision != current)
                {
                    res.ConfirmedRevision = current;
                    return Fail(res, ErrorCodes.RevisionConflict, "revision", null);
                }

                // 1) validate
                var prot = new ProtectedComponents(proposed.ApprovedRemoteTools, _installDir);
                var v = SettingsValidator.Validate(proposed, prot);
                res.Issues = v.Issues;
                if (v.HasErrors)
                {
                    Log.Warn("SaveSettings", "validate", "رُفضت الإعدادات: " + v.Summary(), null);
                    return Fail(res, ErrorCodes.Validation, "validate", null);
                }
                if (v.HasWarnings && !ack) return Fail(res, ErrorCodes.NeedsConfirmation, "confirm", null);

                // 2) plan
                long target = sameRevision ? current : current + 1;
                var toSave = Json.Clone(proposed);
                toSave.Revision = target;
                if (!sameRevision)
                {
                    toSave.SavedUtc = _now().ToString("o", CultureInfo.InvariantCulture);
                    toSave.SavedBy = savedBy;
                }
                else if (_settings != null)
                {
                    toSave.SavedUtc = _settings.SavedUtc;
                    toSave.SavedBy = _settings.SavedBy;
                }
                var effective = Effective(toSave);
                var desired = PolicyPlanner.Plan(effective, new PlanContext { IsUserHiveLoaded = _reg.IsUserHiveLoaded });

                // 3) transactional apply + verify (rolls back by itself on failure)
                var outcome = _engine.Apply(desired, target);
                res.Features = outcome.Features ?? new List<FeatureStatus>();
                res.Warnings.AddRange(outcome.Warnings);
                if (!outcome.Success)
                {
                    res.RolledBack = outcome.RolledBack;
                    res.SafeMode = outcome.SafeMode;
                    res.TechnicalDetails = string.Join("\n", outcome.Problems) + (outcome.Error != null ? "\n" + Log.DescribeException(outcome.Error) : "");
                    string code = outcome.SafeMode ? ErrorCodes.SafeMode : (outcome.RolledBack ? ErrorCodes.RolledBack : ErrorCodes.RollbackFailed);
                    if (outcome.SafeMode) SetSafeMode(ArabicMessages.For(ErrorCodes.SafeMode) + " (المرحلة: " + outcome.Stage + ")");
                    Log.Error("SaveSettings", outcome.Stage, code, ArabicMessages.For(code), outcome.Error, new Dictionary<string, object> { { "problems", string.Join("; ", outcome.Problems) }, { "revision", target } });
                    RecordApply(res);
                    return Fail(res, code, outcome.Stage, null);
                }

                // 4) persist settings, then commit the journal
                if (!sameRevision || _settings == null || _settings.Revision == 0)
                {
                    try { _store.Save(toSave); }
                    catch (Exception ex)
                    {
                        var ab = _engine.AbortAfterApply(outcome.TxId);
                        res.RolledBack = ab.RolledBack; res.SafeMode = ab.SafeMode;
                        if (ab.SafeMode) SetSafeMode(ArabicMessages.For(ErrorCodes.SafeMode) + " (تعذّر حفظ ملف الإعدادات)");
                        Log.Error("SaveSettings", "save-file", ErrorCodes.ApplyFailed, "تعذّر حفظ ملف الإعدادات؛ أُلغي التطبيق.", ex);
                        RecordApply(res);
                        return Fail(res, ab.SafeMode ? ErrorCodes.SafeMode : ErrorCodes.RolledBack, "save-file", null);
                    }
                }
                try { _store.SaveLkg(toSave); }
                catch (Exception ex) { Log.Warn("SaveSettings", "save-lkg", "تعذّر تحديث نسخة آخر إعدادات سليمة (لا يؤثر على الحفظ الحالي).", ex); }
                _engine.Commit(outcome.TxId);

                _settings = toSave;
                _appliedLoadedSids = LoadedProtectedSids(toSave);
                _appliedWhilePaused = !effective.ProtectionEnabled;
                _lastFullApply = _now();
                if (_safe != null && _safe.Active) ClearSafeMode();
                RebuildMatcher();

                res.Success = true;
                res.ConfirmedRevision = target;
                res.Stage = "committed";
                res.MessageAr = sameRevision ? "الإعدادات مطبّقة وتم التحقق منها." : "تم الحفظ والتطبيق والتحقق بنجاح.";
                if (res.Features.Any(f => f.State == "pending-logon")) res.MessageAr += " بعض الإعدادات ستُطبَّق عند تسجيل دخول المستخدم المحمي.";
                if (res.Features.Any(f => f.State == "conflict")) res.MessageAr += " توجد سياسات من جهة أخرى (مؤسسة/مسؤول) لم يغيّرها البرنامج؛ راجع التفاصيل.";
                if (!sameRevision) Log.Info("SaveSettings", "حُفظت الإعدادات (المراجعة " + target + ") بواسطة " + savedBy + ".");
                RecordApply(res);
                if (!sameRevision) Raise("settings", -1, new Dictionary<string, object> { { "Revision", target } });
                return res;
            }
            catch (Exception ex)
            {
                Log.Error("SaveSettings", "unexpected", ErrorCodes.Internal, "خطأ غير متوقع أثناء الحفظ.", ex);
                res.TechnicalDetails = Log.DescribeException(ex);
                return Fail(res, ErrorCodes.Internal, "unexpected", null);
            }
        }

        GuardSettings Effective(GuardSettings s)
        {
            var e = Json.Clone(s);
            DateTime until;
            if (e.PausedUntilUtc != null && TryParseUtc(e.PausedUntilUtc, out until) && _now() < until) e.ProtectionEnabled = false;
            return e;
        }

        void RecordApply(TxResult r)
        {
            _lastApply = r;
            _lastApplyUtc = _now().ToString("o", CultureInfo.InvariantCulture);
            Raise("status", -1, null);
        }

        static TxResult Fail(TxResult r, string code, string stage, string msg)
        {
            r.Success = false;
            r.Code = code;
            r.Stage = stage;
            r.MessageAr = msg ?? ArabicMessages.For(code);
            return r;
        }

        void SetSafeMode(string reason)
        {
            _safe = new SafeModeState { Active = true, ReasonAr = reason, SinceUtc = _now().ToString("o", CultureInfo.InvariantCulture) };
            try { JsonFile.Save(_safeModeFile, _safe); } catch (Exception ex) { Log.Warn("SafeMode", "save", "تعذّر حفظ حالة الوضع الآمن.", ex); }
            Log.Error("SafeMode", "enter", ErrorCodes.SafeMode, reason, null);
        }

        void ClearSafeMode()
        {
            _safe = null;
            try { JsonFile.Delete(_safeModeFile); } catch { }
            Log.Info("SafeMode", "خرج البرنامج من الوضع الآمن بعد تطبيق ناجح.");
        }

        void RebuildMatcher()
        {
            try
            {
                var s = _settings ?? new GuardSettings();
                var prot = new ProtectedComponents(s.ApprovedRemoteTools, _installDir);
                var folders = _host == null ? new Dictionary<string, List<string>>() : _host.InstallerFolders(s.ProtectedUsers);
                var m = new AppMatcher(_enforcer.CurrentRules, prot, _enforcer.CurrentBlockInstallers, folders);
                var sids = new HashSet<string>(s.ProtectedUsers.Where(u => u.Sid != null).Select(u => u.Sid), StringComparer.OrdinalIgnoreCase);
                lock (_sync) { _matcher = m; _protectedSids = sids; }
            }
            catch (Exception ex) { Log.Error("Matcher", "build", ErrorCodes.Internal, "تعذّر تجهيز قواعد حظر التطبيقات؛ لن يُحظر أي تطبيق حتى تُصحَّح.", ex); lock (_sync) { _matcher = null; } }
        }

        /// <summary>Used by the process watcher. Null = block nothing (fail open).</summary>
        public AppMatcher CurrentMatcher { get { lock (_sync) return _matcher; } }
        public HashSet<string> ProtectedSids { get { lock (_sync) return new HashSet<string>(_protectedSids, StringComparer.OrdinalIgnoreCase); } }
        public GuardSettings CurrentSettings { get { lock (_apply) return Json.Clone(_settings); } }

        // =====================================================================
        //  RESCUE / UNINSTALL / SAFE MODE
        // =====================================================================
        public RescueResult Rescue(string by)
        {
            lock (_apply)
            {
                var rep = _engine.RemoveAllOwned();
                _rescue = true;
                try { System.IO.File.WriteAllText(_rescueFlagFile, _now().ToString("o", CultureInfo.InvariantCulture) + " " + by); }
                catch (Exception ex) { Log.Warn("Rescue", "flag", "تعذّر كتابة علامة الإنقاذ.", ex); }
                RebuildMatcher();
                Log.Warn("Rescue", "remove", "نُفّذ الإنقاذ بواسطة " + by + ": أُزيل " + rep.Removed.Count + "، متبقٍ " + rep.Remaining.Count + "، مؤجّل " + rep.Skipped.Count + ".", null);
                Raise("status", -1, null);
                return ToRescueResult(rep, "أُزيلت قيود حارس الأمن. لن تعود الحماية حتى يعيد المسؤول تفعيلها من الواجهة.");
            }
        }

        public RescueResult UninstallCleanup()
        {
            lock (_apply)
            {
                var rep = _engine.RemoveAllOwned();
                _rescue = true;
                RebuildMatcher();
                Log.Info("Uninstall", "أُزيلت كل السياسات المملوكة للبرنامج قبل الإزالة.");
                return ToRescueResult(rep, "أُزيلت سياسات البرنامج.");
            }
        }

        static RescueResult ToRescueResult(PolicyEngine.RemovalReport rep, string okMsg)
        {
            var r = new RescueResult { Success = rep.Ok, Removed = rep.Removed, Remaining = rep.Remaining.Concat(rep.Skipped).ToList() };
            r.MessageAr = rep.Ok ? okMsg : "أُزيل معظم القيود، لكن بقيت عناصر لم تُزل (التفاصيل أدناه). شغّل أداة الإنقاذ مرة أخرى أو أزلها يدويًا.";
            if (rep.Ok && rep.Skipped.Count > 0) r.MessageAr += " بعض القيم الخاصة بمستخدمين غير مسجّلين ستُزال عند دخولهم.";
            return r;
        }

        /// <summary>Leave safe mode / rescue: re-apply the committed settings.</summary>
        public TxResult RetryAfterSafeMode(string by)
        {
            lock (_apply)
            {
                bool wasRescue = _rescue;
                _rescue = false;
                var r = ReapplyLocked("retry:" + by);
                if (r.Success)
                {
                    try { if (System.IO.File.Exists(_rescueFlagFile)) System.IO.File.Delete(_rescueFlagFile); } catch { }
                    if (_safe != null) ClearSafeMode();
                    r.MessageAr = "أُعيد تفعيل الحماية وتم التحقق من تطبيقها.";
                }
                else if (wasRescue) _rescue = true;
                return r;
            }
        }

        // =====================================================================
        //  STATUS
        // =====================================================================
        public StatusInfo GetStatus()
        {
            var s = _settings ?? new GuardSettings();
            var st = new StatusInfo
            {
                ServiceVersion = AppInfo.Version,
                Ready = _ready,
                DeviceId = Device == null ? null : Device.DeviceId,
                DeviceName = Device == null ? null : Device.DeviceName,
                DeviceFingerprint = DeviceFingerprint,
                ProtectionEnabled = s.ProtectionEnabled && !IsPaused(s) && !_rescue && !(_safe != null && _safe.Active),
                PausedUntilUtc = IsPaused(s) ? s.PausedUntilUtc : null,
                SafeMode = _safe != null && _safe.Active,
                SafeModeReasonAr = _safe == null ? null : _safe.ReasonAr,
                RescueActive = _rescue,
                PinConfigured = _auth.PinConfigured,
                Revision = s.Revision,
                LastApplyUtc = _lastApplyUtc,
                LastApplySuccess = _lastApply == null || _lastApply.Success,
                LastApplyMessageAr = _lastApply == null ? null : _lastApply.MessageAr,
                AppsEnabled = s.Apps.Enabled,
                BlockedAppCount = s.Apps.Rules.Count,
                WebsitesEnabled = s.Websites.Enabled,
                BlockedSiteCount = s.Websites.Sites.Count(x => x.Enabled),
                KeywordsEnabled = s.Keywords.Enabled,
                ActiveKeywordCount = s.Keywords.Words.Count(w => w.Enabled && s.Keywords.Categories.Any(c => c.Id == w.CategoryId && c.Enabled)),
                InstallBlocked = s.Install.BlockSoftwareInstall,
                ExtensionsBlocked = s.Install.BlockBrowserExtensions,
                PairedDeviceCount = Paired == null ? 0 : Paired.Count,
                EnforcementMode = _host == null ? "off" : _host.EnforcementMode,
                Features = _lastApply == null ? new List<FeatureStatus>() : _lastApply.Features,
                NoticeAr = !_ready ? "الخدمة قيد البدء وتحميل الإعدادات..." : (_rescue ? ArabicMessages.For(ErrorCodes.RescueActive) : _noticeAr)
            };
            foreach (var u in s.ProtectedUsers)
            {
                st.ProtectedUserNames.Add(u.Name ?? u.Sid);
                if (_host != null && _host.IsUserAdmin(u.Sid)) st.AnyProtectedUserIsAdmin = true;
            }
            return st;
        }

        bool IsPaused(GuardSettings s)
        {
            DateTime until;
            return s.PausedUntilUtc != null && TryParseUtc(s.PausedUntilUtc, out until) && _now() < until;
        }

        static bool TryParseUtc(string s, out DateTime dt)
        {
            bool ok = DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out dt);
            return ok;
        }

        // =====================================================================
        //  IMPACT PREVIEW (before dangerous changes)
        // =====================================================================
        public ImpactReport PreviewImpact(GuardSettings proposed)
        {
            var rep = new ImpactReport();
            if (proposed == null) { rep.HasErrors = true; return rep; }
            proposed.Normalize();
            var prot = new ProtectedComponents(proposed.ApprovedRemoteTools, _installDir);
            var v = SettingsValidator.Validate(proposed, prot);
            rep.Issues = v.Issues;
            rep.HasErrors = v.HasErrors;
            var cur = _settings ?? new GuardSettings();
            var eff = Effective(proposed);

            if (eff.ProtectionEnabled && eff.Apps.Enabled)
            {
                var oldIds = new HashSet<string>(cur.Apps.Enabled && cur.ProtectionEnabled ? cur.Apps.Rules.Select(r => r.Id) : new string[0]);
                foreach (var r in eff.Apps.Rules)
                    rep.AppsToBlock.Add((r.DisplayName ?? r.Id) + (oldIds.Contains(r.Id) ? "" : " (جديد)"));
                try
                {
                    var m = new AppMatcher(eff.Apps.Rules, prot, eff.Install.BlockSoftwareInstall, _host == null ? new Dictionary<string, List<string>>() : _host.InstallerFolders(eff.ProtectedUsers));
                    var sids = new HashSet<string>(eff.ProtectedUsers.Select(u => u.Sid), StringComparer.OrdinalIgnoreCase);
                    if (_host != null) rep.RunningProcessesToClose = _host.FindRunningMatches(m, sids);
                }
                catch (Exception ex) { Log.Warn("PreviewImpact", "running", "تعذّر فحص التطبيقات المفتوحة.", ex); }
            }
            if (eff.ProtectionEnabled)
            {
                if (eff.Websites.Enabled)
                {
                    rep.UserScopedChanges.Add("حظر " + PolicyPlanner.ActiveDomains(eff).Count + " نطاقًا في Chrome وEdge وBrave للمستخدمين المحميين.");
                    rep.MachineWideChanges.Add("Firefox: حظر المواقع يطبَّق على كل مستخدمي الجهاز (سياسات Firefox على مستوى الجهاز فقط).");
                    if (eff.Websites.HostsLayer) rep.MachineWideChanges.Add("ملف hosts: حظر النطاقات لكل المستخدمين وكل البرامج على هذا الجهاز.");
                }
                if (eff.Keywords.Enabled && eff.Keywords.ForceSafeSearch) rep.UserScopedChanges.Add("فرض البحث الآمن في Google وBing وتقييد YouTube في Chrome وEdge وBrave.");
                if (eff.Install.BlockSoftwareInstall)
                {
                    rep.MachineWideChanges.Add("منع تثبيت حزم MSI لغير المسؤولين ومنع تثبيت حزم المستخدم (يطبَّق على كل مستخدمي الجهاز؛ لا يمنع تحديثات Windows).");
                    rep.UserScopedChanges.Add("إغلاق ملفات التثبيت التي يشغّلها المستخدم المحمي من مجلدات التنزيل وسطح المكتب والمجلدات المؤقتة.");
                }
                if (eff.Install.BlockBrowserExtensions)
                {
                    rep.UserScopedChanges.Add("منع تثبيت إضافات Chrome وEdge وBrave غير المعتمدة (الإضافات المثبتة غير المعتمدة تُعطَّل).");
                    rep.MachineWideChanges.Add("Firefox: منع تثبيت الإضافات لكل المستخدمين؛ الإضافات غير المعتمدة تُزال من Firefox.");
                }
            }
            foreach (var t in RemoteToolCatalogNames(proposed.ApprovedRemoteTools)) rep.ProtectedExclusions.Add(t);
            rep.ProtectedExclusions.Add("Windows ومكوّناته وتحديثاته وبرنامج الحماية Microsoft Defender");
            rep.ProtectedExclusions.Add("واجهة حارس الأمن وخدمته وأدوات الاستعادة والإنقاذ");
            rep.HasDangerousChanges = rep.RunningProcessesToClose.Count > 0 || rep.MachineWideChanges.Count > 0 || eff.Apps.Rules.Count > 25;
            return rep;
        }

        static IEnumerable<string> RemoteToolCatalogNames(IEnumerable<string> ids)
        {
            foreach (var id in ids ?? new string[0])
            {
                var t = ProtectedComponents.RemoteToolCatalog.FirstOrDefault(x => x.Id == id);
                if (t != null) yield return "أداة الإدارة عن بُعد: " + t.NameAr;
            }
        }

        // =====================================================================
        //  REQUEST DISPATCH (pipe + network)
        // =====================================================================
        static readonly HashSet<string> NetAllowed = new HashSet<string>
        {
            Ops.GetStatus, Ops.GetSettings, Ops.SaveSettings, Ops.PreviewImpact, Ops.GetInventory, Ops.GetExtensions,
            Ops.ChangePin, Ops.PauseProtection, Ops.ResumeProtection, Ops.RetryAfterSafeMode, Ops.ListPairedDevices,
            Ops.RevokeDevice, Ops.SetAppBlocked, Ops.Ping, Ops.GetLogs, Ops.ListUsers
        };

        static readonly HashSet<string> NeedsToken = new HashSet<string>
        {
            Ops.GetSettings, Ops.SaveSettings, Ops.PreviewImpact, Ops.GetInventory, Ops.GetExtensions, Ops.ChangePin,
            Ops.PauseProtection, Ops.ResumeProtection, Ops.RetryAfterSafeMode, Ops.StartPairing, Ops.GetPairingState,
            Ops.DecidePairing, Ops.CancelPairing, Ops.ListPairedDevices, Ops.RevokeDevice, Ops.AuthorizeUiExit,
            Ops.SetAppBlocked, Ops.ListUsers
        };

        public Response Handle(Request req, CallerContext caller)
        {
            string id = req == null ? null : req.Id;
            try
            {
                if (req == null || string.IsNullOrEmpty(req.Op)) return Response.Fail(id, ErrorCodes.UnknownOperation, null);
                if (caller.IsNet && !NetAllowed.Contains(req.Op)) return Response.Fail(id, ErrorCodes.NotAuthorized, "هذه العملية متاحة على الجهاز المحمي نفسه فقط.");
                if (caller.IsLocal && NeedsToken.Contains(req.Op) && !CheckToken(req.Token, caller)) return Response.Fail(id, ErrorCodes.NotAuthorized, null);
                if (caller.IsNet && (Paired == null || Paired.Find(caller.ParentId) == null)) return Response.Fail(id, ErrorCodes.NetUnknownParent, null);
                return Dispatch(req, caller);
            }
            catch (GuardException gx)
            {
                var r = Response.Fail(id, gx.Code, gx.MessageAr);
                r.Stage = gx.Stage;
                r.RetryAfterSeconds = gx.RetryAfterSeconds;
                return r;
            }
            catch (Exception ex)
            {
                Log.Error(req == null ? "?" : req.Op, "handle", ErrorCodes.Internal, "خطأ غير متوقع في الخدمة.", ex);
                var r = Response.Fail(id, ErrorCodes.Internal, null);
                r.Stage = "handle";
                return r;
            }
        }

        static T Body<T>(Request r) where T : class
        {
            if (string.IsNullOrEmpty(r.Body)) return null;
            try { return Json.Deserialize<T>(r.Body); }
            catch (Exception ex) { throw new GuardException(ErrorCodes.Validation, "parse", "تعذّر قراءة بيانات الطلب.", ex); }
        }

        static void RequireElevated(CallerContext c)
        {
            if (!c.IsLocal || !c.IsElevatedAdmin) throw new GuardException(ErrorCodes.NotElevated, null);
        }

        Response Dispatch(Request req, CallerContext caller)
        {
            string id = req.Id;
            switch (req.Op)
            {
                case Ops.Ping: return Response.Success(id, new Dictionary<string, object> { { "Version", AppInfo.Version }, { "Revision", _settings == null ? 0 : _settings.Revision } });
                case Ops.GetStatus: return Response.Success(id, GetStatus());

                case Ops.Login:
                {
                    var b = Body<LoginBody>(req) ?? new LoginBody();
                    if (!_auth.PinConfigured) return Response.Fail(id, ErrorCodes.PinNotSet, null);
                    var chk = _auth.VerifyPin(b.Pin);
                    if (!chk.Ok)
                    {
                        Log.Warn("Login", "pin", chk.Code == ErrorCodes.PinThrottled ? "محاولات دخول خاطئة متكررة؛ فُعّل التأخير التدريجي." : "رمز إدارة غير صحيح.", null);
                        var f = Response.Fail(id, chk.Code, chk.MessageAr); f.RetryAfterSeconds = chk.RetryAfterSeconds; return f;
                    }
                    string tok = CryptoUtil.RandomHex(32);
                    var exp = _now().AddMinutes(TokenMinutes);
                    lock (_sync) _tokens[tok] = new Token { UserSid = caller.UserSid, SessionId = caller.SessionId, Expires = exp };
                    Log.Info("Login", "فُتحت جلسة إدارة محلية.");
                    return Response.Success(id, new LoginResult { Token = tok, ExpiresUtc = exp.ToString("o", CultureInfo.InvariantCulture) });
                }
                case Ops.Logout:
                    if (req.Token != null) lock (_sync) _tokens.Remove(req.Token);
                    return Response.Success(id, null);

                case Ops.GetLogs:
                {
                    var b = Body<LogsBody>(req) ?? new LogsBody();
                    bool admin = caller.IsNet || CheckToken(req.Token, caller) || caller.IsElevatedAdmin;
                    string min = admin ? (b.MinLevel ?? "INFO") : "WARN";
                    int max = Math.Max(1, Math.Min(b.Max <= 0 ? 200 : b.Max, 1000));
                    return Response.Success(id, Log.ReadRecent(Log.FilePath, max, min));
                }

                case Ops.InitialSetPin:
                {
                    RequireElevated(caller);
                    if (_auth.PinConfigured) return Response.Fail(id, ErrorCodes.NotAuthorized, "يوجد رمز إدارة بالفعل. لتغييره استخدم «تغيير الرمز» أو أداة الاستعادة.");
                    var b = Body<PinChangeBody>(req) ?? new PinChangeBody();
                    string err = _auth.SetPin(b.NewPin);
                    if (err != null) return Response.Fail(id, ErrorCodes.PinFormat, err);
                    Log.Info("InitialSetPin", "حُدّد رمز الإدارة لأول مرة.");
                    Raise("status", -1, null);
                    return Response.Success(id, null);
                }
                case Ops.RecoveryResetPin:
                {
                    RequireElevated(caller);
                    var b = Body<RecoveryBody>(req) ?? new RecoveryBody();
                    var chk = _auth.VerifyRecoveryCode(b.RecoveryCode);
                    if (!chk.Ok)
                    {
                        Log.Warn("Recovery", "code", "محاولة استعادة برقم غير صحيح (بصلاحيات مسؤول).", null);
                        var f = Response.Fail(id, chk.Code, chk.MessageAr); f.RetryAfterSeconds = chk.RetryAfterSeconds; return f;
                    }
                    string err = _auth.SetPin(b.NewPin);
                    if (err != null) return Response.Fail(id, ErrorCodes.PinFormat, err);
                    _auth.ResetThrottle();
                    lock (_sync) _tokens.Clear();
                    Log.Warn("Recovery", "reset", "أُعيد تعيين رمز الإدارة عبر أداة الاستعادة (بموافقة مسؤول Windows). لم تتغير الإعدادات.", null);
                    Raise("status", -1, null);
                    return Response.Success(id, null);
                }
                case Ops.Rescue:
                    RequireElevated(caller);
                    return Response.Success(id, Rescue(caller.Describe()));
                case Ops.UninstallCleanup:
                {
                    RequireElevated(caller);
                    bool tokenOk = CheckToken(req.Token, caller);
                    if (!tokenOk)
                    {
                        var b = Body<LoginBody>(req) ?? new LoginBody();
                        var chk = _auth.PinConfigured ? _auth.VerifyPin(b.Pin) : new PinCheckResult { Ok = true };
                        if (!chk.Ok) { var f = Response.Fail(id, chk.Code, chk.MessageAr); f.RetryAfterSeconds = chk.RetryAfterSeconds; return f; }
                    }
                    return Response.Success(id, UninstallCleanup());
                }

                case Ops.Subscribe:
                    return Response.Success(id, null); // handled by the pipe server

                case Ops.GetKeywordWatchConfig:
                    return Response.Success(id, KeywordConfigFor(caller.UserSid));
                case Ops.ReportBlock:
                {
                    var e = Body<BlockEvent>(req);
                    if (e != null)
                    {
                        e.SessionId = caller.SessionId;
                        e.TimeUtc = _now().ToString("o", CultureInfo.InvariantCulture);
                        if (e.Kind != "keyword" && e.Kind != "website") e.Kind = "keyword";
                        e.AppName = TrimTo(e.AppName, 60); e.ReasonAr = TrimTo(e.ReasonAr, 200); e.TitleAr = TrimTo(e.TitleAr, 100);
                        if (Dedupe(e.Kind + "|" + e.AppName + "|" + e.SessionId)) Log.Info("Block", "حظر (" + e.Kind + "): " + e.ReasonAr);
                    }
                    return Response.Success(id, null);
                }

                case Ops.GetSettings: return Response.Success(id, CurrentSettings);
                case Ops.SaveSettings:
                {
                    var b = Body<SaveBody>(req);
                    if (b == null) return Response.Fail(id, ErrorCodes.Validation, null);
                    var r = ApplySettings(b.Settings, b.ExpectedRevision, b.AcknowledgeWarnings, caller.Describe());
                    return TxResponse(id, r);
                }
                case Ops.PreviewImpact:
                    return Response.Success(id, PreviewImpact(Body<GuardSettings>(req)));
                case Ops.GetInventory:
                {
                    var b = Body<InventoryBody>(req) ?? new InventoryBody();
                    return Response.Success(id, Inventory(b.Refresh));
                }
                case Ops.GetExtensions:
                    return Response.Success(id, _host == null ? new ExtensionsResult() : _host.BuildExtensions(CurrentSettings.ProtectedUsers));
                case Ops.ListUsers:
                    return Response.Success(id, _host == null ? new List<LocalUser>() : _host.ListUsers(caller.UserSid));

                case Ops.ChangePin:
                {
                    var b = Body<PinChangeBody>(req) ?? new PinChangeBody();
                    string err = _auth.SetPin(b.NewPin);
                    if (err != null) return Response.Fail(id, ErrorCodes.PinFormat, err);
                    lock (_sync) { var keep = req.Token; foreach (var k in _tokens.Keys.Where(k => k != keep).ToList()) _tokens.Remove(k); }
                    Log.Info("ChangePin", "غُيّر رمز الإدارة بواسطة " + caller.Describe() + ".");
                    return Response.Success(id, null);
                }
                case Ops.PauseProtection:
                {
                    var b = Body<PauseBody>(req) ?? new PauseBody();
                    if (b.Minutes < 1 || b.Minutes > MaxPauseMinutes) return Response.Fail(id, ErrorCodes.Validation, "مدة الإيقاف المؤقت يجب أن تكون بين دقيقة و24 ساعة.");
                    var s = CurrentSettings;
                    s.PausedUntilUtc = _now().AddMinutes(b.Minutes).ToString("o", CultureInfo.InvariantCulture);
                    return TxResponse(id, ApplySettings(s, s.Revision, true, caller.Describe()));
                }
                case Ops.ResumeProtection:
                {
                    var s = CurrentSettings;
                    s.PausedUntilUtc = null;
                    s.ProtectionEnabled = true;
                    return TxResponse(id, ApplySettings(s, s.Revision, true, caller.Describe()));
                }
                case Ops.RetryAfterSafeMode:
                    return TxResponse(id, RetryAfterSafeMode(caller.Describe()));
                case Ops.SetAppBlocked:
                {
                    var b = Body<SetAppBlockedBody>(req);
                    if (b == null || b.App == null) return Response.Fail(id, ErrorCodes.Validation, null);
                    return TxResponse(id, SetAppBlocked(b.App, b.Blocked, caller.Describe()));
                }

                case Ops.StartPairing: return Response.Success(id, Pairing.Start());
                case Ops.GetPairingState: return Response.Success(id, Pairing.GetState(true));
                case Ops.CancelPairing: Pairing.Cancel(); return Response.Success(id, null);
                case Ops.DecidePairing:
                {
                    var b = Body<DecideBody>(req) ?? new DecideBody();
                    if (!Pairing.Decide(b.RequestId, b.Approve)) return Response.Fail(id, ErrorCodes.PairNoActiveCode, "لا يوجد طلب ربط بانتظار الموافقة.");
                    return Response.Success(id, null);
                }
                case Ops.ListPairedDevices: return Response.Success(id, Paired == null ? new List<PairedDevice>() : Paired.List());
                case Ops.RevokeDevice:
                {
                    var b = Body<RevokeBody>(req) ?? new RevokeBody();
                    bool ok = Paired != null && Paired.Remove(b.ParentId);
                    if (ok) Log.Info("RevokeDevice", "أُلغي ربط جهاز ولي أمر بواسطة " + caller.Describe() + ".");
                    return ok ? Response.Success(id, null) : Response.Fail(id, ErrorCodes.NetUnknownParent, null);
                }
                case Ops.AuthorizeUiExit:
                    lock (_sync) _exitAuthorizedSessions.Add(caller.SessionId);
                    Log.Info("AuthorizeUiExit", "سُمح بإغلاق واجهة حارس الأمن في الجلسة " + caller.SessionId + " (الحماية مستمرة في الخدمة).");
                    return Response.Success(id, null);
            }
            return Response.Fail(id, ErrorCodes.UnknownOperation, null);
        }

        static string TrimTo(string s, int n) { return s == null ? null : (s.Length > n ? s.Substring(0, n) : s); }

        static Response TxResponse(string id, TxResult r)
        {
            // The body always carries the full result (confirmed revision, per-feature state) even on failure.
            var resp = new Response { Id = id, Ok = r.Success, Code = r.Code, MessageAr = r.MessageAr, Stage = r.Stage, Body = Json.Serialize(r) };
            return resp;
        }

        public bool IsUiExitAuthorized(int sessionId) { lock (_sync) return _exitAuthorizedSessions.Contains(sessionId); }
        public void SessionEnded(int sessionId) { lock (_sync) { _exitAuthorizedSessions.Remove(sessionId); foreach (var k in _tokens.Where(t => t.Value.SessionId == sessionId).Select(t => t.Key).ToList()) _tokens.Remove(k); } }

        bool CheckToken(string token, CallerContext caller)
        {
            if (string.IsNullOrEmpty(token)) return false;
            lock (_sync)
            {
                Token t;
                if (!_tokens.TryGetValue(token, out t)) return false;
                if (_now() > t.Expires) { _tokens.Remove(token); return false; }
                if (!string.Equals(t.UserSid, caller.UserSid, StringComparison.OrdinalIgnoreCase) || t.SessionId != caller.SessionId) return false;
                t.Expires = _now().AddMinutes(TokenMinutes); // sliding
                return true;
            }
        }

        void CleanupTokens()
        {
            lock (_sync)
            {
                foreach (var k in _tokens.Where(t => _now() > t.Value.Expires).Select(t => t.Key).ToList()) _tokens.Remove(k);
                foreach (var k in _recentBlocks.Where(t => (_now() - t.Value).TotalMinutes > 5).Select(t => t.Key).ToList()) _recentBlocks.Remove(k);
            }
        }

        InventoryResult Inventory(bool refresh)
        {
            lock (_sync)
            {
                if (!refresh && _inventory != null && (_now() - _inventoryTime).TotalMinutes < 10) return _inventory;
            }
            if (_host == null) return new InventoryResult();
            var s = CurrentSettings;
            var inv = _host.BuildInventory(new ProtectedComponents(s.ApprovedRemoteTools, _installDir), s.ProtectedUsers);
            lock (_sync) { _inventory = inv; _inventoryTime = _now(); }
            return inv;
        }

        public TxResult SetAppBlocked(InstalledApp app, bool blocked, string by)
        {
            lock (_apply)
            {
                var s = Json.Clone(_settings);
                s.Apps.Rules.RemoveAll(r => r.Id == app.Id);
                if (blocked)
                {
                    if (!app.Blockable) return Fail(new TxResult(), ErrorCodes.Validation, "validate", app.NotBlockableReasonAr ?? "لا يمكن حظر هذا التطبيق.");
                    s.Apps.Rules.Add(AppRuleFactory.FromInstalledApp(app, _now()));
                }
                return ApplyLocked(s, s.Revision, true, by, false);
            }
        }

        KeywordWatchConfig KeywordConfigFor(string userSid)
        {
            var s = _settings ?? new GuardSettings();
            bool applies = s.ProtectedUsers.Any(u => string.Equals(u.Sid, userSid, StringComparison.OrdinalIgnoreCase));
            var eff = Effective(s);
            if (!applies || !eff.ProtectionEnabled || _rescue || (_safe != null && _safe.Active)) return new KeywordWatchConfig { Enabled = false };
            var domains = PolicyPlanner.ActiveDomains(eff);
            var cfg = KeywordMatcher.Compile(eff.Keywords, _keywordSalt, domains);
            if (!eff.Keywords.Enabled) { cfg.Entries.Clear(); }
            cfg.Enabled = eff.Keywords.Enabled || domains.Count > 0;
            return cfg;
        }

        // =====================================================================
        //  BLOCK EVENTS
        // =====================================================================
        public void ReportAppBlocked(ProcessFacts p, MatchDecision d)
        {
            var e = new BlockEvent
            {
                Kind = d.Kind ?? "app",
                TitleAr = AppInfo.BlockedByText,
                ReasonAr = d.ReasonAr,
                AppName = d.AppName,
                TimeUtc = _now().ToString("o", CultureInfo.InvariantCulture),
                SessionId = p.SessionId
            };
            if (!Dedupe(e.Kind + "|" + e.AppName + "|" + e.SessionId)) return;
            bool listened = HasSubscriber != null && HasSubscriber(p.SessionId);
            Raise("block", p.SessionId, e);
            if (!listened && _host != null)
            {
                try { _host.ShowBlockFallback(e); } catch (Exception ex) { Log.Warn("Block", "notify", "تعذّر عرض رسالة الحظر.", ex); }
            }
        }

        bool Dedupe(string key)
        {
            lock (_sync)
            {
                DateTime last;
                if (_recentBlocks.TryGetValue(key, out last) && (_now() - last).TotalSeconds < 10) return false;
                _recentBlocks[key] = _now();
                return true;
            }
        }

        void Raise(string kind, int session, object body)
        {
            var h = EventRaised;
            if (h == null) return;
            try { h(new GuardEvent { Kind = kind, SessionId = session, Body = body }); } catch { }
        }
    }
}

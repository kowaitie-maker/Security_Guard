using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using SecurityGuard.Common;

namespace SecurityGuard.Engine
{
    public interface IAppEnforcer
    {
        void SetRules(List<AppRule> rules, bool blockInstallers);
        List<AppRule> CurrentRules { get; }
        bool CurrentBlockInstallers { get; }
        string CurrentHash { get; }
    }

    /// <summary>Simple in-memory enforcer state (the real service wraps it with the process watcher).</summary>
    public class AppEnforcerState : IAppEnforcer
    {
        public List<AppRule> CurrentRules { get; private set; }
        public bool CurrentBlockInstallers { get; private set; }
        public string CurrentHash { get; private set; }
        public event Action Changed;
        public bool FailNextSet;
        public AppEnforcerState() { CurrentRules = new List<AppRule>(); CurrentHash = AppMatcher.ComputeHash(CurrentRules, false); }
        public void SetRules(List<AppRule> rules, bool blockInstallers)
        {
            if (FailNextSet) { FailNextSet = false; throw new InvalidOperationException("injected enforcer failure"); }
            CurrentRules = rules == null ? new List<AppRule>() : rules.ToList();
            CurrentBlockInstallers = blockInstallers;
            CurrentHash = AppMatcher.ComputeHash(CurrentRules, blockInstallers);
            var h = Changed; if (h != null) h();
        }
    }

    public interface IEngineStateStore
    {
        Journal LoadJournal();
        void SaveJournal(Journal j);
        void ClearJournal();
        PolicyLedger LoadLedger();
        void SaveLedger(PolicyLedger l);
    }

    public class FileEngineStateStore : IEngineStateStore
    {
        readonly string _journal, _ledger, _ledgerText;
        public FileEngineStateStore(string journalPath, string ledgerPath, string ledgerTextPath) { _journal = journalPath; _ledger = ledgerPath; _ledgerText = ledgerTextPath; }
        public Journal LoadJournal() { return JsonFile.Load<Journal>(_journal); }
        public void SaveJournal(Journal j) { JsonFile.Save(_journal, j); }
        public void ClearJournal() { JsonFile.Delete(_journal); }
        public PolicyLedger LoadLedger() { return JsonFile.Load<PolicyLedger>(_ledger) ?? new PolicyLedger(); }
        public void SaveLedger(PolicyLedger l)
        {
            l.UpdatedUtc = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
            JsonFile.Save(_ledger, l);
            // Plain-text mirror for SecurityGuard-Rescue.cmd (works without .NET): "HKLM\key|valueName" per line.
            var sb = new StringBuilder();
            foreach (var v in l.Values) sb.Append(RegPath.Display(v.Hive, v.Key)).Append('|').Append(v.Name).Append("\r\n");
            if (_ledgerText != null) AtomicFile.WriteAllText(_ledgerText, sb.ToString());
        }
    }

    public class MemoryEngineStateStore : IEngineStateStore
    {
        public Journal Journal;
        public PolicyLedger Ledger = new PolicyLedger();
        public bool FailSaveLedger;
        public Journal LoadJournal() { return Journal == null ? null : Json.Clone(Journal); }
        public void SaveJournal(Journal j) { Journal = Json.Clone(j); }
        public void ClearJournal() { Journal = null; }
        public PolicyLedger LoadLedger() { return Ledger.Clone(); }
        public void SaveLedger(PolicyLedger l) { if (FailSaveLedger) throw new System.IO.IOException("injected ledger failure"); Ledger = l.Clone(); }
    }

    public class ApplyOutcome
    {
        public bool Success { get; set; }
        public string Code { get; set; }
        public string Stage { get; set; }
        public bool RolledBack { get; set; }
        public bool SafeMode { get; set; }
        public List<string> Problems { get; set; }
        public List<string> Warnings { get; set; }
        public List<FeatureStatus> Features { get; set; }
        public Exception Error { get; set; }
        public string TxId { get; set; }
        public ApplyOutcome() { Problems = new List<string>(); Warnings = new List<string>(); Features = new List<FeatureStatus>(); }
    }

    /// <summary>
    /// Transactional policy engine.
    ///   journal(snapshot) -> apply -> verify (read back) -> commit
    ///   failure -> restore snapshot -> verify restore
    ///   restore failure -> safe mode: remove everything we own + stop app blocking (fail open)
    /// Foreign (not owned) values are never overwritten or deleted.
    /// </summary>
    public class PolicyEngine
    {
        readonly IRegistry _reg;
        readonly IHostsFile _hosts;
        readonly IEngineStateStore _store;
        readonly IAppEnforcer _enforcer;
        readonly object _sync = new object();

        /// <summary>Test hook: simulates the service process dying after N registry writes.</summary>
        public int CrashAfterWrites = -1;
        int _writes;

        public PolicyEngine(IRegistry reg, IHostsFile hosts, IEngineStateStore store, IAppEnforcer enforcer)
        {
            _reg = reg; _hosts = hosts; _store = store; _enforcer = enforcer;
        }

        public PolicyLedger CurrentLedger { get { return _store.LoadLedger(); } }

        bool HiveAvailable(Hive h, string key)
        {
            if (h != Hive.Users) return true;
            string sid = RegPath.SidOf(h, key);
            return sid != null && _reg.IsUserHiveLoaded(sid);
        }

        static bool IsFirefoxList(string key)
        {
            return key.IndexOf(@"\Mozilla\Firefox\", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        void CountWrite()
        {
            _writes++;
            if (CrashAfterWrites >= 0 && _writes > CrashAfterWrites) throw new SimulatedCrashException();
        }

        // =====================================================================
        //  APPLY
        // =====================================================================
        public ApplyOutcome Apply(DesiredState desired, long targetRevision)
        {
            lock (_sync)
            {
                var outcome = new ApplyOutcome { TxId = Guid.NewGuid().ToString("N").Substring(0, 12) };
                _writes = 0;

                // Stage 0: the desired state itself must be inside the policy catalog (defense against planner bugs).
                foreach (var s in desired.Scalars)
                {
                    string err = PolicyCatalog.CheckScalar(s);
                    if (err != null) { outcome.Code = ErrorCodes.Validation; outcome.Stage = "validate"; outcome.Problems.Add(err); return outcome; }
                }
                foreach (var l in desired.Lists)
                {
                    string err = PolicyCatalog.CheckList(l);
                    if (err != null) { outcome.Code = ErrorCodes.Validation; outcome.Stage = "validate"; outcome.Problems.Add(err); return outcome; }
                }

                var oldLedger = _store.LoadLedger();
                var journal = new Journal
                {
                    TxId = outcome.TxId,
                    State = "applying",
                    TargetRevision = targetRevision,
                    StartedUtc = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture),
                    PreviousLedger = oldLedger.Clone(),
                    PreviousAppRules = _enforcer.CurrentRules.ToList(),
                    PreviousBlockInstallers = _enforcer.CurrentBlockInstallers
                };

                // Stage 1: snapshot every key we may touch (and ancestors we might create).
                try
                {
                    journal.Snapshot = TakeSnapshot(KeysToSnapshot(desired, oldLedger));
                    bool hostsInvolved = desired.HostsEntries != null || oldLedger.HostsSectionOwned || HostsSection.HasSection(SafeReadHosts());
                    if (hostsInvolved)
                    {
                        string content = _hosts.Read();
                        journal.HostsSnapshotTaken = true;
                        journal.HostsExisted = content != null;
                        journal.HostsContent = content;
                    }
                    _store.SaveJournal(journal);
                }
                catch (Exception ex)
                {
                    outcome.Code = ErrorCodes.ApplyFailed; outcome.Stage = "snapshot"; outcome.Error = ex;
                    outcome.Problems.Add("تعذّر أخذ لقطة احتياطية قبل التعديل؛ لم يُعدَّل أي شيء.");
                    return outcome;
                }

                // Stage 2: apply.
                PolicyLedger newLedger;
                try
                {
                    newLedger = ApplyChanges(desired, oldLedger, outcome);
                }
                catch (SimulatedCrashException) { throw; }
                catch (Exception ex)
                {
                    outcome.Error = ex;
                    outcome.Problems.Add("فشل التطبيق: " + ex.Message);
                    return RollbackOrSafeMode(journal, outcome, "apply", oldLedger);
                }

                // Stage 3: verify by reading back what Windows actually has.
                VerifyReport report;
                try { report = Verify(desired, newLedger); }
                catch (Exception ex) { report = new VerifyReport(); report.Fail("تعذّر التحقق: " + ex.Message); outcome.Error = ex; }
                outcome.Features.AddRange(report.Features);
                if (!report.Ok)
                {
                    outcome.Problems.AddRange(report.Problems);
                    return RollbackOrSafeMode(journal, outcome, "verify", oldLedger);
                }

                // Stage 4: persist ownership (journal stays until Commit so a crash before settings are saved rolls back).
                try { _store.SaveLedger(newLedger); }
                catch (Exception ex)
                {
                    outcome.Error = ex;
                    outcome.Problems.Add("تعذّر حفظ سجل الملكية.");
                    return RollbackOrSafeMode(journal, outcome, "ledger", oldLedger);
                }
                outcome.Success = true;
                outcome.Stage = "applied";
                return outcome;
            }
        }

        /// <summary>
        /// Invoked after policies were committed, rolled back or removed. The service uses it to tell Windows that policy
        /// changed (RefreshPolicyEx), so Chrome/Edge reload their policies within seconds instead of on their own timer.
        /// </summary>
        public Action PoliciesChanged { get; set; }

        void NotifyPoliciesChanged()
        {
            var a = PoliciesChanged;
            if (a == null) return;
            try { a(); } catch (Exception ex) { Log.Warn("PolicyEngine", "notify", "تعذّر إبلاغ المتصفحات بتغيّر السياسات؛ ستقرؤها عند إعادة تشغيلها.", ex); }
        }

        /// <summary>Called after the settings file and last-known-good were saved.</summary>
        public void Commit(string txId)
        {
            lock (_sync)
            {
                var j = _store.LoadJournal();
                if (j != null && (txId == null || j.TxId == txId)) _store.ClearJournal();
            }
            NotifyPoliciesChanged();
        }

        /// <summary>Called when the caller could not save settings after a successful Apply.</summary>
        public ApplyOutcome AbortAfterApply(string txId)
        {
            ApplyOutcome result;
            lock (_sync)
            {
                var j = _store.LoadJournal();
                var o = new ApplyOutcome { TxId = txId };
                if (j == null || j.TxId != txId) { o.Problems.Add("journal missing"); return o; }
                result = RollbackOrSafeMode(j, o, "save-settings", j.PreviousLedger);
            }
            NotifyPoliciesChanged();
            return result;
        }

        List<KeyValuePair<Hive, string>> KeysToSnapshot(DesiredState d, PolicyLedger ledger)
        {
            var set = new List<KeyValuePair<Hive, string>>();
            Action<Hive, string> add = (h, k) =>
            {
                if (!HiveAvailable(h, k)) return;
                // include ancestors below "...\Software\Policies" so created parents can be removed on rollback
                string cur = k;
                while (cur != null)
                {
                    string rel = h == Hive.Users ? cur.Substring(Math.Min(cur.Length, (RegPath.SidOf(h, cur) ?? "").Length)).TrimStart('\\') : cur;
                    if (rel.Equals(@"Software\Policies", StringComparison.OrdinalIgnoreCase) || rel.Length == 0 || !rel.StartsWith(@"Software\Policies\", StringComparison.OrdinalIgnoreCase)) break;
                    if (!set.Any(x => x.Key == h && x.Value.Equals(cur, StringComparison.OrdinalIgnoreCase))) set.Add(new KeyValuePair<Hive, string>(h, cur));
                    cur = RegPath.Parent(cur);
                }
            };
            foreach (var s in d.Scalars) add(s.Hive, s.Key);
            foreach (var l in d.Lists) add(l.Hive, l.Key);
            foreach (var v in ledger.Values) add(v.Hive, v.Key);
            foreach (var k in ledger.CreatedKeys) add(k.Hive, k.Key);
            return set;
        }

        List<SnapshotKey> TakeSnapshot(List<KeyValuePair<Hive, string>> keys)
        {
            var snap = new List<SnapshotKey>();
            foreach (var kv in keys)
            {
                var sk = new SnapshotKey { Hive = kv.Key, Key = kv.Value, Existed = _reg.KeyExists(kv.Key, kv.Value) };
                if (sk.Existed)
                    foreach (var n in _reg.GetValueNames(kv.Key, kv.Value))
                    {
                        var v = _reg.GetValue(kv.Key, kv.Value, n);
                        if (v != null) sk.Values[n] = v;
                    }
                snap.Add(sk);
            }
            return snap;
        }

        void EnsureKey(Hive h, string key, PolicyLedger ledger)
        {
            // record every missing ancestor (below Software\Policies) as created by us
            var missing = new List<string>();
            string cur = key;
            while (cur != null && !_reg.KeyExists(h, cur))
            {
                missing.Add(cur);
                cur = RegPath.Parent(cur);
            }
            if (missing.Count == 0) return;
            _reg.CreateKey(h, key);
            CountWrite();
            foreach (var m in missing)
                if (!ledger.CreatedKeys.Any(x => x.Hive == h && x.Key.Equals(m, StringComparison.OrdinalIgnoreCase)))
                    ledger.CreatedKeys.Add(new OwnedKey { Hive = h, Key = m });
        }

        PolicyLedger ApplyChanges(DesiredState desired, PolicyLedger oldLedger, ApplyOutcome outcome)
        {
            var ledger = oldLedger.Clone();
            var desiredListKeys = new HashSet<string>(desired.Lists.Select(l => RegPath.Display(l.Hive, l.Key)), StringComparer.OrdinalIgnoreCase);

            // ---- a) remove stale owned scalars / lists that are no longer desired ----
            var firefoxListKeys = ledger.Values.Where(v => v.IsListEntry && IsFirefoxList(v.Key) && !desiredListKeys.Contains(RegPath.Display(v.Hive, v.Key))).Select(v => v.Key).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            foreach (var owned in ledger.Values.ToList())
            {
                if (!HiveAvailable(owned.Hive, owned.Key)) continue;
                if (owned.IsListEntry)
                {
                    if (desiredListKeys.Contains(RegPath.Display(owned.Hive, owned.Key))) continue; // handled below
                    RemoveOwnedValue(owned, ledger, outcome);
                }
                else
                {
                    var want = desired.Scalars.FirstOrDefault(s => s.Hive == owned.Hive && s.Key.Equals(owned.Key, StringComparison.OrdinalIgnoreCase) && s.Name.Equals(owned.Name, StringComparison.OrdinalIgnoreCase));
                    if (want == null) RemoveOwnedValue(owned, ledger, outcome);
                }
            }
            foreach (var key in firefoxListKeys)
                FixFirefoxListStart(Hive.LocalMachine, key, outcome);

            // ---- b) scalars ----
            foreach (var s in desired.Scalars)
            {
                if (!HiveAvailable(s.Hive, s.Key)) continue;
                var current = _reg.GetValue(s.Hive, s.Key, s.Name);
                var owned = ledger.Find(s.Hive, s.Key, s.Name);
                if (current == null)
                {
                    EnsureKey(s.Hive, s.Key, ledger);
                    _reg.SetValue(s.Hive, s.Key, s.Name, s.Value); CountWrite();
                    if (owned != null) ledger.Values.Remove(owned);
                    ledger.Values.Add(new OwnedValue { Hive = s.Hive, Key = s.Key, Name = s.Name, Value = s.Value, Feature = s.Feature });
                }
                else if (owned != null && current.SameAs(owned.Value))
                {
                    if (!current.SameAs(s.Value)) { _reg.SetValue(s.Hive, s.Key, s.Name, s.Value); CountWrite(); owned.Value = s.Value; }
                    owned.Feature = s.Feature;
                }
                else if (current.SameAs(s.Value))
                {
                    // Someone else already enforces the same value: not ours, nothing to do.
                    if (owned != null) ledger.Values.Remove(owned);
                }
                else
                {
                    if (owned != null) ledger.Values.Remove(owned);
                    outcome.Warnings.Add("سياسة موجودة مسبقًا من جهة أخرى ولم تُعدَّل: " + RegPath.Display(s.Hive, s.Key) + "\\" + s.Name + " = " + current);
                }
            }

            // ---- c) lists ----
            foreach (var l in desired.Lists)
            {
                if (!HiveAvailable(l.Hive, l.Key)) continue;
                var ours = ledger.Values.Where(v => v.IsListEntry && v.Hive == l.Hive && v.Key.Equals(l.Key, StringComparison.OrdinalIgnoreCase)).ToList();
                bool intact = ours.Count == l.Entries.Count && ours.All(o => { var c = _reg.GetValue(o.Hive, o.Key, o.Name); return c != null && c.SameAs(o.Value); })
                              && ours.Select(o => o.Value.Text).SequenceEqual(l.Entries);
                if (intact) continue;
                foreach (var o in ours) RemoveOwnedValue(o, ledger, outcome);
                if (IsFirefoxList(l.Key) && ours.Count > 0) FixFirefoxListStart(l.Hive, l.Key, outcome);

                EnsureKey(l.Hive, l.Key, ledger);
                var names = _reg.GetValueNames(l.Hive, l.Key);
                // Foreign entries keep their numbers; ours are appended after the highest number in use.
                var foreignValues = new HashSet<string>(StringComparer.Ordinal);
                long max = 0;
                foreach (var n in names)
                {
                    long idx;
                    if (long.TryParse(n, NumberStyles.None, CultureInfo.InvariantCulture, out idx))
                    {
                        if (idx > max) max = idx;
                        var fv = _reg.GetValue(l.Hive, l.Key, n);
                        if (fv != null && fv.Text != null) foreignValues.Add(fv.Text);
                    }
                }
                if (IsFirefoxList(l.Key) && max > 0 && _reg.GetValue(l.Hive, l.Key, "1") == null)
                    outcome.Warnings.Add("قائمة Firefox الموجودة من جهة أخرى لا تبدأ بالرقم 1: " + RegPath.Display(l.Hive, l.Key));
                long next = max + 1;
                foreach (var e in l.Entries)
                {
                    if (foreignValues.Contains(e)) continue; // already enforced by someone else
                    string name = next.ToString(CultureInfo.InvariantCulture);
                    next++;
                    var val = RegValue.Str(e);
                    _reg.SetValue(l.Hive, l.Key, name, val); CountWrite();
                    ledger.Values.Add(new OwnedValue { Hive = l.Hive, Key = l.Key, Name = name, Value = val, Feature = l.Feature, IsListEntry = true });
                }
            }

            // ---- d) hosts (the marked section is always ours, even if the ledger was lost) ----
            if (desired.HostsEntries != null || ledger.HostsSectionOwned || HostsSection.HasSection(SafeReadHosts()))
            {
                string content = _hosts.Read();
                var currentEntries = HostsSection.ReadEntries(content);
                var want = desired.HostsEntries ?? new List<string>();
                bool same = currentEntries.SequenceEqual(want) && (want.Count > 0) == HostsSection.HasSection(content);
                if (!same)
                {
                    if (_hosts.IsReadOnly)
                    {
                        if (want.Count > 0) throw new InvalidOperationException("ملف hosts للقراءة فقط (ضبطته جهة أخرى)؛ لم يُعدَّل.");
                    }
                    else
                    {
                        _hosts.Write(HostsSection.Replace(content, want)); CountWrite();
                        _hosts.FlushDns();
                    }
                }
                ledger.HostsSectionOwned = want.Count > 0;
            }

            // ---- e) app enforcement (in-memory, fail-open) ----
            _enforcer.SetRules(desired.AppRules ?? new List<AppRule>(), desired.BlockInstallers);

            // ---- f) remove keys we created that are now empty (deepest first) ----
            CleanupCreatedKeys(ledger);
            return ledger;
        }

        void RemoveOwnedValue(OwnedValue owned, PolicyLedger ledger, ApplyOutcome outcome)
        {
            var current = _reg.GetValue(owned.Hive, owned.Key, owned.Name);
            if (current != null && current.SameAs(owned.Value)) { _reg.DeleteValue(owned.Hive, owned.Key, owned.Name); CountWrite(); }
            else if (current != null && outcome != null)
                outcome.Warnings.Add("قيمة كان يملكها البرنامج عُدِّلت من جهة أخرى فتُركت كما هي: " + RegPath.Display(owned.Hive, owned.Key) + "\\" + owned.Name);
            ledger.Values.Remove(owned);
        }

        /// <summary>Firefox only reads a registry list if an item named "1" exists. If removing our items left a gap at 1, renumber the remaining (foreign) items.</summary>
        void FixFirefoxListStart(Hive h, string key, ApplyOutcome outcome)
        {
            if (!_reg.KeyExists(h, key)) return;
            if (_reg.GetValue(h, key, "1") != null) return;
            var items = new List<KeyValuePair<long, RegValue>>();
            foreach (var n in _reg.GetValueNames(h, key))
            {
                long idx;
                if (long.TryParse(n, NumberStyles.None, CultureInfo.InvariantCulture, out idx)) items.Add(new KeyValuePair<long, RegValue>(idx, _reg.GetValue(h, key, n)));
            }
            if (items.Count == 0) return;
            items = items.OrderBy(x => x.Key).ToList();
            foreach (var it in items) { _reg.DeleteValue(h, key, it.Key.ToString(CultureInfo.InvariantCulture)); CountWrite(); }
            for (int i = 0; i < items.Count; i++) { _reg.SetValue(h, key, (i + 1).ToString(CultureInfo.InvariantCulture), items[i].Value); CountWrite(); }
            if (outcome != null) outcome.Warnings.Add("أُعيد ترقيم عناصر قائمة Firefox لجهة أخرى حتى تبقى فعّالة بعد إزالة عناصر البرنامج: " + RegPath.Display(h, key));
        }

        void CleanupCreatedKeys(PolicyLedger ledger)
        {
            foreach (var k in ledger.CreatedKeys.OrderByDescending(x => x.Key.Length).ToList())
            {
                if (!HiveAvailable(k.Hive, k.Key)) continue;
                bool stillUsed = ledger.Values.Any(v => v.Hive == k.Hive && (v.Key.Equals(k.Key, StringComparison.OrdinalIgnoreCase) || v.Key.StartsWith(k.Key + "\\", StringComparison.OrdinalIgnoreCase)));
                if (stillUsed) continue;
                if (_reg.DeleteKeyIfEmpty(k.Hive, k.Key)) ledger.CreatedKeys.Remove(k);
            }
        }

        // =====================================================================
        //  VERIFY
        // =====================================================================
        public VerifyReport Verify(DesiredState desired, PolicyLedger ledger)
        {
            var r = new VerifyReport();
            var featureState = new Dictionary<string, FeatureStatus>(StringComparer.OrdinalIgnoreCase);
            Action<string, string, string> feat = (f, state, detail) =>
            {
                FeatureStatus fs;
                if (!featureState.TryGetValue(f, out fs)) { fs = new FeatureStatus { Feature = f, State = "applied" }; featureState[f] = fs; }
                if (state != "applied") { fs.State = state; fs.DetailAr = detail; }
            };

            foreach (var s in desired.Scalars)
            {
                if (!HiveAvailable(s.Hive, s.Key)) { feat(s.Feature, "pending-logon", "المستخدم غير مسجّل الدخول"); continue; }
                var cur = _reg.GetValue(s.Hive, s.Key, s.Name);
                var owned = ledger.Find(s.Hive, s.Key, s.Name);
                if (owned != null)
                {
                    if (cur == null || !cur.SameAs(s.Value)) r.Fail("القيمة لم تُكتب كما يجب: " + RegPath.Display(s.Hive, s.Key) + "\\" + s.Name);
                    feat(s.Feature, "applied", null);
                }
                else if (cur != null && cur.SameAs(s.Value)) feat(s.Feature, "applied", "مطبّقة مسبقًا بواسطة جهة أخرى");
                else feat(s.Feature, "conflict", "توجد سياسة مختلفة من جهة أخرى: " + s.Name);
                if (s.Hive == Hive.Users) CheckMachineOverride(s.Key, s.Name, false, s.Feature, feat);
            }

            foreach (var l in desired.Lists)
            {
                if (!HiveAvailable(l.Hive, l.Key)) { feat(l.Feature, "pending-logon", "المستخدم غير مسجّل الدخول"); continue; }
                var present = new HashSet<string>(StringComparer.Ordinal);
                foreach (var n in _reg.GetValueNames(l.Hive, l.Key))
                {
                    long idx;
                    if (!long.TryParse(n, NumberStyles.None, CultureInfo.InvariantCulture, out idx)) continue;
                    var v = _reg.GetValue(l.Hive, l.Key, n);
                    if (v != null && v.Kind == RegKinds.String) present.Add(v.Text);
                }
                foreach (var e in l.Entries)
                    if (!present.Contains(e)) { r.Fail("عنصر مفقود بعد الكتابة: " + RegPath.Display(l.Hive, l.Key) + " → " + e); break; }
                foreach (var o in ledger.Values.Where(v => v.IsListEntry && v.Hive == l.Hive && v.Key.Equals(l.Key, StringComparison.OrdinalIgnoreCase)))
                {
                    var c = _reg.GetValue(o.Hive, o.Key, o.Name);
                    if (c == null || !c.SameAs(o.Value)) { r.Fail("عنصر يملكه البرنامج غير مطابق: " + RegPath.Display(o.Hive, o.Key) + "\\" + o.Name); break; }
                }
                if (IsFirefoxList(l.Key) && _reg.GetValue(l.Hive, l.Key, "1") == null) r.Fail("قائمة Firefox بلا عنصر رقم 1 فلن يقرأها المتصفح: " + RegPath.Display(l.Hive, l.Key));
                feat(l.Feature, "applied", null);
                if (l.Hive == Hive.Users) CheckMachineOverride(RegPath.Parent(l.Key), l.Key.Substring(l.Key.LastIndexOf('\\') + 1), true, l.Feature, feat);
            }

            // ledger consistency: every owned value (in available hives) is still in place
            foreach (var o in ledger.Values)
            {
                if (!HiveAvailable(o.Hive, o.Key)) continue;
                var c = _reg.GetValue(o.Hive, o.Key, o.Name);
                if (c == null || !c.SameAs(o.Value)) r.Fail("قيمة مملوكة مفقودة: " + RegPath.Display(o.Hive, o.Key) + "\\" + o.Name);
            }

            // hosts
            if (desired.HostsEntries != null && desired.HostsEntries.Count > 0)
            {
                var entries = HostsSection.ReadEntries(_hosts.Read());
                if (!entries.SequenceEqual(desired.HostsEntries)) r.Fail("قسم حارس الأمن في ملف hosts غير مطابق بعد الكتابة.");
                feat("websites.hosts", "applied", null);
            }
            else if (ledger.HostsSectionOwned) r.Fail("قسم ملف hosts ما زال مسجّلًا رغم إيقافه.");
            else if (desired.HostsEntries == null && HostsSection.HasSection(_hosts.Read()))
                r.Fail("ما زال قسم حارس الأمن موجودًا في ملف hosts.");

            // app enforcement
            string wantHash = AppMatcher.ComputeHash(desired.AppRules ?? new List<AppRule>(), desired.BlockInstallers);
            if (_enforcer.CurrentHash != wantHash) r.Fail("قواعد حظر التطبيقات في الخدمة لا تطابق الإعدادات.");
            if (desired.AppRules != null && desired.AppRules.Count > 0) feat("apps", "applied", null);
            if (desired.BlockInstallers) feat("install.exe", "applied", null);

            r.Features.AddRange(featureState.Values);
            r.Features.AddRange(desired.Deferred);
            return r;
        }

        void CheckMachineOverride(string userKey, string name, bool isList, string feature, Action<string, string, string> feat)
        {
            // HKU\<sid>\Software\Policies\X  ->  HKLM\Software\Policies\X : machine policy wins in Chromium browsers.
            int i = userKey.IndexOf('\\');
            if (i < 0) return;
            string machineKey = userKey.Substring(i + 1);
            bool exists = isList ? _reg.KeyExists(Hive.LocalMachine, machineKey + "\\" + name) && _reg.GetValueNames(Hive.LocalMachine, machineKey + "\\" + name).Length > 0
                                 : _reg.GetValue(Hive.LocalMachine, machineKey, name) != null;
            if (exists) feat(feature, "conflict", "توجد سياسة " + name + " على مستوى الجهاز من جهة أخرى، والمتصفح يقدّمها على إعداد حارس الأمن.");
        }

        // =====================================================================
        //  ROLLBACK / SAFE MODE
        // =====================================================================
        ApplyOutcome RollbackOrSafeMode(Journal journal, ApplyOutcome outcome, string failedStage, PolicyLedger previousLedger)
        {
            outcome.Stage = failedStage;
            outcome.Success = false;
            string restoreProblem;
            if (TryRestoreSnapshot(journal, out restoreProblem))
            {
                outcome.RolledBack = true;
                outcome.Code = ErrorCodes.RolledBack;
                try { _store.ClearJournal(); } catch { }
                return outcome;
            }
            outcome.Problems.Add("فشلت الاستعادة: " + restoreProblem);
            outcome.Code = ErrorCodes.SafeMode;
            outcome.SafeMode = true;
            EnterSafeMode(journal, outcome);
            return outcome;
        }

        bool TryRestoreSnapshot(Journal j, out string problem)
        {
            problem = null;
            try
            {
                // 1) values of keys that existed
                foreach (var sk in j.Snapshot.Where(x => x.Existed).OrderBy(x => x.Key.Length))
                {
                    if (!HiveAvailable(sk.Hive, sk.Key)) continue;
                    if (!_reg.KeyExists(sk.Hive, sk.Key)) _reg.CreateKey(sk.Hive, sk.Key);
                    foreach (var n in _reg.GetValueNames(sk.Hive, sk.Key))
                        if (!sk.Values.ContainsKey(n)) _reg.DeleteValue(sk.Hive, sk.Key, n);
                    foreach (var kv in sk.Values)
                    {
                        var cur = _reg.GetValue(sk.Hive, sk.Key, kv.Key);
                        if (cur != null && cur.SameAs(kv.Value)) continue;
                        if (kv.Value.Kind != RegKinds.DWord && kv.Value.Kind != RegKinds.String) { problem = "نوع قيمة لا يمكن استعادته: " + kv.Key; return false; }
                        _reg.SetValue(sk.Hive, sk.Key, kv.Key, kv.Value);
                    }
                }
                // 2) keys that did not exist: remove (deepest first)
                foreach (var sk in j.Snapshot.Where(x => !x.Existed).OrderByDescending(x => x.Key.Length))
                {
                    if (!HiveAvailable(sk.Hive, sk.Key) || !_reg.KeyExists(sk.Hive, sk.Key)) continue;
                    foreach (var n in _reg.GetValueNames(sk.Hive, sk.Key)) _reg.DeleteValue(sk.Hive, sk.Key, n);
                    _reg.DeleteKeyIfEmpty(sk.Hive, sk.Key);
                }
                // 3) hosts
                if (j.HostsSnapshotTaken)
                {
                    string cur = _hosts.Read();
                    if (!string.Equals(cur, j.HostsContent, StringComparison.Ordinal) && j.HostsExisted) { _hosts.Write(j.HostsContent); _hosts.FlushDns(); }
                }
                // 4) enforcement + ledger
                _enforcer.SetRules(j.PreviousAppRules ?? new List<AppRule>(), j.PreviousBlockInstallers);
                _store.SaveLedger(j.PreviousLedger ?? new PolicyLedger());

                // 5) verify the restore
                foreach (var sk in j.Snapshot)
                {
                    if (!HiveAvailable(sk.Hive, sk.Key)) continue;
                    bool exists = _reg.KeyExists(sk.Hive, sk.Key);
                    if (!sk.Existed)
                    {
                        if (exists && _reg.GetValueNames(sk.Hive, sk.Key).Length > 0) { problem = "بقيت قيم في مفتاح أُنشئ أثناء الحفظ: " + RegPath.Display(sk.Hive, sk.Key); return false; }
                        continue;
                    }
                    if (!exists) { problem = "مفتاح مفقود بعد الاستعادة: " + RegPath.Display(sk.Hive, sk.Key); return false; }
                    var names = _reg.GetValueNames(sk.Hive, sk.Key);
                    if (names.Length != sk.Values.Count) { problem = "عدد القيم لا يطابق اللقطة: " + RegPath.Display(sk.Hive, sk.Key); return false; }
                    foreach (var kv in sk.Values)
                    {
                        var cur = _reg.GetValue(sk.Hive, sk.Key, kv.Key);
                        if (cur == null || !cur.SameAs(kv.Value)) { problem = "قيمة لا تطابق اللقطة: " + RegPath.Display(sk.Hive, sk.Key) + "\\" + kv.Key; return false; }
                    }
                }
                if (j.HostsSnapshotTaken && j.HostsExisted && !string.Equals(_hosts.Read(), j.HostsContent, StringComparison.Ordinal)) { problem = "ملف hosts لم يُستعد."; return false; }
                if (_enforcer.CurrentHash != AppMatcher.ComputeHash(j.PreviousAppRules ?? new List<AppRule>(), j.PreviousBlockInstallers)) { problem = "قواعد التطبيقات لم تُستعد."; return false; }
                return true;
            }
            catch (Exception ex)
            {
                problem = ex.GetType().Name + ": " + ex.Message;
                return false;
            }
        }

        void EnterSafeMode(Journal j, ApplyOutcome outcome)
        {
            // Fail open first: app blocking is in-memory and can always be switched off.
            try { _enforcer.SetRules(new List<AppRule>(), false); }
            catch (Exception ex) { outcome.Problems.Add("تعذّر إيقاف حظر التطبيقات: " + ex.Message); }
            var union = new PolicyLedger();
            try
            {
                var cur = _store.LoadLedger();
                union.Values.AddRange(cur.Values);
                union.CreatedKeys.AddRange(cur.CreatedKeys);
                union.HostsSectionOwned = cur.HostsSectionOwned;
            }
            catch { }
            if (j.PreviousLedger != null)
            {
                foreach (var v in j.PreviousLedger.Values) if (union.Find(v.Hive, v.Key, v.Name) == null) union.Values.Add(v);
                foreach (var k in j.PreviousLedger.CreatedKeys) if (!union.CreatedKeys.Any(x => x.Hive == k.Hive && x.Key.Equals(k.Key, StringComparison.OrdinalIgnoreCase))) union.CreatedKeys.Add(k);
                union.HostsSectionOwned |= j.PreviousLedger.HostsSectionOwned;
            }
            // Values written during the failed transaction may not be in any ledger yet: snapshot diff finds them.
            foreach (var sk in j.Snapshot)
            {
                if (!HiveAvailable(sk.Hive, sk.Key) || !_reg.KeyExists(sk.Hive, sk.Key)) continue;
                foreach (var n in _reg.GetValueNames(sk.Hive, sk.Key))
                {
                    if (sk.Values.ContainsKey(n)) continue;
                    var v = _reg.GetValue(sk.Hive, sk.Key, n);
                    if (v != null && union.Find(sk.Hive, sk.Key, n) == null) union.Values.Add(new OwnedValue { Hive = sk.Hive, Key = sk.Key, Name = n, Value = v });
                }
                if (!sk.Existed && !union.CreatedKeys.Any(x => x.Hive == sk.Hive && x.Key.Equals(sk.Key, StringComparison.OrdinalIgnoreCase))) union.CreatedKeys.Add(new OwnedKey { Hive = sk.Hive, Key = sk.Key });
            }
            if (HostsSection.HasSection(SafeReadHosts())) union.HostsSectionOwned = true;
            var removal = RemoveAll(union);
            outcome.Problems.AddRange(removal.Remaining.Select(x => "لم تُزل: " + x));
            try { _store.ClearJournal(); } catch { }
        }

        string SafeReadHosts() { try { return _hosts.Read(); } catch { return null; } }

        // =====================================================================
        //  REMOVE EVERYTHING WE OWN (rescue, uninstall, pause, safe mode)
        // =====================================================================
        public class RemovalReport
        {
            public List<string> Removed = new List<string>();
            public List<string> Remaining = new List<string>();
            public List<string> Skipped = new List<string>();
            public bool Ok { get { return Remaining.Count == 0; } }
        }

        public RemovalReport RemoveAllOwned()
        {
            RemovalReport report;
            lock (_sync)
            {
                var ledger = _store.LoadLedger();
                report = RemoveAll(ledger);
                try { _enforcer.SetRules(new List<AppRule>(), false); }
                catch (Exception ex) { report.Remaining.Add("app-enforcer: " + ex.Message); }
            }
            NotifyPoliciesChanged();
            return report;
        }

        RemovalReport RemoveAll(PolicyLedger ledger)
        {
            var rep = new RemovalReport();
            var keep = new PolicyLedger();
            foreach (var o in ledger.Values.ToList())
            {
                string disp = RegPath.Display(o.Hive, o.Key) + "\\" + o.Name;
                if (!HiveAvailable(o.Hive, o.Key)) { keep.Values.Add(o); rep.Skipped.Add(disp + " (المستخدم غير مسجّل الدخول؛ ستُزال عند دخوله)"); continue; }
                try
                {
                    var cur = _reg.GetValue(o.Hive, o.Key, o.Name);
                    if (cur == null) continue;
                    if (o.Value == null || cur.SameAs(o.Value)) { _reg.DeleteValue(o.Hive, o.Key, o.Name); rep.Removed.Add(disp); }
                    else rep.Skipped.Add(disp + " (عُدّلت من جهة أخرى)");
                    if (_reg.GetValue(o.Hive, o.Key, o.Name) != null && (o.Value == null || cur.SameAs(o.Value))) { rep.Remaining.Add(disp); keep.Values.Add(o); }
                }
                catch (Exception ex) { rep.Remaining.Add(disp + ": " + ex.Message); keep.Values.Add(o); }
            }
            foreach (var key in ledger.Values.Where(v => v.IsListEntry && IsFirefoxList(v.Key) && HiveAvailable(v.Hive, v.Key)).Select(v => v.Key).Distinct().ToList())
            {
                try { FixFirefoxListStart(Hive.LocalMachine, key, null); } catch (Exception ex) { rep.Remaining.Add("Firefox list renumber: " + ex.Message); }
            }
            foreach (var k in ledger.CreatedKeys.OrderByDescending(x => x.Key.Length))
            {
                if (!HiveAvailable(k.Hive, k.Key)) { keep.CreatedKeys.Add(k); continue; }
                try { if (!_reg.DeleteKeyIfEmpty(k.Hive, k.Key)) keep.CreatedKeys.Add(k); }
                catch { keep.CreatedKeys.Add(k); }
            }
            if (ledger.HostsSectionOwned || HostsSection.HasSection(SafeReadHosts()))
            {
                try
                {
                    string content = _hosts.Read();
                    if (HostsSection.HasSection(content))
                    {
                        _hosts.Write(HostsSection.Replace(content, null));
                        _hosts.FlushDns();
                        rep.Removed.Add("hosts: SecurityGuard section");
                    }
                    if (HostsSection.HasSection(_hosts.Read())) { rep.Remaining.Add("hosts section"); keep.HostsSectionOwned = true; }
                }
                catch (Exception ex) { rep.Remaining.Add("hosts: " + ex.Message); keep.HostsSectionOwned = true; }
            }
            try { _store.SaveLedger(keep); } catch (Exception ex) { rep.Remaining.Add("ledger: " + ex.Message); }
            return rep;
        }

        // =====================================================================
        //  STARTUP RECOVERY (service died mid-transaction)
        // =====================================================================
        public class RecoveryReport
        {
            public bool HadJournal;
            public bool WasCommitted;
            public bool Restored;
            public bool SafeMode;
            public string MessageAr;
        }

        public RecoveryReport RecoverInterruptedTransaction(long committedRevision)
        {
            lock (_sync)
            {
                var rep = new RecoveryReport();
                var j = _store.LoadJournal();
                if (j == null) return rep;
                rep.HadJournal = true;
                if (j.TargetRevision == committedRevision && committedRevision > 0)
                {
                    // settings were saved: the transaction actually completed, just finish it.
                    rep.WasCommitted = true;
                    _store.ClearJournal();
                    rep.MessageAr = "اكتمل الحفظ السابق قبل انقطاع الخدمة.";
                    return rep;
                }
                var o = new ApplyOutcome();
                string problem;
                if (TryRestoreSnapshot(j, out problem))
                {
                    rep.Restored = true;
                    _store.ClearJournal();
                    rep.MessageAr = "انقطعت الخدمة أثناء حفظ سابق، فاستُعيدت آخر إعدادات سليمة تلقائيًا.";
                }
                else
                {
                    rep.SafeMode = true;
                    EnterSafeMode(j, o);
                    rep.MessageAr = "انقطعت الخدمة أثناء الحفظ وتعذّرت الاستعادة الكاملة، فأُزيلت قيود البرنامج مؤقتًا (الوضع الآمن). " + problem;
                }
                return rep;
            }
        }
    }

    /// <summary>Thrown only by the test hook CrashAfterWrites to emulate a process kill (no catch/rollback runs).</summary>
    public class SimulatedCrashException : Exception
    {
        public SimulatedCrashException() : base("simulated crash") { }
    }
}

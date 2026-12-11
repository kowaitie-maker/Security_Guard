using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.DirectoryServices;
using System.IO;
using System.Linq;
using System.Security.Principal;
using Microsoft.Win32;
using SecurityGuard.Common;
using SecurityGuard.Engine;

namespace SecurityGuard.Service
{
    /// <summary>Machine-facing side of the controller: inventory, users, running processes, messages in user sessions.</summary>
    public class ServiceHost : IGuardHost
    {
        readonly bool _dryRun;
        public ProcessWatcher Watcher { get; set; }
        readonly Dictionary<string, KeyValuePair<DateTime, bool>> _adminCache = new Dictionary<string, KeyValuePair<DateTime, bool>>(StringComparer.OrdinalIgnoreCase);

        public ServiceHost(bool dryRun) { _dryRun = dryRun; }

        public bool DryRun { get { return _dryRun; } }
        public string EnforcementMode { get { return Watcher == null ? "off" : Watcher.Mode; } }

        public InventoryResult BuildInventory(ProtectedComponents prot, List<ProtectedUser> users)
        {
            try { return new AppInventory(prot, users).Build(); }
            catch (Exception ex)
            {
                Log.Error("Inventory", "build", ErrorCodes.Inventory, ArabicMessages.For(ErrorCodes.Inventory), ex);
                var r = new InventoryResult();
                r.Warnings.Add(ArabicMessages.For(ErrorCodes.Inventory));
                return r;
            }
        }

        public ExtensionsResult BuildExtensions(List<ProtectedUser> users)
        {
            try { return ExtensionInventory.Build(users); }
            catch (Exception ex)
            {
                Log.Warn("Extensions", "build", "تعذّر قراءة إضافات المتصفحات.", ex);
                var r = new ExtensionsResult();
                r.Warnings.Add("تعذّر قراءة إضافات المتصفحات المثبتة.");
                return r;
            }
        }

        /// <summary>Local accounts that have a profile on this PC (ProfileList), excluding service accounts.</summary>
        public List<LocalUser> ListUsers(string callerSid)
        {
            var list = new List<LocalUser>();
            var signedIn = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (var s in NativeMethods.EnumerateSessions())
                {
                    string sid = NativeMethods.GetSessionUserSid(s.SessionId);
                    if (sid != null) signedIn.Add(sid);
                }
            }
            catch { }
            try
            {
                using (var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var pl = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"))
                {
                    if (pl != null)
                        foreach (var sid in pl.GetSubKeyNames())
                        {
                            if (!sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) && !sid.StartsWith("S-1-12-1-", StringComparison.Ordinal)) continue;
                            if (sid.EndsWith(".bak", StringComparison.OrdinalIgnoreCase)) continue;
                            list.Add(new LocalUser
                            {
                                Sid = sid,
                                Name = NativeMethods.SidToName(sid),
                                SignedIn = signedIn.Contains(sid),
                                IsAdmin = IsUserAdmin(sid),
                                IsCaller = string.Equals(sid, callerSid, StringComparison.OrdinalIgnoreCase)
                            });
                        }
                }
            }
            catch (Exception ex) { Log.Warn("ListUsers", "read", "تعذّر قراءة حسابات Windows.", ex); }
            return list.OrderByDescending(u => u.IsCaller).ThenBy(u => u.Name).ToList();
        }

        /// <summary>Direct members of the local Administrators group (nested domain groups are not expanded).</summary>
        public bool IsUserAdmin(string sid)
        {
            if (string.IsNullOrEmpty(sid)) return false;
            lock (_adminCache)
            {
                KeyValuePair<DateTime, bool> c;
                if (_adminCache.TryGetValue(sid, out c) && (DateTime.UtcNow - c.Key).TotalMinutes < 5) return c.Value;
            }
            bool result = false;
            try
            {
                string group = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Translate(typeof(NTAccount)).Value;
                int slash = group.IndexOf('\\');
                if (slash >= 0) group = group.Substring(slash + 1);
                using (var g = new DirectoryEntry("WinNT://./" + group + ",group"))
                {
                    foreach (object m in (IEnumerable)g.Invoke("Members"))
                    {
                        using (var e = new DirectoryEntry(m))
                        {
                            var bytes = e.Properties["objectSid"].Value as byte[];
                            if (bytes != null && new SecurityIdentifier(bytes, 0).Value.Equals(sid, StringComparison.OrdinalIgnoreCase)) { result = true; break; }
                        }
                    }
                }
            }
            catch { }
            lock (_adminCache) _adminCache[sid] = new KeyValuePair<DateTime, bool>(DateTime.UtcNow, result);
            return result;
        }

        public List<string> FindRunningMatches(AppMatcher matcher, HashSet<string> sids)
        {
            var names = new List<string>();
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    if (p.Id <= 4 || p.SessionId == 0) continue;
                    string sid, pfn; long created;
                    NativeMethods.GetProcessIdentity(p.Id, out sid, out pfn, out created);
                    if (sid == null || !sids.Contains(sid)) continue;
                    var d = matcher.Evaluate(ProcessWatcher.BuildFacts(p.Id, sid, pfn));
                    if (d.Block)
                    {
                        string n = (d.AppName ?? p.ProcessName) + " (" + p.ProcessName + ".exe)";
                        if (!names.Contains(n)) names.Add(n);
                    }
                }
                catch { }
                finally { p.Dispose(); }
            }
            return names;
        }

        /// <summary>Folders where a protected user's downloaded installers usually run from.</summary>
        public Dictionary<string, List<string>> InstallerFolders(IEnumerable<ProtectedUser> users)
        {
            var map = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var u in users ?? new ProtectedUser[0])
            {
                if (u == null || u.Sid == null) continue;
                string profile = AppInventory.ProfilePath(u.Sid);
                if (string.IsNullOrEmpty(profile)) continue;
                var list = new List<string>
                {
                    Path.Combine(profile, "Downloads"),
                    Path.Combine(profile, "Desktop"),
                    Path.Combine(profile, @"OneDrive\Desktop"),
                    Path.Combine(profile, @"OneDrive\Downloads"),
                    Path.Combine(profile, @"AppData\Local\Temp"),
                    Path.Combine(profile, @"AppData\Local\Microsoft\Windows\INetCache"),
                };
                map[u.Sid] = list;
            }
            return map;
        }

        public void ShowBlockFallback(BlockEvent e)
        {
            if (e.SessionId <= 0) return;
            string msg = (e.ReasonAr ?? "") + (string.IsNullOrEmpty(e.AppName) ? "" : "\n\n" + e.AppName) + "\n\nإذا كان هذا خطأ، اطلب من ولي الأمر مراجعة الإعدادات.";
            NativeMethods.ShowMessageInSession(e.SessionId, AppInfo.BlockedByText, msg);
        }
    }

    /// <summary>Keeps the visible tray app running in the protected users' sessions (unless an admin closed it with the PIN).</summary>
    public class TrayWatchdog
    {
        readonly GuardController _ctl;
        readonly string _trayExe;
        readonly Dictionary<int, DateTime> _lastStart = new Dictionary<int, DateTime>();
        readonly HashSet<int> _known = new HashSet<int>();

        public TrayWatchdog(GuardController ctl, string trayExe) { _ctl = ctl; _trayExe = trayExe; }

        public void Tick()
        {
            if (!File.Exists(_trayExe)) return;
            var protectedSids = _ctl.ProtectedSids;
            var current = new HashSet<int>();
            List<NativeMethods.WTS_SESSION_INFO> sessions;
            try { sessions = NativeMethods.EnumerateSessions(); } catch { return; }
            foreach (var s in sessions)
            {
                if (s.SessionId == 0) continue;
                current.Add(s.SessionId);
                if (s.State != NativeMethods.WTS_CONNECTSTATE_CLASS.Active && s.State != NativeMethods.WTS_CONNECTSTATE_CLASS.Disconnected) continue;
                if (s.State != NativeMethods.WTS_CONNECTSTATE_CLASS.Active) continue; // no desktop to show it on
                string sid = NativeMethods.GetSessionUserSid(s.SessionId);
                if (sid == null || !protectedSids.Contains(sid)) continue;
                if (_ctl.IsUiExitAuthorized(s.SessionId)) continue;
                if (TrayRunningIn(s.SessionId)) continue;
                DateTime last;
                if (_lastStart.TryGetValue(s.SessionId, out last) && (DateTime.UtcNow - last).TotalSeconds < 60) continue;
                _lastStart[s.SessionId] = DateTime.UtcNow;
                try
                {
                    NativeMethods.StartProcessInSession(s.SessionId, _trayExe, "--tray");
                    Log.Info("Watchdog", "أُعيد تشغيل واجهة حارس الأمن في الجلسة " + s.SessionId + ".");
                }
                catch (Exception ex) { Log.Warn("Watchdog", "start", "تعذّر تشغيل واجهة حارس الأمن في جلسة المستخدم.", ex); }
            }
            foreach (int gone in _known.Where(k => !current.Contains(k)).ToList())
            {
                _ctl.SessionEnded(gone);
                _lastStart.Remove(gone);
            }
            _known.Clear();
            foreach (int k in current) _known.Add(k);
        }

        bool TrayRunningIn(int session)
        {
            string name = Path.GetFileNameWithoutExtension(_trayExe);
            foreach (var p in Process.GetProcessesByName(name))
            {
                try { if (p.SessionId == session) return true; }
                catch { }
                finally { p.Dispose(); }
            }
            return false;
        }
    }
}

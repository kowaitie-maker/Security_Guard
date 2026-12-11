using System;
using System.Globalization;
using System.IO;
using SecurityGuard.Common;

namespace SecurityGuard.Engine
{
    /// <summary>
    /// Used by SecurityGuard-Rescue.exe / -Recovery.exe / Setup when the service does not answer.
    /// Works directly on the files and the registry (elevated administrator required) and touches only what the ledger says we own.
    /// </summary>
    public static class OfflineTools
    {
        public static PolicyEngine.RemovalReport RemoveEverythingOwned(IRegistry reg, IHostsFile hosts, IEngineStateStore store, string rescueFlagPath, string by)
        {
            if (rescueFlagPath != null)
            {
                try
                {
                    Paths.EnsureDir(Path.GetDirectoryName(rescueFlagPath));
                    File.WriteAllText(rescueFlagPath, DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture) + " " + by);
                }
                catch (Exception ex) { Log.Warn("Rescue", "flag", "تعذّر كتابة علامة الإنقاذ.", ex); }
            }
            var engine = new PolicyEngine(reg, hosts, store, new AppEnforcerState());
            PolicyEngine.RecoveryReport rec = null;
            try { rec = engine.RecoverInterruptedTransaction(-1); }
            catch (Exception ex) { Log.Warn("Rescue", "journal", "تعذّر إكمال عملية حفظ سابقة منقطعة.", ex); }
            var rep = engine.RemoveAllOwned();
            if (rec != null && rec.HadJournal) rep.Removed.Insert(0, "journal: " + rec.MessageAr);
            Log.Warn("Rescue", "offline", "إنقاذ مباشر (" + by + "): أُزيل " + rep.Removed.Count + "، متبقٍ " + rep.Remaining.Count + "، مؤجّل " + rep.Skipped.Count + ".", null);
            return rep;
        }

        public static PolicyEngine.RemovalReport RemoveEverythingOwned(string by, bool writeRescueFlag)
        {
            return RemoveEverythingOwned(new WinRegistry(), new FileHostsFile(Paths.HostsFile),
                new FileEngineStateStore(Paths.JournalFile, Paths.LedgerFile, Paths.LedgerTextFile),
                writeRescueFlag ? Paths.RescueFlagFile : null, by);
        }

        /// <summary>PIN reset straight on the (admin-only) auth file. Same rules as through the service: recovery number + weak-PIN check + throttling.</summary>
        public static PinCheckResult ResetPinOffline(string authPath, string recoveryCode, string newPin)
        {
            var auth = new AuthStore(authPath, null, PinHasher.DefaultIterations);
            var chk = auth.VerifyRecoveryCode(recoveryCode);
            if (!chk.Ok) return chk;
            string err = auth.SetPin(newPin);
            if (err != null) return new PinCheckResult { Ok = false, Code = ErrorCodes.PinFormat, MessageAr = err };
            auth.ResetThrottle();
            Log.Warn("Recovery", "offline", "أُعيد تعيين رمز الإدارة مباشرة (الخدمة لا تستجيب) بموافقة مسؤول Windows.", null);
            return new PinCheckResult { Ok = true };
        }
    }
}

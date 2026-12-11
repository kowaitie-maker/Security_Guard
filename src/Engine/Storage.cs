using System;
using System.Globalization;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using SecurityGuard.Common;

namespace SecurityGuard.Engine
{
    /// <summary>Crash-safe file writes: temp file + flush to disk + File.Replace (keeps a .bak).</summary>
    public static class AtomicFile
    {
        public static void WriteAllText(string path, string content)
        {
            string dir = Path.GetDirectoryName(path);
            Paths.EnsureDir(dir);
            string tmp = path + ".tmp-" + Guid.NewGuid().ToString("N").Substring(0, 8);
            byte[] bytes = new UTF8Encoding(false).GetBytes(content);
            using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(true);
            }
            if (File.Exists(path))
            {
                string bak = path + ".bak";
                File.Replace(tmp, path, bak, true);
            }
            else
            {
                File.Move(tmp, path);
            }
        }

        public static string ReadAllTextOrNull(string path)
        {
            try { return File.Exists(path) ? File.ReadAllText(path, Encoding.UTF8) : null; }
            catch { return null; }
        }
    }

    /// <summary>Settings envelope with checksum so a torn/corrupted file is detected instead of half-applied.</summary>
    public class SettingsEnvelope
    {
        public int Schema { get; set; }
        public long Revision { get; set; }
        public string SavedUtc { get; set; }
        public string Sha256 { get; set; }
        public string Payload { get; set; }
    }

    public class SettingsStore
    {
        readonly string _settingsPath;
        readonly string _lkgPath;

        public SettingsStore(string settingsPath, string lkgPath) { _settingsPath = settingsPath; _lkgPath = lkgPath; }

        public string LastLoadSource { get; private set; }
        public string LastLoadProblemAr { get; private set; }

        static string Hash(string s)
        {
            using (var sha = SHA256.Create()) return CryptoUtil.ToHex(sha.ComputeHash(Encoding.UTF8.GetBytes(s)));
        }

        public static string Wrap(GuardSettings s)
        {
            string payload = Json.Serialize(s);
            var env = new SettingsEnvelope { Schema = s.SchemaVersion, Revision = s.Revision, SavedUtc = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture), Sha256 = Hash(payload), Payload = payload };
            return Json.Pretty(Json.Serialize(env));
        }

        /// <summary>Returns null if missing or corrupted.</summary>
        public static GuardSettings Unwrap(string text, out string problem)
        {
            problem = null;
            if (string.IsNullOrWhiteSpace(text)) { problem = "missing"; return null; }
            try
            {
                var env = Json.Deserialize<SettingsEnvelope>(text);
                if (env == null || env.Payload == null) { problem = "empty envelope"; return null; }
                if (!string.Equals(Hash(env.Payload), env.Sha256, StringComparison.OrdinalIgnoreCase)) { problem = "checksum mismatch"; return null; }
                var s = Json.Deserialize<GuardSettings>(env.Payload);
                if (s == null) { problem = "empty payload"; return null; }
                return s.Normalize();
            }
            catch (Exception ex) { problem = ex.GetType().Name + ": " + ex.Message; return null; }
        }

        public void Save(GuardSettings s) { AtomicFile.WriteAllText(_settingsPath, Wrap(s)); }
        public void SaveLkg(GuardSettings s) { AtomicFile.WriteAllText(_lkgPath, Wrap(s)); }

        public GuardSettings LoadLkg()
        {
            string p;
            return Unwrap(AtomicFile.ReadAllTextOrNull(_lkgPath), out p);
        }

        /// <summary>settings.json -> settings.json.bak -> lkg.json -> null (caller falls back to safe defaults).</summary>
        public GuardSettings Load()
        {
            LastLoadProblemAr = null;
            string p1, p2, p3;
            var s = Unwrap(AtomicFile.ReadAllTextOrNull(_settingsPath), out p1);
            if (s != null) { LastLoadSource = "settings"; return s; }
            s = Unwrap(AtomicFile.ReadAllTextOrNull(_settingsPath + ".bak"), out p2);
            if (s != null)
            {
                LastLoadSource = "backup";
                if (p1 != "missing") LastLoadProblemAr = "ملف الإعدادات تالف (" + p1 + ")؛ استُخدمت النسخة الاحتياطية.";
                return s;
            }
            s = Unwrap(AtomicFile.ReadAllTextOrNull(_lkgPath), out p3);
            if (s != null)
            {
                LastLoadSource = "lkg";
                LastLoadProblemAr = "ملف الإعدادات ونسخته الاحتياطية غير صالحين؛ استُخدمت آخر إعدادات سليمة.";
                return s;
            }
            LastLoadSource = "none";
            if (p1 != "missing") LastLoadProblemAr = "تعذّر قراءة أي نسخة من الإعدادات؛ بدأ البرنامج بإعدادات آمنة بلا قيود.";
            return null;
        }
    }

    public static class JsonFile
    {
        public static T Load<T>(string path) where T : class
        {
            try
            {
                string t = AtomicFile.ReadAllTextOrNull(path);
                if (t == null)
                {
                    t = AtomicFile.ReadAllTextOrNull(path + ".bak");
                    if (t == null) return null;
                }
                return Json.Deserialize<T>(t);
            }
            catch { return null; }
        }

        public static void Save(string path, object o) { AtomicFile.WriteAllText(path, Json.Pretty(Json.Serialize(o))); }

        public static void Delete(string path)
        {
            try { if (File.Exists(path)) File.Delete(path); } catch { }
            try { if (File.Exists(path + ".bak")) File.Delete(path + ".bak"); } catch { }
        }
    }

    /// <summary>Restricts a folder to SYSTEM + Administrators (used for secrets). Optionally lets Users read.</summary>
    public static class FolderAcl
    {
        public static void Restrict(string dir, bool usersCanRead)
        {
            Paths.EnsureDir(dir);
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(true, false);
            var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            if (usersCanRead)
                sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
            Directory.SetAccessControl(dir, sec);
        }
    }
}

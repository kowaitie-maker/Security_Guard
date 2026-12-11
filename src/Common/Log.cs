using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace SecurityGuard.Common
{
    public class LogEntry
    {
        public string Time { get; set; }        // ISO local time with offset
        public string Level { get; set; }       // INFO / WARN / ERROR
        public string Component { get; set; }   // service / app / parent / setup / recovery / rescue
        public string Version { get; set; }
        public string Operation { get; set; }   // e.g. "SaveSettings"
        public string Stage { get; set; }       // e.g. "verify", "rollback"
        public string Code { get; set; }        // error code (see ErrorCodes)
        public string Message { get; set; }     // Arabic, user readable
        public string Technical { get; set; }   // exception type/message/HResult/stack (redacted)
        public Dictionary<string, object> Data { get; set; }

        public string ToDetailsText()
        {
            var sb = new StringBuilder();
            sb.AppendLine("Security Guard / حارس الأمن " + (Version ?? AppInfo.Version));
            sb.AppendLine("الوقت: " + Time);
            sb.AppendLine("المستوى: " + Level + "   المكوّن: " + Component);
            if (!string.IsNullOrEmpty(Operation)) sb.AppendLine("العملية: " + Operation);
            if (!string.IsNullOrEmpty(Stage)) sb.AppendLine("المرحلة: " + Stage);
            if (!string.IsNullOrEmpty(Code)) sb.AppendLine("رمز الخطأ: " + Code);
            if (!string.IsNullOrEmpty(Message)) sb.AppendLine("الرسالة: " + Message);
            if (Data != null && Data.Count > 0)
            {
                sb.AppendLine("بيانات:");
                foreach (var kv in Data) sb.AppendLine("  " + kv.Key + " = " + Convert.ToString(kv.Value, CultureInfo.InvariantCulture));
            }
            if (!string.IsNullOrEmpty(Technical)) { sb.AppendLine("تفاصيل فنية:"); sb.AppendLine(Technical); }
            sb.AppendLine("OS: " + Environment.OSVersion.VersionString + " / " + CultureInfo.CurrentUICulture.Name + " / " + (Environment.Is64BitProcess ? "x64" : "x86"));
            return Redactor.RedactText(sb.ToString());
        }
    }

    /// <summary>
    /// Removes secrets from anything that is about to be written to a log or copied to the clipboard.
    /// Secrets must never be passed to the logger in the first place; this is a second safety net.
    /// </summary>
    public static class Redactor
    {
        static readonly string[] SensitiveKeyParts = { "pin", "password", "passwd", "secret", "token", "code", "salt", "verifier", "privatekey", "private", "signature", "key", "hash", "rmz", "رمز", "كلمة" };

        static readonly Regex KeyValuePattern = new Regex(
            @"(?i)(""?(?:pin|newpin|oldpin|password|passcode|recoverycode|pairingcode|code|token|secret|salt|verifier|signature|privatekey|m1|m2)""?\s*[:=]\s*)(""[^""]*""|[^\s,;}&]+)",
            RegexOptions.Compiled);
        static readonly Regex ArabicCodePattern = new Regex(@"((?:رمز|الرمز|كلمة المرور|رقم الاستعادة)[^:\r\n]{0,20}[:=]\s*)(\S+)", RegexOptions.Compiled);
        static readonly Regex LongSecretPattern = new Regex(@"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{40,}={0,2}|[0-9A-Fa-f]{48,})(?![A-Za-z0-9+/])", RegexOptions.Compiled);

        public static bool IsSensitiveKey(string key)
        {
            if (string.IsNullOrEmpty(key)) return false;
            string k = key.ToLowerInvariant();
            // allow-list of harmless keys that contain sensitive substrings
            if (k == "keycount" || k == "rulekey" || k == "hashalgorithm" || k == "errorcode" || k == "exitcode" || k == "statuscode" || k == "hresult" || k == "registrykey" || k == "keypath")
                return false;
            foreach (var part in SensitiveKeyParts)
                if (k.Contains(part)) return true;
            return false;
        }

        public static string RedactText(string s)
        {
            if (string.IsNullOrEmpty(s)) return s;
            s = KeyValuePattern.Replace(s, "$1***");
            s = ArabicCodePattern.Replace(s, "$1***");
            s = LongSecretPattern.Replace(s, "[محجوب]");
            return s;
        }

        public static Dictionary<string, object> RedactData(IDictionary data)
        {
            if (data == null) return null;
            var r = new Dictionary<string, object>();
            foreach (DictionaryEntry kv in data)
            {
                string key = Convert.ToString(kv.Key, CultureInfo.InvariantCulture);
                if (IsSensitiveKey(key)) { r[key] = "***"; continue; }
                object v = kv.Value;
                if (v is string) v = RedactText((string)v);
                else if (v != null && !(v is ValueType)) v = RedactText(Convert.ToString(v, CultureInfo.InvariantCulture));
                r[key] = v;
            }
            return r;
        }
    }

    public static class Log
    {
        static readonly object Sync = new object();
        static string _dir;
        static string _component = "app";
        static string _fileName = "app.log";
        const long MaxBytes = 4 * 1024 * 1024;
        const int MaxFiles = 5;

        public static string Directory { get { return _dir; } }
        public static string FilePath { get { return _dir == null ? null : Path.Combine(_dir, _fileName); } }

        public static void Init(string dir, string component)
        {
            lock (Sync)
            {
                _component = component;
                _fileName = component + ".log";
                try { Paths.EnsureDir(dir); _dir = dir; }
                catch
                {
                    try
                    {
                        _dir = Path.Combine(Path.GetTempPath(), "SecurityGuard-logs");
                        Paths.EnsureDir(_dir);
                    }
                    catch { _dir = null; }
                }
            }
        }

        public static void Info(string operation, string message) { Write("INFO", operation, null, null, message, null, null); }
        public static void Info(string operation, string message, IDictionary data) { Write("INFO", operation, null, null, message, null, data); }
        public static void Warn(string operation, string message) { Write("WARN", operation, null, null, message, null, null); }
        public static void Warn(string operation, string stage, string message, Exception ex) { Write("WARN", operation, stage, null, message, ex, null); }
        public static void Error(string operation, string stage, string code, string message, Exception ex) { Write("ERROR", operation, stage, code, message, ex, null); }
        public static void Error(string operation, string stage, string code, string message, Exception ex, IDictionary data) { Write("ERROR", operation, stage, code, message, ex, data); }

        public static string DescribeException(Exception ex)
        {
            if (ex == null) return null;
            var sb = new StringBuilder();
            int depth = 0;
            for (var e = ex; e != null && depth < 4; e = e.InnerException, depth++)
            {
                if (depth > 0) sb.AppendLine("--- inner ---");
                sb.AppendLine(e.GetType().FullName + " (HResult=0x" + e.HResult.ToString("X8") + ")");
                sb.AppendLine(e.Message);
                var w32 = e as System.ComponentModel.Win32Exception;
                if (w32 != null) sb.AppendLine("Win32Error=" + w32.NativeErrorCode);
                if (e.StackTrace != null) sb.AppendLine(e.StackTrace);
            }
            return Redactor.RedactText(sb.ToString());
        }

        public static LogEntry CreateEntry(string level, string operation, string stage, string code, string message, Exception ex, IDictionary data)
        {
            return new LogEntry
            {
                Time = DateTimeOffset.Now.ToString("yyyy-MM-ddTHH:mm:ss.fffzzz", CultureInfo.InvariantCulture),
                Level = level,
                Component = _component,
                Version = AppInfo.Version,
                Operation = operation,
                Stage = stage,
                Code = code,
                Message = Redactor.RedactText(message),
                Technical = DescribeException(ex),
                Data = Redactor.RedactData(data)
            };
        }

        static void Write(string level, string operation, string stage, string code, string message, Exception ex, IDictionary data)
        {
            LogEntry e;
            try { e = CreateEntry(level, operation, stage, code, message, ex, data); }
            catch { return; }
            string line;
            try { line = Json.Serialize(e); }
            catch { return; }
            lock (Sync)
            {
                if (_dir == null) return;
                try
                {
                    string path = Path.Combine(_dir, _fileName);
                    Rotate(path);
                    File.AppendAllText(path, line + "\r\n", new UTF8Encoding(false));
                }
                catch { /* logging must never crash the caller */ }
            }
        }

        static void Rotate(string path)
        {
            var fi = new FileInfo(path);
            if (!fi.Exists || fi.Length < MaxBytes) return;
            for (int i = MaxFiles - 1; i >= 1; i--)
            {
                string src = path + "." + i;
                string dst = path + "." + (i + 1);
                if (File.Exists(dst)) File.Delete(dst);
                if (File.Exists(src)) File.Move(src, dst);
            }
            File.Move(path, path + ".1");
        }

        /// <summary>Reads the newest entries (newest first). minLevel: INFO/WARN/ERROR.</summary>
        public static List<LogEntry> ReadRecent(string filePath, int max, string minLevel)
        {
            var result = new List<LogEntry>();
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return result;
            int min = LevelRank(minLevel);
            string[] lines;
            try
            {
                using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var sr = new StreamReader(fs, Encoding.UTF8))
                    lines = sr.ReadToEnd().Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
            }
            catch { return result; }
            for (int i = lines.Length - 1; i >= 0 && result.Count < max; i--)
            {
                try
                {
                    var e = Json.Deserialize<LogEntry>(lines[i]);
                    if (e != null && LevelRank(e.Level) >= min) result.Add(e);
                }
                catch { }
            }
            return result;
        }

        static int LevelRank(string level)
        {
            if (level == "ERROR") return 2;
            if (level == "WARN") return 1;
            return 0;
        }
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

namespace SecurityGuard.Engine
{
    public interface IHostsFile
    {
        /// <summary>null when the file does not exist.</summary>
        string Read();
        void Write(string content);
        bool IsReadOnly { get; }
        void FlushDns();
    }

    public class FileHostsFile : IHostsFile
    {
        readonly string _path;
        public FileHostsFile(string path) { _path = path; }

        public string Read() { return File.Exists(_path) ? File.ReadAllText(_path, Encoding.UTF8) : null; }

        public bool IsReadOnly
        {
            get { return File.Exists(_path) && (File.GetAttributes(_path) & FileAttributes.ReadOnly) != 0; }
        }

        public void Write(string content)
        {
            // hosts is read by the DNS client as ANSI/UTF-8; our section is pure ASCII.
            string tmp = _path + ".sg-tmp";
            File.WriteAllText(tmp, content, new UTF8Encoding(false));
            if (File.Exists(_path)) File.Replace(tmp, _path, _path + ".sg-bak", true);
            else File.Move(tmp, _path);
        }

        [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
        static extern uint DnsFlushResolverCache();

        public void FlushDns()
        {
            try { DnsFlushResolverCache(); } catch { }
        }
    }

    public class MemoryHostsFile : IHostsFile
    {
        public string Content;
        public bool ReadOnlyFlag;
        public bool FailWrite;
        public string Read() { return Content; }
        public void Write(string content) { if (FailWrite) throw new IOException("injected hosts failure"); Content = content; }
        public bool IsReadOnly { get { return ReadOnlyFlag; } }
        public void FlushDns() { }
    }

    /// <summary>Edits only the clearly marked SecurityGuard section; every other line is preserved as-is.</summary>
    public static class HostsSection
    {
        public const string Begin = "# >>> SecurityGuard BEGIN (managed by Security Guard - do not edit) >>>";
        /// <summary>Suffix on every managed line so SecurityGuard-Rescue.cmd can strip them with findstr (no .NET needed).</summary>
        public const string LineTag = "#SG-managed";
        public const string End = "# <<< SecurityGuard END <<<";

        public static List<string> ReadEntries(string content)
        {
            var hosts = new List<string>();
            if (content == null) return hosts;
            bool inside = false;
            foreach (var raw in content.Replace("\r\n", "\n").Split('\n'))
            {
                string line = raw.Trim();
                if (line.StartsWith("# >>> SecurityGuard BEGIN", StringComparison.Ordinal)) { inside = true; continue; }
                if (line.StartsWith("# <<< SecurityGuard END", StringComparison.Ordinal)) { inside = false; continue; }
                if (!inside || line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;
                var parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 2 && parts[0] == "0.0.0.0" && !hosts.Contains(parts[1])) hosts.Add(parts[1]);
            }
            return hosts;
        }

        public static bool HasSection(string content)
        {
            return content != null && content.Contains("# >>> SecurityGuard BEGIN");
        }

        /// <summary>Returns the new file content. entries == null or empty removes the section.</summary>
        public static string Replace(string content, IList<string> entries)
        {
            var kept = new List<string>();
            bool inside = false;
            if (content != null)
            {
                var lines = content.Replace("\r\n", "\n").Split('\n').ToList();
                if (lines.Count > 0 && lines[lines.Count - 1].Length == 0) lines.RemoveAt(lines.Count - 1);
                foreach (var raw in lines)
                {
                    string line = raw.Trim();
                    if (line.StartsWith("# >>> SecurityGuard BEGIN", StringComparison.Ordinal)) { inside = true; continue; }
                    if (line.StartsWith("# <<< SecurityGuard END", StringComparison.Ordinal)) { inside = false; continue; }
                    if (!inside) kept.Add(raw);
                }
            }
            var sb = new StringBuilder();
            foreach (var l in kept) sb.Append(l).Append("\r\n");
            if (entries != null && entries.Count > 0)
            {
                sb.Append(Begin).Append("\r\n");
                foreach (var h in entries)
                {
                    sb.Append("0.0.0.0 ").Append(h).Append(" ").Append(LineTag).Append("\r\n");
                    sb.Append(":: ").Append(h).Append(" ").Append(LineTag).Append("\r\n");
                }
                sb.Append(End).Append("\r\n");
            }
            return sb.ToString();
        }
    }
}

using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.Win32;
using SecurityGuard.Common;

namespace SecurityGuard.Engine
{
    public static class RegKinds
    {
        public const string DWord = "DWord";
        public const string String = "String";
    }

    public class RegValue
    {
        public string Kind { get; set; }
        public string Text { get; set; }
        public long Number { get; set; }

        public static RegValue Dword(long n) { return new RegValue { Kind = RegKinds.DWord, Number = n }; }
        public static RegValue Str(string s) { return new RegValue { Kind = RegKinds.String, Text = s }; }

        public bool SameAs(RegValue o)
        {
            if (o == null) return false;
            if (Kind != o.Kind) return false;
            if (Kind == RegKinds.DWord) return Number == o.Number;
            return string.Equals(Text, o.Text, StringComparison.Ordinal);
        }

        public override string ToString()
        {
            return Kind == RegKinds.DWord ? Number.ToString() : "\"" + Text + "\"";
        }
    }

    public enum Hive { LocalMachine, Users }

    /// <summary>Registry abstraction so the transaction engine can be tested with fault injection.</summary>
    public interface IRegistry
    {
        bool KeyExists(Hive hive, string path);
        void CreateKey(Hive hive, string path);
        /// <summary>Deletes the key only if it has no values and no sub-keys. Returns true when deleted or absent.</summary>
        bool DeleteKeyIfEmpty(Hive hive, string path);
        RegValue GetValue(Hive hive, string path, string name);
        void SetValue(Hive hive, string path, string name, RegValue value);
        void DeleteValue(Hive hive, string path, string name);
        string[] GetValueNames(Hive hive, string path);
        string[] GetSubKeyNames(Hive hive, string path);
        /// <summary>For HKEY_USERS: whether the user's hive is currently loaded (user signed in).</summary>
        bool IsUserHiveLoaded(string sid);
    }

    public static class RegPath
    {
        public static string Display(Hive hive, string path)
        {
            return (hive == Hive.LocalMachine ? "HKLM\\" : "HKU\\") + path;
        }

        public static string Parent(string path)
        {
            int i = path.LastIndexOf('\\');
            return i < 0 ? null : path.Substring(0, i);
        }

        /// <summary>First path component (the SID) for HKU paths.</summary>
        public static string SidOf(Hive hive, string path)
        {
            if (hive != Hive.Users || string.IsNullOrEmpty(path)) return null;
            int i = path.IndexOf('\\');
            return i < 0 ? path : path.Substring(0, i);
        }
    }

    public class WinRegistry : IRegistry
    {
        static RegistryKey Base(Hive hive)
        {
            return RegistryKey.OpenBaseKey(hive == Hive.LocalMachine ? RegistryHive.LocalMachine : RegistryHive.Users, RegistryView.Registry64);
        }

        public bool KeyExists(Hive hive, string path)
        {
            using (var b = Base(hive))
            using (var k = b.OpenSubKey(path, false))
                return k != null;
        }

        public void CreateKey(Hive hive, string path)
        {
            using (var b = Base(hive))
            using (var k = b.CreateSubKey(path))
            {
                if (k == null) throw new InvalidOperationException("CreateSubKey returned null: " + RegPath.Display(hive, path));
            }
        }

        public bool DeleteKeyIfEmpty(Hive hive, string path)
        {
            using (var b = Base(hive))
            {
                using (var k = b.OpenSubKey(path, false))
                {
                    if (k == null) return true;
                    if (k.ValueCount > 0 || k.SubKeyCount > 0) return false;
                }
                b.DeleteSubKey(path, false);
                return true;
            }
        }

        public RegValue GetValue(Hive hive, string path, string name)
        {
            using (var b = Base(hive))
            using (var k = b.OpenSubKey(path, false))
            {
                if (k == null) return null;
                object v = k.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (v == null) return null;
                var kind = k.GetValueKind(name);
                switch (kind)
                {
                    case RegistryValueKind.DWord: return RegValue.Dword(unchecked((uint)(int)v));
                    case RegistryValueKind.QWord: return RegValue.Dword((long)v);
                    case RegistryValueKind.String:
                    case RegistryValueKind.ExpandString: return RegValue.Str((string)v);
                    case RegistryValueKind.MultiString: return new RegValue { Kind = "MultiString", Text = string.Join("\n", (string[])v) };
                    default: return new RegValue { Kind = "Other:" + kind, Text = Convert.ToString(v) };
                }
            }
        }

        public void SetValue(Hive hive, string path, string name, RegValue value)
        {
            using (var b = Base(hive))
            using (var k = b.CreateSubKey(path))
            {
                if (k == null) throw new InvalidOperationException("cannot open " + RegPath.Display(hive, path));
                if (value.Kind == RegKinds.DWord) k.SetValue(name, unchecked((int)(uint)value.Number), RegistryValueKind.DWord);
                else if (value.Kind == RegKinds.String) k.SetValue(name, value.Text ?? "", RegistryValueKind.String);
                else throw new NotSupportedException("value kind " + value.Kind);
            }
        }

        public void DeleteValue(Hive hive, string path, string name)
        {
            using (var b = Base(hive))
            using (var k = b.OpenSubKey(path, true))
            {
                if (k == null) return;
                k.DeleteValue(name, false);
            }
        }

        public string[] GetValueNames(Hive hive, string path)
        {
            using (var b = Base(hive))
            using (var k = b.OpenSubKey(path, false))
                return k == null ? new string[0] : k.GetValueNames();
        }

        public string[] GetSubKeyNames(Hive hive, string path)
        {
            using (var b = Base(hive))
            using (var k = b.OpenSubKey(path, false))
                return k == null ? new string[0] : k.GetSubKeyNames();
        }

        public bool IsUserHiveLoaded(string sid)
        {
            using (var b = Base(Hive.Users))
                return b.GetSubKeyNames().Any(n => n.Equals(sid, StringComparison.OrdinalIgnoreCase));
        }
    }

    /// <summary>In-memory registry used by tests and by the service's --dry-run mode (persisted as JSON when a path is given).</summary>
    public class MemoryRegistry : IRegistry
    {
        public class Key
        {
            public Dictionary<string, RegValue> Values = new Dictionary<string, RegValue>(StringComparer.OrdinalIgnoreCase);
        }

        public readonly Dictionary<string, Key> Keys = new Dictionary<string, Key>(StringComparer.OrdinalIgnoreCase);
        public readonly HashSet<string> LoadedSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        /// <summary>Fault injection: throw when setting a value whose display path matches.</summary>
        public Func<string, string, bool> FailSet;
        public Func<string, string, bool> FailDelete;
        /// <summary>Fault injection: returns a different value on read (simulates a policy that "did not stick").</summary>
        public Func<string, string, RegValue, RegValue> TamperRead;
        public int SetCount;

        static string K(Hive h, string p) { return RegPath.Display(h, p).TrimEnd('\\'); }

        public bool KeyExists(Hive hive, string path) { return Keys.ContainsKey(K(hive, path)); }

        public void CreateKey(Hive hive, string path)
        {
            string full = K(hive, path);
            // create parents too (like the real registry)
            string[] parts = path.Split('\\');
            string cur = null;
            foreach (var part in parts)
            {
                cur = cur == null ? part : cur + "\\" + part;
                string kk = K(hive, cur);
                if (!Keys.ContainsKey(kk)) Keys[kk] = new Key();
            }
            if (!Keys.ContainsKey(full)) Keys[full] = new Key();
        }

        public bool DeleteKeyIfEmpty(Hive hive, string path)
        {
            string full = K(hive, path);
            Key k;
            if (!Keys.TryGetValue(full, out k)) return true;
            if (k.Values.Count > 0) return false;
            if (Keys.Keys.Any(x => x.StartsWith(full + "\\", StringComparison.OrdinalIgnoreCase))) return false;
            Keys.Remove(full);
            return true;
        }

        public RegValue GetValue(Hive hive, string path, string name)
        {
            Key k;
            if (!Keys.TryGetValue(K(hive, path), out k)) return null;
            RegValue v;
            if (!k.Values.TryGetValue(name, out v)) return null;
            var copy = new RegValue { Kind = v.Kind, Text = v.Text, Number = v.Number };
            if (TamperRead != null) copy = TamperRead(K(hive, path), name, copy);
            return copy;
        }

        public void SetValue(Hive hive, string path, string name, RegValue value)
        {
            if (FailSet != null && FailSet(K(hive, path), name)) throw new UnauthorizedAccessException("injected failure: set " + K(hive, path) + "\\" + name);
            CreateKey(hive, path);
            Keys[K(hive, path)].Values[name] = new RegValue { Kind = value.Kind, Text = value.Text, Number = value.Number };
            SetCount++;
        }

        public void DeleteValue(Hive hive, string path, string name)
        {
            if (FailDelete != null && FailDelete(K(hive, path), name)) throw new UnauthorizedAccessException("injected failure: delete " + K(hive, path) + "\\" + name);
            Key k;
            if (Keys.TryGetValue(K(hive, path), out k)) k.Values.Remove(name);
        }

        public string[] GetValueNames(Hive hive, string path)
        {
            Key k;
            return Keys.TryGetValue(K(hive, path), out k) ? k.Values.Keys.ToArray() : new string[0];
        }

        public string[] GetSubKeyNames(Hive hive, string path)
        {
            string full = K(hive, path) + "\\";
            return Keys.Keys.Where(x => x.StartsWith(full, StringComparison.OrdinalIgnoreCase))
                .Select(x => x.Substring(full.Length).Split('\\')[0]).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        }

        public bool IsUserHiveLoaded(string sid) { return LoadedSids.Contains(sid); }

        public int CountValuesUnder(string displayPrefix)
        {
            return Keys.Where(kv => kv.Key.StartsWith(displayPrefix, StringComparison.OrdinalIgnoreCase)).Sum(kv => kv.Value.Values.Count);
        }
    }
}

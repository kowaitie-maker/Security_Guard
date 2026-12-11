using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;

namespace SecurityGuard.Tests
{
    [AttributeUsage(AttributeTargets.Method)]
    public class TestAttribute : Attribute
    {
        public string Category { get; set; }
    }

    public class AssertFailed : Exception { public AssertFailed(string m) : base(m) { } }

    public static class Assert
    {
        public static void True(bool c, string msg) { if (!c) throw new AssertFailed("Expected true: " + msg); }
        public static void False(bool c, string msg) { if (c) throw new AssertFailed("Expected false: " + msg); }
        public static void Equal<T>(T expected, T actual, string msg)
        {
            if (!EqualityComparer<T>.Default.Equals(expected, actual))
                throw new AssertFailed(msg + " — expected <" + expected + "> but was <" + actual + ">");
        }
        public static void NotNull(object o, string msg) { if (o == null) throw new AssertFailed("Expected non-null: " + msg); }
        public static void Null(object o, string msg) { if (o != null) throw new AssertFailed("Expected null: " + msg + " (was " + o + ")"); }
        public static void Contains(string needle, string hay, string msg) { if (hay == null || !hay.Contains(needle)) throw new AssertFailed(msg + " — '" + needle + "' not found in '" + hay + "'"); }
        public static void NotContains(string needle, string hay, string msg) { if (hay != null && hay.Contains(needle)) throw new AssertFailed(msg + " — '" + needle + "' unexpectedly found"); }
        public static T Throws<T>(Action a, string msg) where T : Exception
        {
            try { a(); }
            catch (T ex) { return ex; }
            catch (Exception ex) { throw new AssertFailed(msg + " — expected " + typeof(T).Name + " but got " + ex.GetType().Name + ": " + ex.Message); }
            throw new AssertFailed(msg + " — expected " + typeof(T).Name + " but nothing was thrown");
        }
    }

    public static class TestRunner
    {
        public static int Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            string filter = args.Length > 0 ? args[0] : null;
            string reportPath = args.Length > 1 ? args[1] : null;
            var tests = Assembly.GetExecutingAssembly().GetTypes()
                .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Static))
                .Where(m => m.GetCustomAttributes(typeof(TestAttribute), false).Length > 0)
                .OrderBy(m => m.DeclaringType.Name).ThenBy(m => m.Name)
                .ToList();
            int pass = 0, fail = 0;
            var report = new StringBuilder();
            report.AppendLine("Security Guard automated test run " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            report.AppendLine("Machine OS: " + Environment.OSVersion + "  CLR: " + Environment.Version);
            report.AppendLine();
            foreach (var m in tests)
            {
                string name = m.DeclaringType.Name + "." + m.Name;
                if (filter != null && filter != "*" && name.IndexOf(filter, StringComparison.OrdinalIgnoreCase) < 0) continue;
                var sw = Stopwatch.StartNew();
                string line;
                try
                {
                    m.Invoke(null, null);
                    pass++;
                    line = "PASS  " + name + "  (" + sw.ElapsedMilliseconds + " ms)";
                }
                catch (TargetInvocationException tie)
                {
                    fail++;
                    var ex = tie.InnerException ?? tie;
                    line = "FAIL  " + name + "\n      " + ex.GetType().Name + ": " + ex.Message + (ex is AssertFailed ? "" : "\n" + ex.StackTrace);
                }
                Console.WriteLine(line);
                report.AppendLine(line);
            }
            string summary = "\n" + pass + " passed, " + fail + " failed, " + (pass + fail) + " total";
            Console.WriteLine(summary);
            report.AppendLine(summary);
            if (reportPath != null) File.WriteAllText(reportPath, report.ToString(), new UTF8Encoding(false));
            return fail == 0 ? 0 : 1;
        }
    }

    public static class TempDir
    {
        public static string Create()
        {
            string d = Path.Combine(Path.GetTempPath(), "sg-test-" + Guid.NewGuid().ToString("N").Substring(0, 10));
            Directory.CreateDirectory(d);
            return d;
        }

        public static void Delete(string d)
        {
            try { if (Directory.Exists(d)) Directory.Delete(d, true); } catch { }
        }
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
using SecurityGuard.Common;

namespace SecurityGuard.UI
{
    /// <summary>Common start-up for every GUI executable: logging, visual styles, global error handlers.</summary>
    public static class UiApp
    {
        [DllImport("kernel32.dll")] static extern bool AttachConsole(int pid);

        public static void Init(string component, bool machineLog)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            string dir = machineLog && CanWrite(Paths.LogDir) ? Paths.LogDir : Paths.UserLogDir("SecurityGuard");
            try { Log.Init(dir, component); } catch { }
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            Application.ThreadException += (s, e) => Unhandled(e.Exception);
            AppDomain.CurrentDomain.UnhandledException += (s, e) => Unhandled(e.ExceptionObject as Exception);
        }

        static bool CanWrite(string dir)
        {
            try
            {
                Paths.EnsureDir(dir);
                string probe = Path.Combine(dir, ".probe-" + Guid.NewGuid().ToString("N"));
                File.WriteAllText(probe, "x");
                File.Delete(probe);
                return true;
            }
            catch { return false; }
        }

        static int _inHandler;
        static void Unhandled(Exception ex)
        {
            if (ex == null || Interlocked.Exchange(ref _inHandler, 1) == 1) return;
            try
            {
                Log.Error("Unhandled", "ui", ErrorCodes.Internal, "خطأ غير متوقع في الواجهة.", ex);
                ErrorDialog.ShowException(null, ex, ServiceLogs(null));
            }
            catch { }
            finally { Interlocked.Exchange(ref _inHandler, 0); }
        }

        /// <summary>Log source for «سجل الأخطاء»: the service (if reachable) plus this program's own log; files when the service is down.</summary>
        public static Func<List<LogEntry>> ServiceLogs(Func<string> token)
        {
            return () =>
            {
                var list = new List<LogEntry>();
                PipeClient c;
                if (PipeClient.TryConnect(1500, out c))
                {
                    using (c)
                    {
                        c.Token = token == null ? null : token();
                        var r = c.Call(Ops.GetLogs, new LogsBody { Max = 400, MinLevel = "INFO" });
                        if (r.Ok) list.AddRange(r.BodyAs<List<LogEntry>>() ?? new List<LogEntry>());
                    }
                }
                else list.AddRange(LogViewer.FromFiles(400));
                try { if (Log.FilePath != null && File.Exists(Log.FilePath)) list.AddRange(Log.ReadRecent(Log.FilePath, 200, "INFO")); } catch { }
                return list;
            };
        }

        /// <summary>For tools that also have a text mode (remote shells): attaches to the parent console if there is one.</summary>
        public static bool AttachParentConsole()
        {
            try { return AttachConsole(-1); } catch { return false; }
        }
    }
}

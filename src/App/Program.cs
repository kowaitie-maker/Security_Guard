using System;
using System.Drawing;
using System.Linq;
using System.Threading;
using System.Windows.Forms;
using SecurityGuard.Common;
using SecurityGuard.UI;

namespace SecurityGuard.App
{
    /// <summary>
    /// SecurityGuard.exe
    ///   (no arguments)  open the admin window (starts the tray icon if it is not running in this session)
    ///   --tray          start minimized to the notification area (used at sign-in and by the service watchdog)
    ///   --set-pin       first-time admin PIN (must run elevated; used by setup and when no PIN exists)
    /// </summary>
    static class Program
    {
        const string MutexName = @"Local\SecurityGuard.Tray.v1";
        const string OpenEventName = @"Local\SecurityGuard.Tray.Open.v1";

        [STAThread]
        static int Main(string[] args)
        {
            bool tray = args.Any(a => a.Equals("--tray", StringComparison.OrdinalIgnoreCase));
            bool setPin = args.Any(a => a.Equals("--set-pin", StringComparison.OrdinalIgnoreCase));
            UiApp.Init(setPin ? "setpin" : "tray", false);

            if (setPin) return SetPinForm.Run();

            bool created;
            using (var mutex = new Mutex(true, MutexName, out created))
            {
                if (!created)
                {
                    // Already running in this session: ask it to open the admin window (unless we were started silently).
                    if (!tray)
                    {
                        try { using (var ev = EventWaitHandle.OpenExisting(OpenEventName)) ev.Set(); } catch { }
                    }
                    return 0;
                }
                using (var openSignal = new EventWaitHandle(false, EventResetMode.AutoReset, OpenEventName))
                {
                    Log.Info("Tray", "بدء واجهة حارس الأمن في الجلسة " + System.Diagnostics.Process.GetCurrentProcess().SessionId + ".");
                    Application.Run(new TrayApp(!tray, openSignal));
                }
                GC.KeepAlive(mutex);
            }
            return 0;
        }
    }
}

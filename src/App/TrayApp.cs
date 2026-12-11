using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Forms;
using SecurityGuard.Common;
using SecurityGuard.UI;

namespace SecurityGuard.App
{
    /// <summary>
    /// The visible part of Security Guard in each signed-in session: a shield in the notification area,
    /// block notices, the keyword watcher, and the PIN-protected admin window. × only hides the window.
    /// Protection itself runs in the Windows service; closing this program does not remove any restriction.
    /// </summary>
    public class TrayApp : ApplicationContext
    {
        readonly NotifyIcon _icon;
        readonly ToolStripMenuItem _statusItem;
        readonly Control _ui;
        readonly Icon _iconOk, _iconPaused, _iconRescue;
        readonly KeywordWatcher _watcher;
        readonly System.Windows.Forms.Timer _statusTimer;
        readonly Thread _events;
        volatile bool _stopping;
        PipeClient _eventsClient;
        AdminForm _admin;
        StatusInfo _status;
        string _lastPairingRequest;
        int _configVersion;

        public TrayApp(bool openAdmin, EventWaitHandle openSignal)
        {
            _ui = new Control();
            _ui.CreateControl();
            var h = _ui.Handle; // force handle creation for BeginInvoke

            _iconOk = Load(AppIcon.AppResource);
            _iconPaused = Load(AppIcon.PausedResource) ?? _iconOk;
            _iconRescue = Load(AppIcon.RescueResource) ?? _iconOk;

            var menu = new ContextMenuStrip { RightToLeft = RightToLeft.Yes };
            _statusItem = new ToolStripMenuItem("جارٍ قراءة الحالة...") { Enabled = false };
            var open = new ToolStripMenuItem("فتح لوحة الإدارة…") { Font = new Font(menu.Font, FontStyle.Bold) };
            open.Click += (s, e) => OpenAdmin();
            var logs = new ToolStripMenuItem("سجل الأخطاء");
            logs.Click += (s, e) => LogViewer.Show(null, UiApp.ServiceLogs(null));
            var about = new ToolStripMenuItem("حول حارس الأمن وحدود الحماية");
            about.Click += (s, e) => ShowAbout();
            var recovery = new ToolStripMenuItem("استعادة الوصول (نسيت الرمز)…");
            recovery.Click += (s, e) => StartTool(AppInfo.RecoveryExe);
            var exit = new ToolStripMenuItem("خروج كامل…");
            exit.Click += (s, e) => ExitWithPin();
            menu.Items.AddRange(new ToolStripItem[] { _statusItem, new ToolStripSeparator(), open, logs, about, new ToolStripSeparator(), recovery, exit });

            _icon = new NotifyIcon { Icon = _iconOk, Text = "حارس الأمن", ContextMenuStrip = menu, Visible = true };
            _icon.DoubleClick += (s, e) => OpenAdmin();
            _icon.BalloonTipClicked += (s, e) => OpenAdmin();

            _watcher = new KeywordWatcher(OnWatcherHit);
            _watcher.Start();

            _statusTimer = new System.Windows.Forms.Timer { Interval = 60000 };
            _statusTimer.Tick += (s, e) => { RefreshStatus(); if (++_configVersion % 2 == 0) RefreshKeywordConfig(); };
            _statusTimer.Start();

            _events = new Thread(EventLoop) { IsBackground = true, Name = "SG events" };
            _events.Start();

            if (openSignal != null)
                ThreadPool.RegisterWaitForSingleObject(openSignal, (st, to) => Post(OpenAdmin), null, -1, false);

            RefreshStatus();
            RefreshKeywordConfig();
            if (openAdmin) Post(OpenAdmin);
        }

        static Icon Load(string res)
        {
            try { return AppIcon.Named(res, SystemInformation.SmallIconSize.Width) ?? AppIcon.Get(); } catch { return AppIcon.Get(); }
        }

        void Post(Action a)
        {
            if (_stopping) return;
            try { _ui.BeginInvoke(a); } catch { }
        }

        // ------------------------------------------------------------- status

        void RefreshStatus()
        {
            ThreadPool.QueueUserWorkItem(_ =>
            {
                StatusInfo st = null;
                PipeClient c;
                if (PipeClient.TryConnect(1500, out c))
                {
                    using (c)
                    {
                        try { var r = c.Call(Ops.GetStatus, null); if (r.Ok) st = r.BodyAs<StatusInfo>(); }
                        catch { }
                    }
                }
                Post(() => ApplyStatus(st));
            });
        }

        void ApplyStatus(StatusInfo st)
        {
            _status = st;
            string line; Icon icon;
            if (st == null) { line = "خدمة الحماية لا تعمل"; icon = _iconRescue; }
            else if (!st.Ready) { line = "جارٍ تشغيل الحماية..."; icon = _iconPaused; }
            else if (st.RescueActive) { line = "وضع الإنقاذ: القيود متوقفة"; icon = _iconRescue; }
            else if (st.SafeMode) { line = "الوضع الآمن: القيود متوقفة"; icon = _iconRescue; }
            else if (st.PausedUntilUtc != null) { line = "موقوفة مؤقتًا حتى " + ShortTime(st.PausedUntilUtc); icon = _iconPaused; }
            else if (!st.ProtectionEnabled) { line = "الحماية متوقفة"; icon = _iconPaused; }
            else { line = "الحماية تعمل"; icon = _iconOk; }
            _statusItem.Text = "الحالة: " + line;
            string tip = "حارس الأمن — " + line;
            _icon.Text = tip.Length > 63 ? tip.Substring(0, 63) : tip;
            _icon.Icon = icon;
        }

        static string ShortTime(string isoUtc)
        {
            string s = Fmt.Local(isoUtc) ?? "";
            return s.Length >= 16 ? s.Substring(11, 5) : s;
        }

        void RefreshKeywordConfig()
        {
            ThreadPool.QueueUserWorkItem(_ =>
            {
                PipeClient c;
                if (!PipeClient.TryConnect(1500, out c)) return;
                using (c)
                {
                    try
                    {
                        var r = c.Call(Ops.GetKeywordWatchConfig, null);
                        if (r.Ok) _watcher.Update(r.BodyAs<KeywordWatchConfig>());
                    }
                    catch (Exception ex) { Log.Warn("Tray", "keywords", "تعذّر قراءة إعدادات الكلمات من الخدمة.", ex); }
                }
            });
        }

        // ------------------------------------------------------------- events from the service

        void EventLoop()
        {
            while (!_stopping)
            {
                PipeClient c;
                if (!PipeClient.TryConnect(3000, out c)) { Thread.Sleep(5000); continue; }
                _eventsClient = c;
                Post(RefreshStatus);
                RefreshKeywordConfig();
                try { c.ReadEvents(OnEvent, CancellationToken.None); }
                catch { }
                finally { try { c.Dispose(); } catch { } _eventsClient = null; }
                if (!_stopping) { Post(RefreshStatus); Thread.Sleep(2000); }
            }
        }

        void OnEvent(Response r)
        {
            switch (r.Code)
            {
                case "block":
                {
                    BlockEvent e = null;
                    try { e = r.BodyAs<BlockEvent>(); } catch { }
                    if (e != null) Post(() => BlockNotice.ShowEvent(e, UiApp.ServiceLogs(null)));
                    break;
                }
                case "status":
                case "settings":
                    Post(RefreshStatus);
                    RefreshKeywordConfig();
                    break;
                case "pairing":
                {
                    PairingState s = null;
                    try { s = r.BodyAs<PairingState>(); } catch { }
                    if (s != null && s.PendingRequestId != null && s.PendingRequestId != _lastPairingRequest)
                    {
                        _lastPairingRequest = s.PendingRequestId;
                        Post(() => _icon.ShowBalloonTip(15000, "حارس الأمن — طلب ربط", "جهاز «" + s.PendingParentName + "» يطلب إدارة هذا الجهاز. افتح لوحة الإدارة ← الأجهزة المرتبطة للموافقة أو الرفض.", ToolTipIcon.Warning));
                    }
                    break;
                }
            }
        }

        void OnWatcherHit(KeywordWatcher.Hit hit)
        {
            var e = new BlockEvent
            {
                Kind = hit.Kind,
                AppName = hit.Browser,
                TitleAr = AppInfo.BlockedByText,
                ReasonAr = hit.Kind == "website"
                    ? "الموقع " + hit.Domain + " محظور على هذا الحساب، وأُغلقت علامة التبويب."
                    : "تحتوي الصفحة أو عبارة البحث على كلمة من فئة «" + hit.CategoryName + "»، وأُغلقت علامة التبويب.",
                TimeUtc = DateTime.UtcNow.ToString("o")
            };
            Post(() => BlockNotice.ShowEvent(e, UiApp.ServiceLogs(null)));
            // The service log gets the category / "website" only — never the page title, URL or domain.
            var report = new BlockEvent { Kind = hit.Kind, AppName = hit.Browser, ReasonAr = hit.Kind == "website" ? "موقع محظور في متصفح غير مدعوم بالسياسات" : "كلمة من فئة «" + hit.CategoryName + "»" };
            ThreadPool.QueueUserWorkItem(_ =>
            {
                PipeClient c;
                if (!PipeClient.TryConnect(1500, out c)) return;
                using (c) { try { c.Call(Ops.ReportBlock, report); } catch { } }
            });
        }

        // ------------------------------------------------------------- admin window

        void OpenAdmin()
        {
            if (_admin != null && !_admin.IsDisposed)
            {
                if (_admin.WindowState == FormWindowState.Minimized) _admin.WindowState = FormWindowState.Normal;
                _admin.Show();
                _admin.Activate();
                return;
            }
            StatusInfo st = null;
            PipeClient c;
            if (PipeClient.TryConnect(2500, out c))
                using (c) { try { var r = c.Call(Ops.GetStatus, null); if (r.Ok) st = r.BodyAs<StatusInfo>(); } catch { } }
            if (st == null)
            {
                ErrorDialog.Show(null, ArabicMessages.For(ErrorCodes.ServiceUnavailable) + " إذا كانت القيود تمنعك من العمل استخدم «أداة الإنقاذ» من قائمة ابدأ ← حارس الأمن (تتطلب موافقة المسؤول).",
                                 ErrorCodes.ServiceUnavailable, "tray-open", null, UiApp.ServiceLogs(null));
                return;
            }
            if (!st.PinConfigured)
            {
                if (!Kit.Ask(null, "لم يُضبط رمز الإدارة بعد. ضبطه الآن يتطلب موافقة مسؤول Windows (نافذة UAC). متابعة؟")) return;
                int code;
                string self = Path.Combine(AppInfo.ExeDirectory, AppInfo.AppExe);
                if (!Elevation.RunElevated(self, "--set-pin", true, out code)) { Kit.Warn(null, ArabicMessages.For(ErrorCodes.UacCancelled)); return; }
                if (code != 0) return;
            }
            string token = AskPinAndLogin("فتح لوحة الإدارة", "أدخل رمز الإدارة (6 أرقام):");
            if (token == null) return;
            var backend = new LocalBackend(token);
            backend.Relogin = () =>
            {
                string t = null;
                _ui.Invoke((Action)(() => t = AskPinAndLogin("انتهت الجلسة", "انتهت جلسة الإدارة (15 دقيقة بدون نشاط). أدخل الرمز للمتابعة:")));
                if (t == null) return false;
                backend.SetToken(t);
                return true;
            };
            _admin = new AdminForm(backend, tx => RefreshStatus());
            _admin.FormClosed += (s, e) => { backend.Dispose(); _admin = null; RefreshStatus(); };
            _admin.Show();
            _admin.Activate();
        }

        /// <summary>Asks for the PIN until it is accepted or the user cancels. Shows throttling waits in Arabic.</summary>
        static string AskPinAndLogin(string title, string prompt)
        {
            while (true)
            {
                string pin = PinDialog.Ask(null, title, prompt);
                if (pin == null) return null;
                Response fail;
                string token = LocalBackend.Login(pin, out fail);
                if (token != null) return token;
                string msg = fail.MessageAr ?? ArabicMessages.For(fail.Code);
                if (fail.Code == ErrorCodes.ServiceUnavailable) { ErrorDialog.Show(null, msg, fail.Code, "login", null, UiApp.ServiceLogs(null)); return null; }
                if (fail.Code == ErrorCodes.PinThrottled && fail.RetryAfterSeconds > 0) msg += " (انتظر " + fail.RetryAfterSeconds + " ثانية)";
                msg += "\n\nنسيت الرمز؟ استخدم «استعادة الوصول» من قائمة أيقونة حارس الأمن.";
                Kit.Warn(null, msg);
            }
        }

        // ------------------------------------------------------------- exit / tools

        void ExitWithPin()
        {
            if (!Kit.Ask(null, "الخروج الكامل يخفي أيقونة حارس الأمن ويوقف مراقبة الكلمات في هذه الجلسة.\nحظر التطبيقات والمواقع وبقية القيود تبقى مطبّقة بواسطة الخدمة.\nلإيقاف الحماية نفسها استخدم المفتاح الرئيسي أو الإيقاف المؤقت في لوحة الإدارة.\n\nمتابعة؟")) return;
            PipeClient c;
            if (!PipeClient.TryConnect(2000, out c))
            {
                if (Kit.Ask(null, "خدمة الحماية لا تعمل حاليًا. الخروج من الواجهة؟")) ExitNow();
                return;
            }
            c.Dispose();
            string token = AskPinAndLogin("خروج كامل", "أدخل رمز الإدارة للخروج من حارس الأمن:");
            if (token == null) return;
            if (!PipeClient.TryConnect(2000, out c)) { ExitNow(); return; }
            using (c)
            {
                c.Token = token;
                var r = c.Call(Ops.AuthorizeUiExit, null);
                try { c.Call(Ops.Logout, null); } catch { }
                if (!r.Ok) { ErrorDialog.Show(null, r.MessageAr ?? ArabicMessages.For(r.Code), r.Code, "exit", null, UiApp.ServiceLogs(() => token)); return; }
            }
            Log.Info("Tray", "خروج من واجهة حارس الأمن بعد إدخال رمز الإدارة.");
            ExitNow();
        }

        void ExitNow()
        {
            _stopping = true;
            _watcher.Dispose();
            try { var ec = _eventsClient; if (ec != null) ec.Dispose(); } catch { }
            if (_admin != null && !_admin.IsDisposed) { _admin.Dispose(); _admin = null; }
            _icon.Visible = false;
            _icon.Dispose();
            _statusTimer.Dispose();
            ExitThread();
        }

        static void StartTool(string exe)
        {
            string path = Path.Combine(AppInfo.ExeDirectory, exe);
            try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); }
            catch (System.ComponentModel.Win32Exception ex)
            {
                if (ex.NativeErrorCode != 1223) ErrorDialog.Show(null, "تعذّر فتح " + exe, ErrorCodes.Internal, "start-tool", ex.Message, null);
            }
        }

        void ShowAbout()
        {
            var st = _status;
            string users = st == null || st.ProtectedUserNames.Count == 0 ? "لا أحد بعد" : string.Join("، ", st.ProtectedUserNames);
            Kit.Info(null, AppInfo.FullName + " — الإصدار " + AppInfo.Version + "\n\n" +
                "برنامج رقابة أسرية ظاهر: يعمل كخدمة Windows باسم «" + AppInfo.ServiceDisplayName + "» ويظهر بهذه الأيقونة دائمًا.\n" +
                "المستخدمون المحميون: " + users + "\n\n" +
                "ما لا يفعله البرنامج: لا يسجّل ضغطات المفاتيح، لا يقرأ محتوى الصفحات أو الرسائل، لا يلتقط الشاشة، ولا يثبت شهادات لاعتراض الاتصالات.\n" +
                "مراقبة الكلمات تقرأ عنوان نافذة المتصفح وشريط العنوان فقط.\n\n" +
                "حدود الحماية: مسؤول Windows أو من لديه وصول مادي كامل للجهاز يستطيع تجاوز أي برنامج رقابة. حظر المواقع يمكن تجاوزه بمتصفح غير مدعوم أو VPN أو DNS مشفّر.");
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && !_stopping) { _stopping = true; _icon.Visible = false; _icon.Dispose(); }
            base.Dispose(disposing);
        }
    }
}

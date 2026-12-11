using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using SecurityGuard.Common;

namespace SecurityGuard.UI
{
    public static class Theme
    {
        public static readonly Color Primary = Color.FromArgb(0, 94, 140);
        public static readonly Color PrimaryDark = Color.FromArgb(0, 64, 98);
        public static readonly Color Danger = Color.FromArgb(192, 32, 38);
        public static readonly Color DangerBack = Color.FromArgb(253, 236, 236);
        public static readonly Color Ok = Color.FromArgb(16, 124, 66);
        public static readonly Color OkBack = Color.FromArgb(232, 246, 237);
        public static readonly Color Warn = Color.FromArgb(157, 93, 0);
        public static readonly Color WarnBack = Color.FromArgb(255, 245, 222);
        public static readonly Color Muted = Color.FromArgb(96, 96, 96);
        public static readonly Color Surface = Color.FromArgb(246, 248, 250);
        public static readonly Color Border = Color.FromArgb(214, 220, 226);

        static Font _base, _bold, _title, _small, _mono;
        public static Font Base { get { return _base ?? (_base = new Font("Segoe UI", 10f)); } }
        public static Font Bold { get { return _bold ?? (_bold = new Font("Segoe UI", 10f, FontStyle.Bold)); } }
        public static Font Title { get { return _title ?? (_title = new Font("Segoe UI", 14f, FontStyle.Bold)); } }
        public static Font Small { get { return _small ?? (_small = new Font("Segoe UI", 9f)); } }
        public static Font Mono { get { return _mono ?? (_mono = new Font("Consolas", 9f)); } }

        /// <summary>Right-to-left Arabic layout for a whole form.</summary>
        public static void Apply(Form f)
        {
            f.RightToLeft = RightToLeft.Yes;
            f.RightToLeftLayout = true;
            f.Font = Base;
            f.AutoScaleDimensions = new SizeF(96F, 96F);   // layouts below are written in 96-DPI pixels
            f.AutoScaleMode = AutoScaleMode.Dpi;
            f.Load += (s, e) => f.PerformAutoScale();
            f.BackColor = Color.White;
            f.StartPosition = FormStartPosition.CenterScreen;
            try { f.Icon = AppIcon.Get(); } catch { }
        }

        public static Label Label(string text, Font font, Color color)
        {
            return new Label { Text = text, Font = font ?? Base, ForeColor = color.IsEmpty ? Color.Black : color, AutoSize = true, MaximumSize = new Size(760, 0) };
        }

        public static Button Button(string text, bool primary)
        {
            var b = new Button { Text = text, AutoSize = true, Padding = new Padding(10, 3, 10, 3), FlatStyle = FlatStyle.System, Font = Base };
            if (primary) { b.FlatStyle = FlatStyle.Flat; b.BackColor = Primary; b.ForeColor = Color.White; b.FlatAppearance.BorderSize = 0; }
            return b;
        }
    }

    /// <summary>Icon embedded as a managed resource (never extracted from the exe path, which fails for UNC paths).</summary>
    public static class AppIcon
    {
        static Icon _icon;
        public const string AppResource = "SecurityGuard.app.ico";
        public const string PausedResource = "SecurityGuard.paused.ico";
        public const string RescueResource = "SecurityGuard.rescue.ico";

        public static Icon Get()
        {
            if (_icon != null) return _icon;
            try { _icon = Named(AppResource); } catch { _icon = null; }
            if (_icon != null) return _icon;
            foreach (var asm in new[] { Assembly.GetEntryAssembly(), typeof(AppIcon).Assembly })
            {
                if (asm == null) continue;
                foreach (var name in asm.GetManifestResourceNames().Where(n => n.EndsWith(".ico", StringComparison.OrdinalIgnoreCase)))
                {
                    using (var s = asm.GetManifestResourceStream(name))
                        if (s != null) { _icon = new Icon(s); return _icon; }
                }
            }
            _icon = SystemIcons.Shield;
            return _icon;
        }

        /// <summary>An embedded icon by resource name, or null.</summary>
        public static Icon Named(string resourceName, int size = 0)
        {
            var asm = Assembly.GetEntryAssembly();
            if (asm == null) return null;
            using (var s = asm.GetManifestResourceStream(resourceName))
            {
                if (s == null) return null;
                return size > 0 ? new Icon(s, new Size(size, size)) : new Icon(s);
            }
        }

        public static Icon Sized(int size)
        {
            try { return new Icon(Get(), new Size(size, size)); } catch { return Get(); }
        }
    }

    /// <summary>Error dialog: clear Arabic message + «سجل الأخطاء» + «نسخ التفاصيل» (technical details are redacted).</summary>
    public class ErrorDialog : Form
    {
        readonly string _details;

        public ErrorDialog(string titleAr, string messageAr, string code, string stage, string technical, Func<List<LogEntry>> logs)
        {
            Theme.Apply(this);
            Text = titleAr ?? "حارس الأمن";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false; MinimizeBox = false;
            ClientSize = new Size(620, 360);

            var sb = new StringBuilder();
            sb.AppendLine("حارس الأمن — Security Guard " + AppInfo.Version);
            sb.AppendLine("الوقت: " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            sb.AppendLine("الرسالة: " + messageAr);
            if (!string.IsNullOrEmpty(code)) sb.AppendLine("الرمز: " + code);
            if (!string.IsNullOrEmpty(stage)) sb.AppendLine("المرحلة: " + stage);
            sb.AppendLine("Windows: " + Environment.OSVersion.VersionString + (Environment.Is64BitOperatingSystem ? " x64" : ""));
            if (!string.IsNullOrEmpty(technical)) { sb.AppendLine(); sb.AppendLine("تفاصيل تقنية:"); sb.AppendLine(Redactor.RedactText(technical)); }
            _details = sb.ToString();

            var icon = new PictureBox { Image = SystemIcons.Warning.ToBitmap(), SizeMode = PictureBoxSizeMode.AutoSize, Location = new Point(560, 18), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            var msg = new Label { Text = messageAr, Font = Theme.Bold, Location = new Point(20, 18), Size = new Size(530, 60), AutoEllipsis = false };
            var info = new Label { Text = (string.IsNullOrEmpty(code) ? "" : "رمز الخطأ: " + code) + (string.IsNullOrEmpty(stage) ? "" : "   المرحلة: " + stage), ForeColor = Theme.Muted, Font = Theme.Small, Location = new Point(20, 80), AutoSize = true };
            var box = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Text = _details, Font = Theme.Mono, Location = new Point(20, 106), Size = new Size(580, 190), RightToLeft = RightToLeft.No, BackColor = Theme.Surface };
            var copy = Theme.Button("نسخ التفاصيل", false);
            var log = Theme.Button("سجل الأخطاء", false);
            var close = Theme.Button("إغلاق", true);
            var flow = new FlowLayoutPanel { FlowDirection = FlowDirection.LeftToRight, Location = new Point(20, 308), Size = new Size(580, 40), RightToLeft = RightToLeft.Yes };
            flow.Controls.AddRange(new Control[] { close, copy, log });
            copy.Click += (s, e) => { if (Clip.Set(_details)) copy.Text = "نُسخت ✓"; };
            log.Click += (s, e) => LogViewer.Show(this, logs);
            log.Enabled = logs != null;
            close.Click += (s, e) => Close();
            AcceptButton = close; CancelButton = close;
            Controls.AddRange(new Control[] { icon, msg, info, box, flow });
        }

        public static void Show(IWin32Window owner, string messageAr, string code, string stage, string technical, Func<List<LogEntry>> logs)
        {
            using (var d = new ErrorDialog("حارس الأمن — خطأ", messageAr, code, stage, technical, logs)) d.ShowDialog(owner);
        }

        public static void ShowException(IWin32Window owner, Exception ex, Func<List<LogEntry>> logs)
        {
            var gx = ex as GuardException;
            if (gx != null) Show(owner, gx.MessageAr, gx.Code, gx.Stage, gx.InnerException == null ? null : Log.DescribeException(gx.InnerException), logs);
            else Show(owner, ArabicMessages.For(ErrorCodes.Internal), ErrorCodes.Internal, null, Log.DescribeException(ex), logs);
        }
    }

    public static class Clip
    {
        public static bool Set(string text)
        {
            for (int i = 0; i < 5; i++)
            {
                try { Clipboard.SetText(text ?? ""); return true; }
                catch { Thread.Sleep(80); }
            }
            return false;
        }
    }

    /// <summary>Recent log entries with copy support.</summary>
    public class LogViewer : Form
    {
        public static void Show(IWin32Window owner, Func<List<LogEntry>> source)
        {
            List<LogEntry> entries;
            try { entries = source == null ? new List<LogEntry>() : source(); }
            catch (Exception ex) { entries = new List<LogEntry> { Log.CreateEntry("ERROR", "GetLogs", null, null, "تعذّر قراءة السجل.", ex, null) }; }
            using (var f = new LogViewer(entries)) f.ShowDialog(owner);
        }

        public LogViewer(List<LogEntry> entries)
        {
            Theme.Apply(this);
            Text = "سجل الأخطاء والعمليات — حارس الأمن";
            ClientSize = new Size(900, 520);
            MinimumSize = new Size(600, 360);
            var list = new ListView { View = View.Details, FullRowSelect = true, Dock = DockStyle.Fill, HideSelection = false, RightToLeftLayout = true };
            list.Columns.Add("الوقت", 150); list.Columns.Add("المستوى", 70); list.Columns.Add("العملية", 140); list.Columns.Add("الرسالة", 480);
            foreach (var e in (entries ?? new List<LogEntry>()).OrderByDescending(x => x.Time))
            {
                var it = new ListViewItem(new[] { e.Time, e.Level, e.Operation, e.Message }) { Tag = e };
                if (e.Level == "ERROR") it.ForeColor = Theme.Danger; else if (e.Level == "WARN") it.ForeColor = Theme.Warn;
                list.Items.Add(it);
            }
            var details = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Bottom, Height = 150, Font = Theme.Mono, RightToLeft = RightToLeft.No, BackColor = Theme.Surface };
            list.SelectedIndexChanged += (s, e) => { details.Text = list.SelectedItems.Count == 0 ? "" : ((LogEntry)list.SelectedItems[0].Tag).ToDetailsText(); };
            var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 44, Padding = new Padding(6), FlowDirection = FlowDirection.LeftToRight };
            var copySel = Theme.Button("نسخ التفاصيل", false);
            var copyAll = Theme.Button("نسخ كل السجل", false);
            var folder = Theme.Button("فتح مجلد السجلات", false);
            var close = Theme.Button("إغلاق", true);
            copySel.Click += (s, e) => { if (details.Text.Length > 0) Clip.Set(details.Text); };
            copyAll.Click += (s, e) => Clip.Set(string.Join("\r\n\r\n", (entries ?? new List<LogEntry>()).Select(x => x.ToDetailsText())));
            folder.Click += (s, e) =>
            {
                string dir = Directory.Exists(Paths.LogDir) ? Paths.LogDir : Log.Directory;
                try { if (dir != null) Process.Start("explorer.exe", "\"" + dir + "\""); } catch { }
            };
            close.Click += (s, e) => Close();
            CancelButton = close;
            bar.Controls.AddRange(new Control[] { close, copySel, copyAll, folder });
            if (list.Items.Count == 0) details.Text = "لا توجد سجلات بعد.";
            Controls.Add(list);
            Controls.Add(details);
            Controls.Add(bar);
        }

        /// <summary>Reads the service log file directly (works when the service is down; the log folder is readable by users).</summary>
        public static List<LogEntry> FromFiles(int max)
        {
            var all = new List<LogEntry>();
            foreach (var dir in new[] { Paths.LogDir, Log.Directory }.Where(d => d != null && Directory.Exists(d)).Distinct())
            {
                foreach (var f in Directory.GetFiles(dir, "*.log").OrderByDescending(File.GetLastWriteTimeUtc).Take(4))
                {
                    try { all.AddRange(Log.ReadRecent(f, max, "INFO")); } catch { }
                }
            }
            return all.OrderByDescending(e => e.Time).Take(max).ToList();
        }
    }

    /// <summary>Six-digit PIN entry (digits only, masked).</summary>
    public class PinDialog : Form
    {
        readonly TextBox _box;
        public string Pin { get { return _box.Text; } }

        public PinDialog(string titleAr, string promptAr)
        {
            Theme.Apply(this);
            Text = titleAr;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false; MinimizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            TopMost = true;
            ClientSize = new Size(420, 190);
            var lbl = new Label { Text = promptAr, Location = new Point(20, 16), Size = new Size(380, 48) };
            _box = new TextBox { UseSystemPasswordChar = true, MaxLength = 6, Font = new Font("Segoe UI", 18f), Location = new Point(110, 68), Width = 200, TextAlign = HorizontalAlignment.Center, RightToLeft = RightToLeft.No };
            _box.KeyPress += (s, e) => { if (!char.IsControl(e.KeyChar) && (e.KeyChar < '0' || e.KeyChar > '9')) e.Handled = true; };
            var ok = Theme.Button("موافق", true);
            var cancel = Theme.Button("إلغاء", false);
            ok.Location = new Point(20, 135); cancel.Location = new Point(130, 135);
            ok.Click += (s, e) => { if (PinHasher.IsValidPinFormat(_box.Text)) { DialogResult = DialogResult.OK; Close(); } else { _box.Focus(); _box.SelectAll(); System.Media.SystemSounds.Beep.Play(); } };
            cancel.Click += (s, e) => { DialogResult = DialogResult.Cancel; Close(); };
            AcceptButton = ok; CancelButton = cancel;
            Controls.AddRange(new Control[] { lbl, _box, ok, cancel });
        }

        public static string Ask(IWin32Window owner, string titleAr, string promptAr)
        {
            using (var d = new PinDialog(titleAr, promptAr))
                return d.ShowDialog(owner) == DialogResult.OK ? d.Pin : null;
        }
    }

    /// <summary>Accessible on/off switch with an Arabic state label.</summary>
    public class ToggleSwitch : CheckBox
    {
        public string OnText { get; set; }
        public string OffText { get; set; }

        public ToggleSwitch()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            OnText = "مفعّل"; OffText = "متوقف";
            Size = new Size(120, 28);
            Cursor = Cursors.Hand;
            AutoSize = false;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Parent != null ? Parent.BackColor : BackColor);
            int h = Math.Min(Height - 4, 24), w = h * 2;
            bool rtl = RightToLeft == RightToLeft.Yes;
            var track = new Rectangle(rtl ? Width - w - 2 : 2, (Height - h) / 2, w, h);
            using (var path = Rounded(track, h / 2))
            using (var b = new SolidBrush(!Enabled ? Color.Silver : (Checked ? Theme.Ok : Color.FromArgb(160, 160, 160))))
                g.FillPath(b, path);
            int knob = h - 6;
            int kx = Checked ? (rtl ? track.Left + 3 : track.Right - knob - 3) : (rtl ? track.Right - knob - 3 : track.Left + 3);
            g.FillEllipse(Brushes.White, kx, track.Top + 3, knob, knob);
            // when off, say how to turn it on: users tick items and miss the switch
            var text = Checked ? OnText : OffText + (Enabled ? "  — اضغط المفتاح لتشغيله" : "");
            var tr = rtl ? new Rectangle(0, 0, Width - w - 8, Height) : new Rectangle(w + 8, 0, Width - w - 8, Height);
            TextRenderer.DrawText(g, text, Theme.Bold, tr, Enabled ? (Checked ? Theme.Ok : Theme.Warn) : Color.Gray,
                TextFormatFlags.VerticalCenter | (rtl ? TextFormatFlags.Right | TextFormatFlags.RightToLeft : TextFormatFlags.Left));
            if (Focused) ControlPaint.DrawFocusRectangle(g, new Rectangle(0, 0, Width, Height));
        }

        static GraphicsPath Rounded(Rectangle r, int radius)
        {
            var p = new GraphicsPath();
            int d = radius * 2;
            p.AddArc(r.Left, r.Top, d, d, 90, 180);
            p.AddArc(r.Right - d, r.Top, d, d, 270, 180);
            p.CloseFigure();
            return p;
        }
    }

    /// <summary>Runs work off the UI thread and returns to it (keeps the window responsive during long operations).</summary>
    public static class Background
    {
        public static void Run<T>(Control owner, Func<T> work, Action<T> done, Action<Exception> failed)
        {
            var old = owner.Cursor;
            owner.Cursor = Cursors.WaitCursor;
            var t = new Thread(() =>
            {
                T result = default(T);
                Exception error = null;
                try { result = work(); } catch (Exception ex) { error = ex; }
                try
                {
                    owner.BeginInvoke((Action)(() =>
                    {
                        owner.Cursor = old;
                        if (error != null) { if (failed != null) failed(error); }
                        else if (done != null) done(result);
                    }));
                }
                catch { }
            }) { IsBackground = true };
            t.SetApartmentState(ApartmentState.STA);
            t.Start();
        }
    }

    /// <summary>Small banner with a colored background (status / warnings).</summary>
    public class Banner : Label
    {
        public Banner() { AutoSize = false; Padding = new Padding(10, 6, 10, 6); Font = Theme.Bold; Height = 44; Dock = DockStyle.Top; TextAlign = ContentAlignment.MiddleRight; }
        public void Set(string text, Color fore, Color back) { Text = text; ForeColor = fore; BackColor = back; Visible = !string.IsNullOrEmpty(text); }
    }

    public static class Elevation
    {
        public static bool IsElevated()
        {
            try
            {
                using (var id = System.Security.Principal.WindowsIdentity.GetCurrent())
                    return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }

        /// <summary>Starts an exe elevated (UAC). Returns false if the user cancelled the UAC prompt.</summary>
        public static bool RunElevated(string exe, string args, bool wait, out int exitCode)
        {
            exitCode = -1;
            var psi = new ProcessStartInfo(exe, args ?? "") { UseShellExecute = true, Verb = "runas", WorkingDirectory = Path.GetDirectoryName(exe) };
            try
            {
                using (var p = Process.Start(psi))
                {
                    if (wait && p != null) { p.WaitForExit(); exitCode = p.ExitCode; }
                }
                return true;
            }
            catch (System.ComponentModel.Win32Exception ex)
            {
                if (ex.NativeErrorCode == 1223) return false; // ERROR_CANCELLED: UAC declined
                throw;
            }
        }
    }
}

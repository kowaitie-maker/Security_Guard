using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.Windows.Forms;
using SecurityGuard.Common;
using SecurityGuard.UI;

namespace SecurityGuard.App
{
    /// <summary>
    /// «تم الحظر بواسطة حارس الأمن» — a small top-most notice near the tray that does not steal focus.
    /// One window is reused; repeated blocks update it. Buttons: «سجل الأخطاء» and «نسخ التفاصيل».
    /// </summary>
    public class BlockNotice : Form
    {
        static BlockNotice _current;
        readonly Label _reason, _meta;
        readonly Timer _autoClose;
        string _details;
        readonly Func<List<LogEntry>> _logs;

        protected override bool ShowWithoutActivation { get { return true; } }

        BlockNotice(Func<List<LogEntry>> logs)
        {
            _logs = logs;
            Theme.Apply(this);
            Text = AppInfo.BlockedByText;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false; MinimizeBox = false;
            TopMost = true;
            ShowInTaskbar = true;
            StartPosition = FormStartPosition.Manual;
            ClientSize = new Size(440, 210);
            BackColor = Color.White;

            var head = new Panel { Dock = DockStyle.Top, Height = 54, BackColor = Theme.DangerBack };
            var pic = new PictureBox { Image = AppIcon.Sized(32).ToBitmap(), SizeMode = PictureBoxSizeMode.CenterImage, Dock = DockStyle.Right, Width = 52 };
            var title = new Label { Text = AppInfo.BlockedByText, Dock = DockStyle.Fill, Font = new Font(Theme.Bold.FontFamily, 13f, FontStyle.Bold), ForeColor = Theme.Danger, TextAlign = ContentAlignment.MiddleRight, Padding = new Padding(0, 0, 6, 0) };
            head.Controls.Add(title);
            head.Controls.Add(pic);

            _reason = new Label { Location = new Point(14, 64), Size = new Size(412, 58), Font = Theme.Base };
            _meta = new Label { Location = new Point(14, 122), Size = new Size(412, 24), ForeColor = Theme.Muted, Font = Theme.Small };

            var ok = Theme.Button("حسنًا", true);
            var logsButton = Theme.Button("سجل الأخطاء", false);
            var copy = Theme.Button("نسخ التفاصيل", false);
            ok.Location = new Point(14, 160); logsButton.Location = new Point(120, 160); copy.Location = new Point(250, 160);
            ok.Click += (s, e) => Close();
            logsButton.Click += (s, e) => LogViewer.Show(this, _logs);
            copy.Click += (s, e) => Clip.Set(_details);

            Controls.AddRange(new Control[] { _reason, _meta, ok, logsButton, copy });
            Controls.Add(head);

            _autoClose = new Timer { Interval = 30000 };
            _autoClose.Tick += (s, e) => Close();
            FormClosed += (s, e) => { _autoClose.Dispose(); if (_current == this) _current = null; };
        }

        void SetEvent(BlockEvent e)
        {
            string kind = KindAr(e.Kind);
            _reason.Text = string.IsNullOrEmpty(e.ReasonAr) ? "هذا المحتوى غير مسموح على هذا الحساب." : e.ReasonAr;
            DateTime t;
            string when = DateTime.TryParse(e.TimeUtc, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out t) ? t.ToLocalTime().ToString("HH:mm:ss") : DateTime.Now.ToString("HH:mm:ss");
            _meta.Text = kind + (string.IsNullOrEmpty(e.AppName) ? "" : " — " + e.AppName) + " — " + when + "   (لطلب السماح تواصل مع ولي الأمر)";
            _details = AppInfo.BlockedByText + "\r\nالنوع: " + kind + "\r\nالسبب: " + _reason.Text + (string.IsNullOrEmpty(e.AppName) ? "" : "\r\nالبرنامج: " + e.AppName) +
                       "\r\nالوقت: " + when + "\r\nالجهاز: " + Environment.MachineName + "\r\nالإصدار: " + AppInfo.Version;
            _autoClose.Stop();
            _autoClose.Start();
        }

        static string KindAr(string kind)
        {
            switch (kind)
            {
                case "app": return "تطبيق محظور";
                case "installer": return "تثبيت برنامج";
                case "keyword": return "كلمة محظورة";
                case "website": return "موقع محظور";
                default: return "حظر";
            }
        }

        public static void ShowEvent(BlockEvent e, Func<List<LogEntry>> logs)
        {
            if (e == null) return;
            if (_current == null || _current.IsDisposed)
            {
                _current = new BlockNotice(logs);
                var wa = Screen.PrimaryScreen.WorkingArea;
                _current.Location = new Point(wa.Right - _current.Width - 12, wa.Bottom - _current.Height - 12);
                _current.SetEvent(e);
                _current.Show();
                // re-anchor after DPI auto-scaling changed the size
                _current.Location = new Point(wa.Right - _current.Width - 12, wa.Bottom - _current.Height - 12);
            }
            else
            {
                _current.SetEvent(e);
                if (!_current.Visible) _current.Show();
            }
        }
    }
}

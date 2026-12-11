using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;
using SecurityGuard.Common;
using SecurityGuard.UI;

namespace SecurityGuard.Setup
{
    /// <summary>Install / upgrade wizard: summary → progress → first PIN → finish.</summary>
    public class InstallForm : Form
    {
        readonly Panel _intro, _work, _done;
        readonly CheckBox _desktop, _openAdmin;
        readonly ListBox _steps;
        readonly Label _doneText;
        readonly Button _install, _cancel, _finish;
        readonly InstalledInfo _before;
        bool _busy;

        public static int RunUi()
        {
            using (var f = new InstallForm()) { Application.Run(f); return f.DialogResult == DialogResult.OK ? 0 : 1; }
        }

        public InstallForm()
        {
            Theme.Apply(this);
            Text = "إعداد " + AppInfo.FullName + " — الإصدار " + AppInfo.Version;
            ClientSize = new Size(720, 520);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            _before = Installer.Detect();

            var head = new Panel { Dock = DockStyle.Top, Height = 64, BackColor = Theme.Surface };
            head.Controls.Add(new Label { Text = AppInfo.FullName, Dock = DockStyle.Fill, Font = new Font(Theme.Bold.FontFamily, 15f, FontStyle.Bold), ForeColor = Theme.PrimaryDark, TextAlign = ContentAlignment.MiddleRight, Padding = new Padding(0, 0, 16, 0) });
            head.Controls.Add(new PictureBox { Image = AppIcon.Sized(48).ToBitmap(), SizeMode = PictureBoxSizeMode.CenterImage, Dock = DockStyle.Right, Width = 70 });

            // ---- intro
            _intro = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16) };
            var s = Kit.Stack();
            string mode;
            if (!_before.Installed) mode = "سيُثبَّت البرنامج لأول مرة في: " + Installer.DefaultDir;
            else
            {
                int cmp = Installer.CompareVersions(_before.Version, AppInfo.Version);
                mode = cmp < 0 ? "مثبت حاليًا الإصدار " + _before.Version + " — سيُحدَّث إلى " + AppInfo.Version + " مع الاحتفاظ بكل الإعدادات والرمز والأجهزة المرتبطة."
                     : cmp == 0 ? "الإصدار " + AppInfo.Version + " مثبت بالفعل — سيُعاد تثبيت الملفات (إصلاح) مع الاحتفاظ بالإعدادات."
                     : "⚠ مثبت حاليًا إصدار أحدث (" + _before.Version + "). سيُستبدل بالإصدار الأقدم " + AppInfo.Version + " مع الاحتفاظ بالإعدادات.";
            }
            s.Controls.Add(Kit.Head(mode));
            s.Controls.Add(Kit.Note(
                "ما الذي سيُثبَّت:\n" +
                "• خدمة Windows ظاهرة باسم «" + AppInfo.ServiceDisplayName + "» تعمل تلقائيًا مع تشغيل الجهاز.\n" +
                "• أيقونة درع في شريط المهام لكل مستخدم يسجّل الدخول، ولوحة إدارة محمية برمز من 6 أرقام.\n" +
                "• أدوات «استعادة الوصول» و«الإنقاذ» في قائمة ابدأ ← " + AppInfo.NameAr + ".\n" +
                "• قاعدتان في جدار حماية Windows تسمحان بالربط مع تطبيق ولي الأمر من الشبكة المحلية فقط.\n\n" +
                "مهم:\n" +
                "• لن يُحظر أي شيء بعد التثبيت. كل الميزات متوقفة حتى تفعّلها أنت من لوحة الإدارة وتحفظ.\n" +
                "• البرنامج ظاهر دائمًا، لا يسجّل ضغطات المفاتيح، لا يقرأ محتوى الصفحات، ولا يثبت شهادات لاعتراض الاتصالات.\n" +
                "• تحديث البرنامج لاحقًا يحتفظ بالإعدادات؛ وإزالته من «التطبيقات المثبتة» في Windows تتطلب رمز الإدارة أو رقم الاستعادة."));
            _desktop = new CheckBox { Text = "إنشاء اختصار على سطح المكتب لكل المستخدمين", Checked = true, AutoSize = true, Margin = new Padding(3, 10, 3, 3) };
            s.Controls.Add(_desktop);
            if (!Elevation.IsElevated()) s.Controls.Add(Kit.Note("⚠ الإعداد لا يعمل بصلاحيات المسؤول."));
            _intro.Controls.Add(s);

            // ---- progress
            _work = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16), Visible = false };
            _steps = new ListBox { Dock = DockStyle.Fill, IntegralHeight = false, Font = Theme.Base };
            _work.Controls.Add(_steps);
            _work.Controls.Add(new Label { Text = "جارٍ التثبيت... لا تُغلق هذه النافذة.", Dock = DockStyle.Top, Height = 32, Font = Theme.Bold });

            // ---- done
            _done = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16), Visible = false };
            var ds = Kit.Stack();
            _doneText = new Label { AutoSize = true, MaximumSize = new Size(660, 0), Font = Theme.Base };
            ds.Controls.Add(_doneText);
            _openAdmin = new CheckBox { Text = "فتح لوحة الإدارة الآن", Checked = true, AutoSize = true, Margin = new Padding(3, 12, 3, 3) };
            ds.Controls.Add(_openAdmin);
            _done.Controls.Add(ds);

            var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 54, Padding = new Padding(12, 8, 12, 8), FlowDirection = FlowDirection.LeftToRight, BackColor = Theme.Surface };
            _install = Theme.Button(_before.Installed ? "تحديث" : "تثبيت", true);
            _cancel = Theme.Button("إلغاء", false);
            _finish = Theme.Button("إنهاء", true);
            _finish.Visible = false;
            var logs = Theme.Button("سجل الإعداد", false);
            _install.Click += (x, e) => Install();
            _cancel.Click += (x, e) => Close();
            _finish.Click += (x, e) => Finish();
            logs.Click += (x, e) => LogViewer.Show(this, () => Log.ReadRecent(Log.FilePath, 500, "INFO"));
            bar.Controls.AddRange(new Control[] { _install, _finish, _cancel, logs });

            Controls.Add(_done); Controls.Add(_work); Controls.Add(_intro);
            Controls.Add(head); Controls.Add(bar);
            AcceptButton = _install;
            FormClosing += (x, e) => { if (_busy) e.Cancel = true; };
        }

        void Step(string text)
        {
            if (InvokeRequired) { BeginInvoke((Action)(() => Step(text))); return; }
            _steps.Items.Add("• " + text);
            _steps.TopIndex = Math.Max(0, _steps.Items.Count - 1);
        }

        void Install()
        {
            if (_before.Installed && Installer.CompareVersions(_before.Version, AppInfo.Version) > 0 &&
                !Kit.Ask(this, "الإصدار المثبت أحدث من هذا الإعداد. الاستمرار سيثبت إصدارًا أقدم. متابعة؟")) return;
            _busy = true;
            _intro.Visible = false; _work.Visible = true;
            _install.Enabled = false; _cancel.Enabled = false;
            bool desktop = _desktop.Checked;
            Background.Run(this, () => { Installer.Install(desktop, Step); return Installer.ServiceStatus(); }, st =>
            {
                _busy = false;
                Step("✓ اكتمل.");
                if (st != null && !st.PinConfigured)
                {
                    Kit.Info(this, "الخطوة الأخيرة: اختر رمز الإدارة (6 أرقام).");
                    while (!SetPinForm.Ask(this))
                        if (Kit.Ask(this, "بدون رمز إدارة لا يمكن فتح لوحة الإدارة (يمكن ضبطه لاحقًا عند فتحها، بموافقة المسؤول). تخطي هذه الخطوة؟")) break;
                }
                ShowDone(true, null);
            }, ex =>
            {
                _busy = false;
                var sx = ex as SetupException;
                string msg = sx != null ? sx.Message : "فشل التثبيت: " + ex.Message;
                Step("✗ " + msg);
                ShowDone(false, msg);
                ErrorDialog.Show(this, msg + "\n" + (_before.Installed ? "أُعيد الإصدار السابق كما كان." : "أُزيل ما أُنشئ أثناء المحاولة."),
                    ErrorCodes.SetupFailed, sx == null ? "install" : sx.Stage, Log.DescribeException(ex.InnerException ?? ex), () => Log.ReadRecent(Log.FilePath, 500, "INFO"));
            });
        }

        void ShowDone(bool ok, string error)
        {
            _work.Visible = false; _done.Visible = true;
            _install.Visible = false; _cancel.Visible = false; _finish.Visible = true;
            AcceptButton = _finish;
            _openAdmin.Visible = ok;
            _doneText.ForeColor = ok ? Color.Black : Theme.Danger;
            _doneText.Text = ok
                ? "✓ تم " + (_before.Installed ? "تحديث" : "تثبيت") + " حارس الأمن " + AppInfo.Version + ".\n\n" +
                  "الخطوات التالية:\n1) افتح لوحة الإدارة وأدخل الرمز.\n2) في «الحالة» حدّد حساب Windows المحمي (يمكن أن يكون حسابك الحالي).\n" +
                  "3) فعّل ما تحتاجه فقط (التطبيقات، المواقع، الكلمات...) ثم «حفظ وتطبيق».\n\n" +
                  "إذا نسيت الرمز: قائمة ابدأ ← " + AppInfo.NameAr + " ← استعادة الوصول (موافقة المسؤول + رقم الاستعادة).\n" +
                  "إذا منعتك القيود من العمل: قائمة ابدأ ← " + AppInfo.NameAr + " ← أداة الإنقاذ."
                : "✗ " + error + "\n\nلم يكتمل التثبيت. التفاصيل في «سجل الإعداد».";
            DialogResult = ok ? DialogResult.OK : DialogResult.Abort;
        }

        void Finish()
        {
            if (_openAdmin.Visible && _openAdmin.Checked)
            {
                // Start the admin window as the signed-in user (not elevated): explorer launches it at normal integrity.
                try
                {
                    string exe = Path.Combine(Installer.Detect().Dir ?? Installer.DefaultDir, AppInfo.AppExe);
                    Process.Start(new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), "\"" + exe + "\""));
                }
                catch (Exception ex) { Log.Warn("Setup", "open-admin", "تعذّر فتح لوحة الإدارة تلقائيًا.", ex); }
            }
            var r = DialogResult;
            Close();
            DialogResult = r;
        }
    }

    /// <summary>Uninstall: prove ownership (PIN, or recovery number — UAC already approved), remove every restriction, remove the program.</summary>
    public class UninstallForm : Form
    {
        readonly RadioButton _byPin, _byRecovery;
        readonly TextBox _secret;
        readonly CheckBox _deleteData;
        readonly Label _status;
        readonly Button _go, _cancel;
        bool _busy;

        public static int RunUi()
        {
            if (!Installer.Detect().Installed) { Kit.Info(null, "حارس الأمن غير مثبت على هذا الجهاز."); return 0; }
            using (var f = new UninstallForm()) { Application.Run(f); return f.DialogResult == DialogResult.OK ? 0 : 1; }
        }

        public UninstallForm()
        {
            Theme.Apply(this);
            Text = "إزالة " + AppInfo.FullName;
            ClientSize = new Size(620, 430);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            var s = Kit.Stack();
            s.Controls.Add(Kit.Head("إزالة حارس الأمن من هذا الجهاز"));
            s.Controls.Add(Kit.Note("ستُزال كل القيود التي وضعها البرنامج (وتبقى أي سياسات وضعتها جهة أخرى كما هي)، ثم الخدمة والملفات والاختصارات وقواعد جدار الحماية. لا يلزم إعادة تشغيل الجهاز."));
            _byPin = new RadioButton { Text = "رمز الإدارة", Checked = true, AutoSize = true };
            _byRecovery = new RadioButton { Text = "رقم الاستعادة (إذا نسيت الرمز — موافقة المسؤول تمت بالفعل)", AutoSize = true };
            s.Controls.Add(_byPin);
            s.Controls.Add(_byRecovery);
            _secret = new TextBox { UseSystemPasswordChar = true, MaxLength = 6, Width = 180, Font = new Font("Segoe UI", 14f), TextAlign = HorizontalAlignment.Center, RightToLeft = RightToLeft.No, Margin = new Padding(3, 6, 3, 6) };
            _secret.KeyPress += (x, e) => { if (!char.IsControl(e.KeyChar) && (e.KeyChar < '0' || e.KeyChar > '9')) e.Handled = true; };
            s.Controls.Add(_secret);
            _deleteData = new CheckBox { Text = "حذف الإعدادات والسجلات وبيانات الربط أيضًا", Checked = true, AutoSize = true };
            s.Controls.Add(_deleteData);
            s.Controls.Add(Kit.Note("إلغاء تحديد الخيار السابق يحتفظ بالإعدادات لإعادة التثبيت لاحقًا. تطبيق ولي الأمر على الأجهزة الأخرى لا يتأثر؛ احذف الجهاز من قائمته."));
            _status = new Label { AutoSize = true, MaximumSize = new Size(580, 0), Font = Theme.Bold, Margin = new Padding(3, 8, 3, 3) };
            s.Controls.Add(_status);

            var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 54, Padding = new Padding(12, 8, 12, 8), FlowDirection = FlowDirection.LeftToRight, BackColor = Theme.Surface };
            _go = Theme.Button("إزالة", true);
            _cancel = Theme.Button("إلغاء", false);
            var logs = Theme.Button("سجل الإعداد", false);
            _go.Click += (x, e) => Go();
            _cancel.Click += (x, e) => Close();
            logs.Click += (x, e) => LogViewer.Show(this, () => Log.ReadRecent(Log.FilePath, 500, "INFO"));
            bar.Controls.AddRange(new Control[] { _go, _cancel, logs });
            Controls.Add(s);
            Controls.Add(bar);
            AcceptButton = _go;
            FormClosing += (x, e) => { if (_busy) e.Cancel = true; };
        }

        void Go()
        {
            string secret = _secret.Text;
            if (!PinHasher.IsValidPinFormat(secret)) { Kit.Warn(this, "اكتب 6 أرقام."); return; }
            if (!Kit.Ask(this, "إزالة حارس الأمن وكل قيوده من هذا الجهاز؟")) return;
            bool recovery = _byRecovery.Checked, del = _deleteData.Checked;
            _busy = true; _go.Enabled = false; _cancel.Enabled = false;
            Background.Run(this, () => Installer.Uninstall(recovery, secret, del, t => BeginInvoke((Action)(() => _status.Text = t))), r =>
            {
                _busy = false;
                _cancel.Enabled = true; _cancel.Text = "إغلاق";
                _status.ForeColor = r.Success ? Theme.Ok : Theme.Warn;
                _status.Text = r.Success ? "✓ أُزيل حارس الأمن وكل قيوده." : "أُزيل البرنامج مع ملاحظات:";
                if (r.Notes.Count > 0 || r.Remaining.Count > 0) IssuesDialog.ShowText(this, _status.Text, r.Notes.Concat(r.Remaining.Select(x => "متبقٍ: " + x)).ToList());
                DialogResult = DialogResult.OK;
            }, ex =>
            {
                _busy = false; _go.Enabled = true; _cancel.Enabled = true;
                var sx = ex as SetupException;
                _status.ForeColor = Theme.Danger;
                _status.Text = "✗ " + (sx != null ? sx.Message : ex.Message);
                if (sx == null || sx.Stage != "auth")
                    ErrorDialog.Show(this, _status.Text, ErrorCodes.SetupFailed, sx == null ? "uninstall" : sx.Stage, Log.DescribeException(ex), () => Log.ReadRecent(Log.FilePath, 500, "INFO"));
            });
        }
    }
}

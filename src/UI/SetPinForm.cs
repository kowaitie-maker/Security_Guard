using System;
using System.Drawing;
using System.Windows.Forms;
using SecurityGuard.Common;

namespace SecurityGuard.UI
{
    /// <summary>First admin PIN. Needs an elevated caller (the service refuses otherwise) and only works while no PIN exists.</summary>
    public class SetPinForm : Form
    {
        readonly TextBox _p1, _p2;
        public bool Done { get; private set; }

        public static int Run()
        {
            if (!Elevation.IsElevated())
            {
                Kit.Warn(null, ArabicMessages.For(ErrorCodes.NotElevated));
                return 2;
            }
            using (var f = new SetPinForm()) { Application.Run(f); return f.Done ? 0 : 1; }
        }

        /// <summary>Modal version (setup wizard).</summary>
        public static bool Ask(IWin32Window owner)
        {
            using (var f = new SetPinForm()) { f.ShowDialog(owner); return f.Done; }
        }

        public SetPinForm()
        {
            Theme.Apply(this);
            Text = "حارس الأمن — ضبط رمز الإدارة";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false; MinimizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            TopMost = true;
            ClientSize = new Size(520, 330);
            var intro = new Label
            {
                Location = new Point(18, 14), Size = new Size(484, 110),
                Text = "اختر رمز إدارة من 6 أرقام. سيُطلب هذا الرمز لفتح لوحة الإدارة وتغيير الإعدادات والخروج من البرنامج.\n" +
                       "لا تستخدم أرقامًا سهلة مثل 123456 أو 000000، ولا تخبر الطفل به.\n" +
                       "إذا نسيته: «استعادة الوصول» تتطلب موافقة مسؤول Windows ثم رقم الاستعادة " + AppInfo.DefaultRecoveryCode + " (الرقم وحده لا يكفي)."
            };
            _p1 = Box(new Point(200, 134));
            _p2 = Box(new Point(200, 180));
            var l1 = new Label { Text = "الرمز الجديد:", Location = new Point(18, 140), AutoSize = true };
            var l2 = new Label { Text = "تأكيد الرمز:", Location = new Point(18, 186), AutoSize = true };
            var ok = Theme.Button("حفظ الرمز", true);
            var cancel = Theme.Button("إلغاء", false);
            ok.Location = new Point(18, 270); cancel.Location = new Point(130, 270);
            ok.Click += (s, e) => Save();
            cancel.Click += (s, e) => Close();
            AcceptButton = ok; CancelButton = cancel;
            Controls.AddRange(new Control[] { intro, l1, _p1, l2, _p2, ok, cancel });
        }

        static TextBox Box(Point p)
        {
            var t = new TextBox { UseSystemPasswordChar = true, MaxLength = 6, Width = 160, Location = p, Font = new Font("Segoe UI", 14f), TextAlign = HorizontalAlignment.Center, RightToLeft = RightToLeft.No };
            t.KeyPress += (s, e) => { if (!char.IsControl(e.KeyChar) && (e.KeyChar < '0' || e.KeyChar > '9')) e.Handled = true; };
            return t;
        }

        void Save()
        {
            string a = _p1.Text, b = _p2.Text;
            if (!PinHasher.IsValidPinFormat(a)) { Kit.Warn(this, ArabicMessages.For(ErrorCodes.PinFormat)); return; }
            if (a != b) { Kit.Warn(this, "الرمزان غير متطابقين."); return; }
            string weak = PinHasher.WeakPinReasonAr(a);
            if (weak != null) { Kit.Warn(this, weak); return; }
            PipeClient c;
            if (!PipeClient.TryConnect(4000, out c)) { ErrorDialog.Show(this, ArabicMessages.For(ErrorCodes.ServiceUnavailable), ErrorCodes.ServiceUnavailable, "set-pin", null, UiApp.ServiceLogs(null)); return; }
            using (c)
            {
                var r = c.Call(Ops.InitialSetPin, new PinChangeBody { NewPin = a });
                if (!r.Ok) { ErrorDialog.Show(this, r.MessageAr ?? ArabicMessages.For(r.Code), r.Code, "set-pin", null, UiApp.ServiceLogs(null)); return; }
            }
            Done = true;
            Kit.Info(this, "تم ضبط رمز الإدارة.");
            Close();
        }
    }
}

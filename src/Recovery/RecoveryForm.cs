using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Windows.Forms;
using SecurityGuard.Common;
using SecurityGuard.Engine;
using SecurityGuard.Tools;
using SecurityGuard.UI;

namespace SecurityGuard.Recovery
{
    /// <summary>
    /// SecurityGuard-Recovery.exe — sets a new admin PIN.
    /// Requires BOTH: an elevated Windows administrator (UAC, enforced by the manifest and re-checked by the service)
    /// AND the recovery number. Works over TeamViewer / RDP, does not change settings, does not restart anything.
    /// </summary>
    public class RecoveryForm : Form
    {
        readonly TextBox _code, _pin1, _pin2;
        readonly Banner _banner;
        readonly Button _go;

        public RecoveryForm()
        {
            Theme.Apply(this);
            Text = "استعادة الوصول — حارس الأمن";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            ClientSize = new Size(640, 520);

            _banner = new Banner();
            var title = new Label { Text = "إعادة تعيين رمز الإدارة", Font = Theme.Title, Location = new Point(20, 56), AutoSize = true };
            var explain = new Label
            {
                Text = "• هذه الأداة تعمل فقط بعد موافقة مسؤول Windows (نافذة UAC)، ثم تطلب رقم الاستعادة. الرقم وحده لا يكفي.\n" +
                       "• لا تحذف الإعدادات، ولا تعيد تشغيل الجهاز، ولا تقطع اتصال TeamViewer أو سطح المكتب البعيد.\n" +
                       "• بعد النجاح ادخل إلى «حارس الأمن» بالرمز الجديد.",
                Location = new Point(20, 92), Size = new Size(600, 72)
            };
            var l1 = new Label { Text = "رقم الاستعادة:", Location = new Point(20, 178), AutoSize = true };
            _code = Field(new Point(250, 174));
            var l2 = new Label { Text = "رمز الإدارة الجديد (6 أرقام):", Location = new Point(20, 222), AutoSize = true };
            _pin1 = Field(new Point(250, 218));
            var l3 = new Label { Text = "تأكيد الرمز الجديد:", Location = new Point(20, 266), AutoSize = true };
            _pin2 = Field(new Point(250, 262));
            var hint = new Label { Text = "تجنب الرموز السهلة مثل 123456 أو 111111، ولا تستخدم رقم الاستعادة نفسه.", ForeColor = Theme.Muted, Font = Theme.Small, Location = new Point(20, 304), AutoSize = true };

            _go = Theme.Button("إعادة تعيين رمز الإدارة", true);
            _go.Location = new Point(20, 340);
            _go.Click += (s, e) => Run();
            var logs = Theme.Button("سجل الأخطاء", false);
            logs.Location = new Point(240, 340);
            logs.Click += (s, e) => LogViewer.Show(this, UiApp.ServiceLogs(null));
            var rescue = Theme.Button("إنقاذ: إزالة كل القيود…", false);
            rescue.Location = new Point(20, 400);
            rescue.Click += (s, e) => OpenRescue();
            var rescueNote = new Label { Text = "استخدمه إذا كانت القيود تمنع العمل ولا تستطيع فتح البرنامج.", ForeColor = Theme.Muted, Font = Theme.Small, Location = new Point(250, 406), AutoSize = true };
            var close = Theme.Button("إغلاق", false);
            close.Location = new Point(20, 460);
            close.Click += (s, e) => Close();
            AcceptButton = _go; CancelButton = close;

            Controls.AddRange(new Control[] { title, explain, l1, _code, l2, _pin1, l3, _pin2, hint, _go, logs, rescue, rescueNote, close, _banner });

            if (!Elevation.IsElevated())
            {
                _banner.Set("هذه الأداة تحتاج صلاحيات المسؤول. أغلقها وشغّلها بالنقر بزر الفأرة الأيمن ← «تشغيل كمسؤول».", Theme.Danger, Theme.DangerBack);
                _go.Enabled = false;
            }
            else _banner.Set("تمت موافقة مسؤول Windows. خدمة الحماية: " + SafeState(), Theme.Ok, Theme.OkBack);
        }

        static string SafeState() { try { return ServiceControl.StateAr(); } catch { return "غير معروفة"; } }

        TextBox Field(Point p)
        {
            var t = new TextBox { UseSystemPasswordChar = true, MaxLength = 6, Location = p, Width = 160, Font = new Font("Segoe UI", 12f), RightToLeft = RightToLeft.No, TextAlign = HorizontalAlignment.Center };
            t.KeyPress += (s, e) => { if (!char.IsControl(e.KeyChar) && (e.KeyChar < '0' || e.KeyChar > '9')) e.Handled = true; };
            return t;
        }

        void Run()
        {
            string code = _code.Text.Trim(), p1 = _pin1.Text, p2 = _pin2.Text;
            if (code.Length == 0) { Warn("أدخل رقم الاستعادة."); _code.Focus(); return; }
            if (!PinHasher.IsValidPinFormat(p1)) { Warn(ArabicMessages.For(ErrorCodes.PinFormat)); _pin1.Focus(); return; }
            if (p1 != p2) { Warn("الرمزان غير متطابقين."); _pin2.Focus(); return; }
            string weak = PinHasher.WeakPinReasonAr(p1);
            if (weak != null) { Warn(weak); _pin1.Focus(); return; }

            _go.Enabled = false;
            Background.Run(this, () => Reset(code, p1), r =>
            {
                _go.Enabled = true;
                if (r.Ok)
                {
                    _code.Clear(); _pin1.Clear(); _pin2.Clear();
                    _banner.Set("تم تعيين رمز إدارة جديد بنجاح.", Theme.Ok, Theme.OkBack);
                    MessageBox.Show(this, "تم تعيين رمز إدارة جديد بنجاح (" + r.Path + ").\n\nلم تتغير إعدادات الحماية، ولم يُعد تشغيل الجهاز، ولم يُقطع الاتصال عن بُعد.\nافتح «حارس الأمن» وادخل بالرمز الجديد.",
                        "تمت الاستعادة", MessageBoxButtons.OK, MessageBoxIcon.Information, MessageBoxDefaultButton.Button1, MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign);
                }
                else
                {
                    string msg = r.MessageAr ?? ArabicMessages.For(r.Code);
                    if (r.RetryAfter > 0) msg += " (انتظر " + r.RetryAfter + " ثانية)";
                    _banner.Set(msg, Theme.Danger, Theme.DangerBack);
                    ErrorDialog.Show(this, msg, r.Code, r.Path, r.Technical, UiApp.ServiceLogs(null));
                }
            }, ex =>
            {
                _go.Enabled = true;
                Log.Error("Recovery", "run", ErrorCodes.Internal, "فشلت أداة الاستعادة.", ex);
                ErrorDialog.ShowException(this, ex, UiApp.ServiceLogs(null));
            });
        }

        class Outcome { public bool Ok; public string Code, MessageAr, Path, Technical; public int RetryAfter; }

        static Outcome Reset(string code, string pin)
        {
            PipeClient c;
            if (PipeClient.TryConnect(3000, out c))
            {
                using (c)
                {
                    var r = c.Call(Ops.RecoveryResetPin, new RecoveryBody { RecoveryCode = code, NewPin = pin });
                    Log.Info("Recovery", r.Ok ? "أُعيد تعيين رمز الإدارة عبر الخدمة." : "رفضت الخدمة طلب الاستعادة: " + r.Code);
                    return new Outcome { Ok = r.Ok, Code = r.Code, MessageAr = r.MessageAr, RetryAfter = r.RetryAfterSeconds, Path = "عبر خدمة الحماية", Technical = r.Stage == null ? null : "stage: " + r.Stage };
                }
            }
            // Service not reachable: work directly on the admin-only auth file (same checks).
            if (!File.Exists(Paths.AuthFile) && !Directory.Exists(Paths.SecureDir))
                return new Outcome { Ok = false, Code = ErrorCodes.ServiceUnavailable, MessageAr = "لم يُعثر على بيانات حارس الأمن على هذا الجهاز. هل البرنامج مثبت؟", Path = "مباشر" };
            var chk = OfflineTools.ResetPinOffline(Paths.AuthFile, code, pin);
            return new Outcome { Ok = chk.Ok, Code = chk.Code, MessageAr = chk.MessageAr, RetryAfter = chk.RetryAfterSeconds, Path = "مباشرة لأن الخدمة لا تستجيب", Technical = "offline auth file: " + Paths.AuthFile };
        }

        void Warn(string msg) { _banner.Set(msg, Theme.Warn, Theme.WarnBack); System.Media.SystemSounds.Beep.Play(); }

        void OpenRescue()
        {
            string exe = Path.Combine(AppInfo.ExeDirectory, AppInfo.RescueExe);
            try { Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true }); }
            catch (Exception ex) { ErrorDialog.Show(this, "تعذّر فتح أداة الإنقاذ: " + exe, ErrorCodes.Internal, "open", Log.DescribeException(ex), null); }
        }
    }

    public static class Program
    {
        [STAThread]
        public static int Main(string[] args)
        {
            UiApp.Init("recovery", true);
            Log.Info("Recovery", "فُتحت أداة الاستعادة" + (Elevation.IsElevated() ? " بصلاحيات مسؤول." : " بدون صلاحيات مسؤول."));
            Application.Run(new RecoveryForm());
            return 0;
        }
    }
}

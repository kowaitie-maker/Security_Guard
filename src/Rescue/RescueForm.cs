using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Text;
using System.Windows.Forms;
using SecurityGuard.Common;
using SecurityGuard.Engine;
using SecurityGuard.Tools;
using SecurityGuard.UI;

namespace SecurityGuard.Rescue
{
    public class RescueReport
    {
        public bool Success;
        public string Path;
        public List<string> Removed = new List<string>();
        public List<string> Remaining = new List<string>();
        public List<string> Notes = new List<string>();

        public string ToText()
        {
            var sb = new StringBuilder();
            sb.AppendLine("حارس الأمن — تقرير الإنقاذ " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            sb.AppendLine("الطريقة: " + Path);
            sb.AppendLine("النتيجة: " + (Success ? "أُزيلت كل قيود حارس الأمن" : "بقيت عناصر لم تُزل"));
            foreach (var n in Notes) sb.AppendLine("ملاحظة: " + n);
            sb.AppendLine();
            sb.AppendLine("أُزيل (" + Removed.Count + "):");
            foreach (var r in Removed) sb.AppendLine("  - " + r);
            sb.AppendLine("لم يُزل / مؤجل (" + Remaining.Count + "):");
            foreach (var r in Remaining) sb.AppendLine("  - " + r);
            return sb.ToString();
        }
    }

    /// <summary>Removes every restriction Security Guard owns. Works through the service, or directly when the service is broken.</summary>
    public static class RescueRunner
    {
        public static RescueReport Run(bool allowServiceStop, Action<string> progress)
        {
            var rep = new RescueReport();
            progress("التواصل مع خدمة الحماية...");
            PipeClient c;
            if (PipeClient.TryConnect(3000, out c))
            {
                using (c)
                {
                    try
                    {
                        var r = c.Call(Ops.Rescue, null);
                        if (r.Ok)
                        {
                            var body = r.BodyAs<RescueResult>();
                            rep.Path = "عبر خدمة الحماية";
                            rep.Removed.AddRange(body.Removed ?? new List<string>());
                            rep.Remaining.AddRange(body.Remaining ?? new List<string>());
                            rep.Success = body.Success;
                            if (rep.Remaining.Any(x => x.Contains("غير مسجّل"))) rep.Notes.Add("قيم مستخدمين غير مسجّلين ستُزال تلقائيًا عند دخولهم (الخدمة في وضع الإنقاذ).");
                            if (rep.Success || rep.Remaining.All(x => x.Contains("غير مسجّل"))) { rep.Success = true; return rep; }
                        }
                        else rep.Notes.Add("رفضت الخدمة الطلب: " + (r.MessageAr ?? r.Code));
                    }
                    catch (Exception ex) { rep.Notes.Add("انقطع الاتصال بالخدمة: " + ex.Message); }
                }
            }
            else rep.Notes.Add("الخدمة لا تستجيب؛ سيُنفّذ الإنقاذ مباشرة.");

            // Direct path (service missing, hung or broken)
            rep.Path = "مباشرة (بدون الخدمة)";
            bool stopped = false;
            if (allowServiceStop)
            {
                progress("إيقاف خدمة الحماية مؤقتًا...");
                string d;
                stopped = ServiceControl.Stop(20000, out d);
                if (d != null) rep.Notes.Add("إيقاف الخدمة: " + d);
            }
            progress("إزالة القيود (بما فيها إعدادات المستخدمين غير المسجّلين)...");
            var direct = OfflineRemoval.Run("rescue-tool", true, rep.Notes);
            rep.Removed.AddRange(direct.Removed);
            rep.Remaining.AddRange(direct.Remaining);
            rep.Remaining.AddRange(direct.Skipped);
            rep.Success = direct.Ok;
            if (allowServiceStop && stopped)
            {
                progress("إعادة تشغيل الخدمة (ستبقى القيود متوقفة حتى يعيد المسؤول تفعيلها)...");
                string d;
                if (!ServiceControl.Start(30000, out d) && d != null && !d.Contains("not installed")) rep.Notes.Add("إعادة تشغيل الخدمة: " + d);
            }
            return rep;
        }
    }

    public class RescueForm : Form
    {
        readonly Banner _banner;
        readonly TextBox _report;
        readonly CheckBox _stop;
        readonly Button _go, _copy;
        RescueReport _last;

        public RescueForm()
        {
            Theme.Apply(this);
            Text = "أداة الإنقاذ — حارس الأمن";
            ClientSize = new Size(700, 560);
            MinimumSize = new Size(620, 480);

            _banner = new Banner();
            var title = new Label { Text = "إزالة كل قيود حارس الأمن فورًا", Font = Theme.Title, Location = new Point(20, 56), AutoSize = true };
            var explain = new Label
            {
                Text = "ما تفعله الأداة:\n" +
                       "• تزيل فقط القيود التي أنشأها حارس الأمن (سياسات المتصفحات، ملف hosts، سياسات التثبيت، حظر التطبيقات).\n" +
                       "• لا تلمس سياسات المؤسسة أو أي مسؤول آخر، ولا تحذف الإعدادات أو رمز الإدارة أو الأجهزة المرتبطة.\n" +
                       "• لا تعيد تشغيل الجهاز ولا تقطع TeamViewer أو سطح المكتب البعيد.\n" +
                       "بعد الإنقاذ تبقى الحماية متوقفة حتى تفتح البرنامج وتدخل رمز الإدارة ثم تختار «إعادة تفعيل الحماية».",
                Location = new Point(20, 92), Size = new Size(660, 110)
            };
            _stop = new CheckBox { Text = "إذا لم تستجب الخدمة: أوقفها مؤقتًا ثم أعد تشغيلها", Checked = true, Location = new Point(20, 206), AutoSize = true };
            _go = Theme.Button("إزالة كل القيود الآن", true);
            _go.BackColor = Theme.Danger;
            _go.Location = new Point(20, 238);
            _go.Click += (s, e) => Go();
            _report = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Location = new Point(20, 284), Size = new Size(660, 210), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, BackColor = Theme.Surface };
            var bar = new FlowLayoutPanel { Location = new Point(20, 504), Size = new Size(660, 44), Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, FlowDirection = FlowDirection.LeftToRight };
            _copy = Theme.Button("نسخ التفاصيل", false);
            _copy.Enabled = false;
            _copy.Click += (s, e) => { if (_last != null) Clip.Set(_last.ToText()); };
            var logs = Theme.Button("سجل الأخطاء", false);
            logs.Click += (s, e) => LogViewer.Show(this, UiApp.ServiceLogs(null));
            var close = Theme.Button("إغلاق", false);
            close.Click += (s, e) => Close();
            bar.Controls.AddRange(new Control[] { close, _copy, logs });
            CancelButton = close;
            Controls.AddRange(new Control[] { title, explain, _stop, _go, _report, bar, _banner });

            if (!Elevation.IsElevated())
            {
                _banner.Set("تحتاج هذه الأداة صلاحيات المسؤول. شغّلها بالنقر بزر الفأرة الأيمن ← «تشغيل كمسؤول».", Theme.Danger, Theme.DangerBack);
                _go.Enabled = false;
            }
            else _banner.Set("تمت موافقة مسؤول Windows. خدمة الحماية: " + SafeState(), Theme.Ok, Theme.OkBack);
        }

        static string SafeState() { try { return ServiceControl.StateAr(); } catch { return "غير معروفة"; } }

        void Go()
        {
            if (MessageBox.Show(this, "سيُزال كل ما وضعه حارس الأمن من قيود الآن، وستبقى الحماية متوقفة حتى تعيد تفعيلها.\nهل تريد المتابعة؟", "تأكيد الإنقاذ",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2, MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign) != DialogResult.Yes) return;
            _go.Enabled = false;
            bool allowStop = _stop.Checked;
            Background.Run(this, () => RescueRunner.Run(allowStop, msg => { try { BeginInvoke((Action)(() => _report.Text = msg)); } catch { } }), r =>
            {
                _last = r;
                _report.Text = r.ToText();
                _copy.Enabled = true;
                _go.Enabled = true;
                if (r.Success) _banner.Set("تمت إزالة قيود حارس الأمن. الحماية متوقفة حتى تعيد تفعيلها من البرنامج.", Theme.Ok, Theme.OkBack);
                else _banner.Set("بقيت عناصر لم تُزل — راجع التقرير وانسخ التفاصيل.", Theme.Danger, Theme.DangerBack);
            }, ex =>
            {
                _go.Enabled = true;
                Log.Error("Rescue", "run", ErrorCodes.Internal, "فشلت أداة الإنقاذ.", ex);
                ErrorDialog.ShowException(this, ex, UiApp.ServiceLogs(null));
            });
        }
    }

    public static class Program
    {
        [STAThread]
        public static int Main(string[] args)
        {
            bool console = args.Any(a => string.Equals(a, "--console", StringComparison.OrdinalIgnoreCase));
            UiApp.Init("rescue", true);
            if (console)
            {
                // Text mode for remote shells: SecurityGuard-Rescue.exe --console (from an elevated prompt)
                UiApp.AttachParentConsole();
                try { Console.OutputEncoding = Encoding.UTF8; } catch { }
                if (!Elevation.IsElevated()) { Console.WriteLine("يجب التشغيل من موجه أوامر بصلاحيات المسؤول."); return 2; }
                var r = RescueRunner.Run(true, m => Console.WriteLine(m));
                Console.WriteLine(r.ToText());
                return r.Success ? 0 : 1;
            }
            Application.Run(new RescueForm());
            return 0;
        }
    }
}

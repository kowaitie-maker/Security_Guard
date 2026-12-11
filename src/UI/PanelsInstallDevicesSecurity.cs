using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Windows.Forms;
using SecurityGuard.Common;

namespace SecurityGuard.UI
{
    // =====================================================================
    //  INSTALL + BROWSER EXTENSIONS
    // =====================================================================
    public class InstallPanel : UserControl, IAdminPanel
    {
        AdminContext _ctx;
        readonly ToggleSwitch _install, _ext;
        readonly DataGridView _grid;
        bool _binding;

        public string TitleAr { get { return "التثبيت والإضافات"; } }
        public Control View { get { return this; } }

        public InstallPanel()
        {
            var top = Kit.Stack();
            top.Controls.Add(Kit.Head("1) منع تثبيت البرامج"));
            _install = Kit.Toggle("منع التثبيت مفعّل", "التثبيت مسموح");
            _install.CheckedChanged += (s, e) => { if (_binding) return; _ctx.Working.Install.BlockSoftwareInstall = _install.Checked; _ctx.MarkDirty(); };
            top.Controls.Add(_install);
            var sc = Kit.Row(); sc.Controls.Add(Kit.Scope(true)); sc.Controls.Add(Kit.Scope(false)); top.Controls.Add(sc);
            top.Controls.Add(Kit.Note(
                "• MSI: يُمنع تثبيت حزم MSI بدون صلاحيات مسؤول (سياسة على مستوى الجهاز).\n" +
                "• MSIX/Appx ومتجر Microsoft: يُمنع تثبيت حزم المستخدم غير المعتمدة (سياسة على مستوى الجهاز). إزالة المتجر بالكامل غير مدعومة رسميًا في Windows Pro.\n" +
                "• ملفات EXE: تُغلق ملفات التثبيت (setup/installer) التي يشغّلها المستخدم المحمي من التنزيلات وسطح المكتب والمجلدات المؤقتة. لا يُحظر كل ملفات EXE.\n" +
                "• البرامج المحمولة (Portable) لا تحتاج تثبيتًا؛ احظرها بالاسم من تبويب «التطبيقات».\n" +
                "• تحديثات Windows وبرنامج Defender والبرامج المثبتة مسبقًا لا تتأثر. الحماية الفعلية تتطلب أن يكون الطفل على حساب Windows قياسي (Standard)؛ المسؤول يستطيع التثبيت دائمًا.\n" +
                "• السياسات التي وضعتها مؤسسة أو مسؤول آخر لا تُستبدل أبدًا؛ إن وُجد تعارض يظهر في تبويب «الحالة»."));

            top.Controls.Add(Kit.Head("2) منع تثبيت إضافات المتصفح"));
            _ext = Kit.Toggle("منع الإضافات مفعّل", "الإضافات مسموحة");
            _ext.CheckedChanged += (s, e) => { if (_binding) return; _ctx.Working.Install.BlockBrowserExtensions = _ext.Checked; _ctx.MarkDirty(); };
            top.Controls.Add(_ext);
            var sc2 = Kit.Row();
            sc2.Controls.Add(new Label { Text = "Chrome وEdge وBrave:", AutoSize = true, Padding = new Padding(0, 4, 0, 0) }); sc2.Controls.Add(Kit.Scope(false));
            sc2.Controls.Add(new Label { Text = "Firefox:", AutoSize = true, Padding = new Padding(8, 4, 0, 0) }); sc2.Controls.Add(Kit.Scope(true));
            top.Controls.Add(sc2);
            top.Controls.Add(Kit.Note("أضف الإضافات المسموحة قبل التفعيل. في Chrome وEdge وBrave تُعطَّل الإضافات المثبتة غير المعتمدة، وفي Firefox تُزال. اقرأ الإضافات المثبتة حاليًا واعتمد ما تريد إبقاءه."));
            var row = Kit.Row();
            var read = Theme.Button("قراءة الإضافات المثبتة…", false);
            var add = Theme.Button("إضافة يدويًا", false);
            var del = Theme.Button("حذف المحدد", false);
            read.Click += (s, e) => ReadInstalled();
            add.Click += (s, e) => AddManual();
            del.Click += (s, e) => Delete();
            row.Controls.AddRange(new Control[] { read, add, del });
            top.Controls.Add(row);

            _grid = Kit.Grid();
            _grid.ReadOnly = true;
            _grid.Columns.Add(Kit.TextColumn("المتصفح", 14, true));
            _grid.Columns.Add(Kit.TextColumn("الإضافة المعتمدة", 40, true));
            _grid.Columns.Add(Kit.TextColumn("المعرّف", 46, true));
            Controls.Add(_grid);
            Controls.Add(top);
        }

        public void Bind(AdminContext ctx)
        {
            _ctx = ctx;
            _binding = true;
            _install.Checked = ctx.Working.Install.BlockSoftwareInstall;
            _ext.Checked = ctx.Working.Install.BlockBrowserExtensions;
            _binding = false;
            Refill();
        }

        void Refill()
        {
            _grid.Rows.Clear();
            foreach (var a in _ctx.Working.Install.AllowedExtensions)
            {
                int i = _grid.Rows.Add(BrowserAr(a.Browser), a.Name, a.ExtensionId);
                _grid.Rows[i].Tag = a;
            }
        }

        static string BrowserAr(string b)
        {
            switch (b) { case Browsers.Chrome: return "Chrome"; case Browsers.Edge: return "Edge"; case Browsers.Brave: return "Brave"; case Browsers.Firefox: return "Firefox"; default: return b; }
        }

        void ReadInstalled()
        {
            var ctx = _ctx;
            ctx.Run(() => ctx.Backend.CallOrThrow<ExtensionsResult>(Ops.GetExtensions, null), r =>
            {
                var list = r.Extensions.Where(x => !ctx.Working.Install.AllowedExtensions.Any(a => a.Browser == x.Browser && a.ExtensionId == x.ExtensionId))
                                       .GroupBy(x => x.Browser + "|" + x.ExtensionId).Select(g => g.First()).ToList();
                if (list.Count == 0) { Kit.Info(this, "لا توجد إضافات مثبتة غير معتمدة لدى المستخدمين المحميين." + (r.Warnings.Count > 0 ? "\n" + string.Join("\n", r.Warnings) : "")); return; }
                using (var f = new Form())
                {
                    Theme.Apply(f);
                    f.Text = "اعتماد الإضافات المثبتة";
                    f.ClientSize = new Size(640, 440);
                    var lb = new CheckedListBox { Dock = DockStyle.Fill, CheckOnClick = true };
                    foreach (var x in list) lb.Items.Add(BrowserAr(x.Browser) + " — " + (x.Name ?? x.ExtensionId) + "  (" + x.UserName + ")", false);
                    var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 46, Padding = new Padding(8), FlowDirection = FlowDirection.LeftToRight };
                    var ok = Theme.Button("اعتماد المحدد", true); ok.DialogResult = DialogResult.OK;
                    var cancel = Theme.Button("إلغاء", false); cancel.DialogResult = DialogResult.Cancel;
                    bar.Controls.Add(ok); bar.Controls.Add(cancel);
                    f.Controls.Add(lb); f.Controls.Add(new Label { Text = "حدد الإضافات التي تريد السماح بها:", Dock = DockStyle.Top, Height = 32, Padding = new Padding(8) }); f.Controls.Add(bar);
                    if (f.ShowDialog(this) != DialogResult.OK) return;
                    foreach (int i in lb.CheckedIndices)
                        ctx.Working.Install.AllowedExtensions.Add(new AllowedExtension { Browser = list[i].Browser, ExtensionId = list[i].ExtensionId, Name = list[i].Name });
                    if (lb.CheckedIndices.Count > 0) { ctx.MarkDirty(); Refill(); }
                }
            });
        }

        void AddManual()
        {
            string b = Kit.Input(this, "إضافة إضافة معتمدة", "المتصفح (اكتب: chrome أو edge أو brave أو firefox):", "chrome", false);
            if (b == null) return;
            b = b.Trim().ToLowerInvariant();
            if (b != Browsers.Chrome && b != Browsers.Edge && b != Browsers.Brave && b != Browsers.Firefox) { Kit.Warn(this, "متصفح غير معروف."); return; }
            string id = Kit.Input(this, "إضافة إضافة معتمدة", b == Browsers.Firefox ? "معرّف إضافة Firefox (مثل uBlock0@raymondhill.net):" : "معرّف الإضافة (32 حرفًا من a إلى p، يظهر في صفحة الإضافات):", "", false);
            if (string.IsNullOrWhiteSpace(id)) return;
            id = id.Trim();
            if (b != Browsers.Firefox && !Regex.IsMatch(id, "^[a-p]{32}$")) { Kit.Warn(this, "معرّف غير صالح لإضافات Chrome/Edge/Brave."); return; }
            string name = Kit.Input(this, "إضافة إضافة معتمدة", "اسم وصفي (اختياري):", "", false);
            _ctx.Working.Install.AllowedExtensions.Add(new AllowedExtension { Browser = b, ExtensionId = id, Name = string.IsNullOrWhiteSpace(name) ? id : name.Trim() });
            _ctx.MarkDirty();
            Refill();
        }

        void Delete()
        {
            var sel = _grid.SelectedRows.Cast<DataGridViewRow>().Select(r => (AllowedExtension)r.Tag).ToList();
            if (sel.Count == 0) return;
            foreach (var a in sel) _ctx.Working.Install.AllowedExtensions.Remove(a);
            _ctx.MarkDirty();
            Refill();
        }
    }

    // =====================================================================
    //  PAIRED DEVICES
    // =====================================================================
    public class DevicesPanel : UserControl, IAdminPanel
    {
        AdminContext _ctx;
        readonly FlowLayoutPanel _pairBox;
        readonly Label _code, _codeInfo, _pending, _remoteNote;
        readonly Button _start, _cancel, _approve, _reject;
        readonly DataGridView _grid;
        readonly Timer _poll;
        PairingState _state;

        public string TitleAr { get { return "الأجهزة المرتبطة"; } }
        public Control View { get { return this; } }

        public DevicesPanel()
        {
            var top = Kit.Stack();
            top.Controls.Add(Kit.Head("ربط جهاز ولي أمر جديد (على الشبكة المحلية)"));
            _remoteNote = Kit.Note("إنشاء رمز الربط والموافقة على جهاز جديد يتمان على الجهاز المحمي نفسه فقط.");
            top.Controls.Add(_remoteNote);
            _pairBox = Kit.Stack();
            _pairBox.Dock = DockStyle.None;
            var row = Kit.Row();
            _start = Theme.Button("إنشاء رمز ربط", true);
            _cancel = Theme.Button("إلغاء الرمز", false);
            _start.Click += (s, e) => Call(Ops.StartPairing, null);
            _cancel.Click += (s, e) => Call(Ops.CancelPairing, null);
            row.Controls.AddRange(new Control[] { _start, _cancel });
            _pairBox.Controls.Add(row);
            _code = new Label { AutoSize = true, Font = new Font("Consolas", 30f, FontStyle.Bold), ForeColor = Theme.PrimaryDark, RightToLeft = RightToLeft.No, Margin = new Padding(3, 6, 3, 0) };
            _codeInfo = Kit.Note("");
            _pairBox.Controls.Add(_code);
            _pairBox.Controls.Add(_codeInfo);
            _pending = new Label { AutoSize = true, MaximumSize = new Size(900, 0), Font = Theme.Bold, ForeColor = Theme.Warn, BackColor = Theme.WarnBack, Padding = new Padding(8) };
            _pairBox.Controls.Add(_pending);
            var row2 = Kit.Row();
            _approve = Theme.Button("موافقة على هذا الجهاز", true);
            _reject = Theme.Button("رفض", false);
            _approve.Click += (s, e) => Decide(true);
            _reject.Click += (s, e) => Decide(false);
            row2.Controls.AddRange(new Control[] { _approve, _reject });
            _pairBox.Controls.Add(row2);
            top.Controls.Add(_pairBox);
            top.Controls.Add(Kit.Note("الرمز صالح 5 دقائق ولاستخدام واحد، ويُلغى بعد 5 محاولات خاطئة. لا يُستخدم الرمز كمفتاح دائم: بعد الربط يتواصل الجهازان باتصال مشفّر TLS مع تحقق متبادل من الهوية بمفاتيح عشوائية قوية. قارن البصمة الظاهرة هنا بالبصمة في تطبيق ولي الأمر قبل الموافقة.\n" +
                                       "الربط يعمل على الشبكة المحلية نفسها (اكتشاف تلقائي أو إدخال عنوان IP يدويًا). الإدارة عبر الإنترنت تحتاج خادم وسيط منفصلًا غير مضمّن في هذا الإصدار (راجع الدليل)."));
            top.Controls.Add(Kit.Head("الأجهزة المرتبطة"));
            var row3 = Kit.Row();
            var revoke = Theme.Button("إلغاء ربط المحدد", false);
            var refresh = Theme.Button("تحديث", false);
            revoke.Click += (s, e) => Revoke();
            refresh.Click += (s, e) => LoadDevices();
            row3.Controls.AddRange(new Control[] { revoke, refresh });
            top.Controls.Add(row3);

            _grid = Kit.Grid();
            _grid.ReadOnly = true;
            _grid.Columns.Add(Kit.TextColumn("الجهاز", 24, true));
            _grid.Columns.Add(Kit.TextColumn("البصمة", 20, true));
            _grid.Columns.Add(Kit.TextColumn("تاريخ الربط", 18, true));
            _grid.Columns.Add(Kit.TextColumn("آخر اتصال", 18, true));
            _grid.Columns.Add(Kit.TextColumn("آخر عنوان", 16, true));
            Controls.Add(_grid);
            Controls.Add(top);

            _poll = new Timer { Interval = 1000 };
            _poll.Tick += (s, e) => Poll();
            Disposed += (s, e) => _poll.Dispose();
        }

        public void Bind(AdminContext ctx)
        {
            _ctx = ctx;
            bool local = !ctx.Backend.IsRemote;
            _pairBox.Visible = local;
            _remoteNote.Visible = !local;
            if (local) Poll();
            LoadDevices();
        }

        void LoadDevices()
        {
            var ctx = _ctx;
            ctx.Run(() => ctx.Backend.CallOrThrow<List<PairedDevice>>(Ops.ListPairedDevices, null), list =>
            {
                _grid.Rows.Clear();
                foreach (var d in list ?? new List<PairedDevice>())
                {
                    int i = _grid.Rows.Add(d.Name, d.Fingerprint, Fmt.Local(d.PairedUtc), Fmt.Local(d.LastContactUtc), d.LastAddress);
                    _grid.Rows[i].Tag = d;
                }
            });
        }

        void Poll()
        {
            if (_ctx == null || _ctx.Backend.IsRemote) return;
            var r = _ctx.Backend.Call(Ops.GetPairingState, null);
            if (!r.Ok) { _poll.Stop(); return; }
            _state = r.BodyAs<PairingState>();
            Render();
            bool keep = _state.Active || _state.PendingRequestId != null;
            if (keep && !_poll.Enabled) _poll.Start();
            if (!keep && _poll.Enabled) { _poll.Stop(); LoadDevices(); }
        }

        void Render()
        {
            var s = _state;
            _code.Text = s.Active && s.Code != null ? s.Code.Substring(0, 3) + " " + s.Code.Substring(3) : "";
            _code.Visible = s.Active;
            _cancel.Visible = s.Active || s.PendingRequestId != null;
            string remaining = "";
            DateTime exp;
            if (s.Active && DateTime.TryParse(s.ExpiresUtc, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out exp))
            {
                var left = exp - DateTime.UtcNow;
                remaining = "ينتهي خلال " + Math.Max(0, (int)left.TotalMinutes) + ":" + Math.Max(0, left.Seconds).ToString("00") + " — المحاولات المتبقية: " + s.AttemptsLeft + ". أدخل الرمز في تطبيق ولي الأمر. بصمة هذا الجهاز: " + (_ctx.Status == null ? "" : _ctx.Status.DeviceFingerprint);
            }
            _codeInfo.Text = s.Active ? remaining : (s.LastResultAr ?? "");
            bool pending = s.PendingRequestId != null;
            _pending.Visible = _approve.Visible = _reject.Visible = pending;
            _pending.Text = pending ? "طلب ربط من «" + s.PendingParentName + "»\nبصمة جهاز ولي الأمر: " + s.PendingFingerprint + "\nوافق فقط إذا كانت البصمة مطابقة لما يظهر في تطبيق ولي الأمر." : "";
        }

        void Call(string op, object body)
        {
            var ctx = _ctx;
            ctx.Run(() => ctx.Backend.CallOrThrow<object>(op, body), x => Poll());
        }

        void Decide(bool approve)
        {
            if (_state == null || _state.PendingRequestId == null) return;
            if (approve && !Kit.Ask(this, "الموافقة تمنح «" + _state.PendingParentName + "» صلاحية إدارة كاملة لهذا الجهاز عن بُعد. متابعة؟")) return;
            Call(Ops.DecidePairing, new DecideBody { RequestId = _state.PendingRequestId, Approve = approve });
        }

        void Revoke()
        {
            if (_grid.SelectedRows.Count == 0) return;
            var d = (PairedDevice)_grid.SelectedRows[0].Tag;
            if (!Kit.Ask(this, "إلغاء ربط «" + d.Name + "»؟ لن يستطيع إدارة هذا الجهاز بعد الآن.")) return;
            var ctx = _ctx;
            ctx.Run(() => ctx.Backend.CallOrThrow<object>(Ops.RevokeDevice, new RevokeBody { ParentId = d.ParentId }), x => LoadDevices());
        }
    }

    // =====================================================================
    //  SECURITY
    // =====================================================================
    public class SecurityPanel : UserControl, IAdminPanel
    {
        AdminContext _ctx;
        readonly TextBox _p1, _p2;
        readonly FlowLayoutPanel _tools, _localTools;
        bool _binding;

        public string TitleAr { get { return "الأمان والاستعادة"; } }
        public Control View { get { return this; } }

        public SecurityPanel()
        {
            AutoScroll = true;
            var top = Kit.Stack();
            top.Controls.Add(Kit.Head("تغيير رمز الإدارة"));
            var row = Kit.Row();
            _p1 = PinBox(); _p2 = PinBox();
            var change = Theme.Button("تغيير الرمز", true);
            change.Click += (s, e) => ChangePin();
            row.Controls.AddRange(new Control[] { new Label { Text = "الرمز الجديد:", AutoSize = true, Padding = new Padding(0, 6, 0, 0) }, _p1, new Label { Text = "تأكيد:", AutoSize = true, Padding = new Padding(8, 6, 0, 0) }, _p2, change });
            top.Controls.Add(row);
            top.Controls.Add(Kit.Note("ستة أرقام. يُحفظ الرمز بشكل مشتق (PBKDF2 مع ملح عشوائي) ولا يُحفظ نصه أبدًا. بعد محاولات خاطئة متتالية يزداد وقت الانتظار تدريجيًا (حتى 15 دقيقة)، ولا يُقفل البرنامج نهائيًا."));

            top.Controls.Add(Kit.Head("أدوات الإدارة عن بُعد المعتمدة (لن تُحظر أبدًا)"));
            _tools = Kit.Row();
            top.Controls.Add(_tools);
            top.Controls.Add(Kit.Note("سطح المكتب البعيد (RDP) محمي دائمًا. TeamViewer معتمد افتراضيًا."));

            top.Controls.Add(Kit.Head("نسيت الرمز أو القيود تمنع العمل؟"));
            _localTools = Kit.Row();
            var rec = Theme.Button("فتح أداة الاستعادة (موافقة المسؤول + رقم الاستعادة)", false);
            var res = Theme.Button("فتح أداة الإنقاذ (إزالة كل القيود)", false);
            rec.Click += (s, e) => Open(AppInfo.RecoveryExe);
            res.Click += (s, e) => Open(AppInfo.RescueExe);
            _localTools.Controls.AddRange(new Control[] { rec, res });
            top.Controls.Add(_localTools);
            top.Controls.Add(Kit.Note("أداة الاستعادة تتطلب موافقة مسؤول Windows عبر UAC ثم رقم الاستعادة، ويمكن استخدامها عبر TeamViewer أو سطح المكتب البعيد. لا تحذف الإعدادات ولا تعيد تشغيل الجهاز ولا تقطع الاتصال. تعمل حتى إذا تعطلت هذه الواجهة (قائمة ابدأ ← حارس الأمن ← استعادة الوصول)."));

            top.Controls.Add(Kit.Head("الإغلاق والخروج"));
            top.Controls.Add(Kit.Note("زر × يخفي النافذة فقط ويبقي أيقونة الدرع في شريط المهام؛ الحماية تعمل في خدمة Windows بشكل مستقل. «خروج كامل» من قائمة الأيقونة يتطلب رمز الإدارة، وحتى بعده تبقى قيود الخدمة مطبّقة. لإيقاف الحماية استخدم المفتاح الرئيسي أو الإيقاف المؤقت."));

            top.Controls.Add(Kit.Head("حدود الحماية (بوضوح)"));
            top.Controls.Add(Kit.Note(
                "• مسؤول Windows أو من لديه وصول مادي كامل للجهاز (مثل الإقلاع من وسيط آخر أو إعادة تثبيت Windows) يستطيع تجاوز أي برنامج رقابة، بما فيه هذا البرنامج.\n" +
                "• حظر المواقع يعتمد على سياسات المتصفحات المدعومة وملف hosts الاختياري؛ يمكن تجاوزه بمتصفح غير مدعوم أو VPN أو بروكسي أو DNS عبر HTTPS.\n" +
                "• حظر الكلمات يقرأ عنوان النافذة وشريط العنوان فقط ولا يرى محتوى الصفحات.\n" +
                "• حظر التطبيقات يغلق البرنامج بعد بدء تشغيله، ولا يمنع نسخًا معدّلة يصعب التعرف عليها.\n" +
                "• البرنامج ظاهر دائمًا (أيقونة وخدمة باسم واضح)، لا يسجّل ضغطات المفاتيح، ولا يثبت شهادات لاعتراض الاتصالات."));
            Controls.Add(top);
        }

        static TextBox PinBox()
        {
            var t = new TextBox { UseSystemPasswordChar = true, MaxLength = 6, Width = 110, RightToLeft = RightToLeft.No, TextAlign = HorizontalAlignment.Center };
            t.KeyPress += (s, e) => { if (!char.IsControl(e.KeyChar) && (e.KeyChar < '0' || e.KeyChar > '9')) e.Handled = true; };
            return t;
        }

        public void Bind(AdminContext ctx)
        {
            _ctx = ctx;
            _binding = true;
            _tools.Controls.Clear();
            foreach (var t in ProtectedComponents.RemoteToolCatalog)
            {
                var tool = t;
                var cb = new CheckBox { Text = tool.NameAr, AutoSize = true, Checked = ctx.Working.ApprovedRemoteTools.Contains(tool.Id) || tool.Id == "rdp", Margin = new Padding(3, 3, 14, 3) };
                if (tool.Id == "rdp") cb.Enabled = false;
                cb.CheckedChanged += (s, e) =>
                {
                    if (_binding) return;
                    ctx.Working.ApprovedRemoteTools.Remove(tool.Id);
                    if (cb.Checked) ctx.Working.ApprovedRemoteTools.Add(tool.Id);
                    ctx.MarkDirty();
                };
                _tools.Controls.Add(cb);
            }
            _localTools.Visible = !ctx.Backend.IsRemote;
            _binding = false;
        }

        void ChangePin()
        {
            string a = _p1.Text, b = _p2.Text;
            if (!PinHasher.IsValidPinFormat(a)) { Kit.Warn(this, ArabicMessages.For(ErrorCodes.PinFormat)); return; }
            if (a != b) { Kit.Warn(this, "الرمزان غير متطابقين."); return; }
            string weak = PinHasher.WeakPinReasonAr(a);
            if (weak != null) { Kit.Warn(this, weak); return; }
            var ctx = _ctx;
            ctx.Run(() => ctx.Backend.CallOrThrow<object>(Ops.ChangePin, new PinChangeBody { NewPin = a }), x =>
            {
                _p1.Clear(); _p2.Clear();
                Kit.Info(this, "تم تغيير رمز الإدارة. أُغلقت جلسات الإدارة الأخرى.");
            });
        }

        void Open(string exe)
        {
            string path = Path.Combine(AppInfo.ExeDirectory, exe);
            try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); }
            catch (System.ComponentModel.Win32Exception ex) { if (ex.NativeErrorCode != 1223) ErrorDialog.Show(this, "تعذّر فتح " + exe, ErrorCodes.Internal, "open", ex.Message, null); }
        }
    }
}

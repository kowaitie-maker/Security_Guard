using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;
using SecurityGuard.Common;

namespace SecurityGuard.UI
{
    // =====================================================================
    //  STATUS
    // =====================================================================
    public class StatusPanel : UserControl, IAdminPanel
    {
        AdminContext _ctx;
        readonly ToggleSwitch _master;
        readonly Label _summary, _device;
        readonly DataGridView _features;
        readonly ComboBox _pauseFor;
        readonly Button _pause, _resume, _retry;
        readonly CheckedListBox _users;
        readonly Label _usersNote;
        bool _binding;
        List<LocalUser> _knownUsers = new List<LocalUser>();

        public string TitleAr { get { return "الحالة"; } }
        public Control View { get { return this; } }

        public StatusPanel()
        {
            var top = Kit.Stack();
            top.Controls.Add(Kit.Head("المفتاح الرئيسي للحماية"));
            _master = Kit.Toggle("الحماية مفعّلة", "الحماية متوقفة بالكامل");
            _master.CheckedChanged += (s, e) => { if (_binding || _ctx == null) return; _ctx.Working.ProtectionEnabled = _master.Checked; _ctx.MarkDirty(); };
            top.Controls.Add(_master);
            top.Controls.Add(Kit.Note("إيقاف المفتاح الرئيسي ثم الحفظ يزيل كل قيود حارس الأمن (يتطلب رمز الإدارة الذي أدخلته). كل ميزة لها مفتاح خاص في تبويبها، وكلها متوقفة افتراضيًا."));
            _summary = new Label { AutoSize = true, MaximumSize = new Size(960, 0), Margin = new Padding(3, 6, 3, 2) };
            _device = Kit.Note("");
            top.Controls.Add(_summary);
            top.Controls.Add(_device);

            var row = Kit.Row();
            _pauseFor = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 140 };
            _pauseFor.Items.AddRange(new object[] { "15 دقيقة", "30 دقيقة", "ساعة", "ساعتان", "4 ساعات" });
            _pauseFor.SelectedIndex = 1;
            _pause = Theme.Button("إيقاف مؤقت", false);
            _resume = Theme.Button("استئناف الحماية الآن", false);
            _retry = Theme.Button("إعادة تفعيل الحماية", true);
            var refresh = Theme.Button("تحديث الحالة", false);
            _pause.Click += (s, e) => Pause();
            _resume.Click += (s, e) => Immediate(Ops.ResumeProtection, null, "استُؤنفت الحماية.");
            _retry.Click += (s, e) => Immediate(Ops.RetryAfterSafeMode, null, null);
            refresh.Click += (s, e) => { if (_ctx.IsDirty() && !Kit.Ask(this, "توجد تغييرات غير محفوظة ستضيع. متابعة؟")) return; _ctx.ReloadAll(); };
            row.Controls.AddRange(new Control[] { _pauseFor, _pause, _resume, _retry, refresh });
            top.Controls.Add(row);
            top.Controls.Add(Kit.Note("الإيقاف المؤقت يزيل القيود حتى انتهاء المدة ثم تعود الحماية تلقائيًا. «إعادة تفعيل الحماية» تُستخدم بعد أداة الإنقاذ أو الوضع الآمن."));

            top.Controls.Add(Kit.Head("المستخدمون المحميون"));
            top.Controls.Add(Kit.Note("حظر التطبيقات وسياسات Chrome وEdge وBrave ومراقبة الكلمات تطبَّق على حسابات Windows المحددة هنا فقط. لا يلزم إنشاء حساب طفل: يمكن تحديد حسابك الحالي."));
            _users = new CheckedListBox { Width = 620, Height = 92, CheckOnClick = true, IntegralHeight = false };
            _users.ItemCheck += (s, e) => { if (_binding) return; BeginInvoke((Action)SyncUsers); };
            top.Controls.Add(_users);
            _usersNote = Kit.Note("");
            top.Controls.Add(_usersNote);
            top.Controls.Add(Kit.Head("حالة كل ميزة كما تحقق منها الجهاز"));

            _features = Kit.Grid();
            _features.ReadOnly = true;
            _features.Columns.Add(Kit.TextColumn("الميزة", 30, true));
            _features.Columns.Add(Kit.TextColumn("الحالة", 20, true));
            _features.Columns.Add(Kit.TextColumn("النطاق", 22, true));
            _features.Columns.Add(Kit.TextColumn("التفاصيل", 40, true));

            Controls.Add(_features);
            Controls.Add(top);
        }

        public void Bind(AdminContext ctx)
        {
            _ctx = ctx;
            _binding = true;
            var st = ctx.Status;
            _master.Checked = ctx.Working.ProtectionEnabled;
            _summary.Text = Summary(st);
            _summary.ForeColor = st.SafeMode || st.RescueActive || !st.LastApplySuccess ? Theme.Danger : (!st.ProtectionEnabled ? Theme.Warn : Theme.Ok);
            _device.Text = "الجهاز: " + st.DeviceName + "   الإصدار: " + st.ServiceVersion + "   بصمة الجهاز: " + (st.DeviceFingerprint ?? "—") + "   وضع حظر التطبيقات: " + st.EnforcementMode +
                           "   الأجهزة المرتبطة: " + st.PairedDeviceCount;
            _retry.Visible = st.SafeMode || st.RescueActive;
            _resume.Visible = st.PausedUntilUtc != null;
            _features.Rows.Clear();
            foreach (var f in st.Features)
            {
                int i = _features.Rows.Add(f.TitleAr ?? f.Feature, Fmt.StateAr(f.State), Fmt.ScopeAr(f.Scope), f.DetailAr);
                var row = _features.Rows[i];
                row.DefaultCellStyle.ForeColor = f.State == "applied" ? Theme.Ok : (f.State == "conflict" || f.State == "pending-logon" ? Theme.Warn : (f.State == "failed" ? Theme.Danger : Color.Black));
            }
            if (st.Features.Count == 0) _features.Rows.Add("—", "لا توجد ميزات مفعّلة حاليًا", "", "كل القيود متوقفة؛ فعّل ما تحتاجه من التبويبات ثم «حفظ وتطبيق».");
            _binding = false;
            LoadUsers();
        }

        static string Summary(StatusInfo st)
        {
            var parts = new List<string>();
            if (st.RescueActive) parts.Add("وضع الإنقاذ مفعّل: كل القيود متوقفة.");
            else if (st.SafeMode) parts.Add("الوضع الآمن: " + st.SafeModeReasonAr);
            else if (st.PausedUntilUtc != null) parts.Add("موقوفة مؤقتًا حتى " + Fmt.Local(st.PausedUntilUtc));
            else parts.Add(st.ProtectionEnabled ? "الحماية تعمل." : "الحماية متوقفة.");
            parts.Add("التطبيقات: " + (st.AppsEnabled ? "مفعّل (" + st.BlockedAppCount + " محدد)" : "متوقف") +
                      " — المواقع: " + (st.WebsitesEnabled ? "مفعّل (" + st.BlockedSiteCount + ")" : "متوقف") +
                      " — الكلمات: " + (st.KeywordsEnabled ? "مفعّل (" + st.ActiveKeywordCount + ")" : "متوقف") +
                      " — التثبيت: " + (st.InstallBlocked ? "ممنوع" : "مسموح") + " — الإضافات: " + (st.ExtensionsBlocked ? "ممنوعة" : "مسموحة"));
            if (!string.IsNullOrEmpty(st.NoticeAr)) parts.Add("ملاحظة: " + st.NoticeAr);
            if (!st.LastApplySuccess && st.LastApplyMessageAr != null) parts.Add("آخر محاولة حفظ: " + st.LastApplyMessageAr);
            return string.Join("\n", parts);
        }

        void LoadUsers()
        {
            var ctx = _ctx;
            ctx.Run(() => ctx.Backend.CallOrThrow<List<LocalUser>>(Ops.ListUsers, null), users =>
            {
                _binding = true;
                _knownUsers = users ?? new List<LocalUser>();
                foreach (var p in ctx.Working.ProtectedUsers.Where(p => !_knownUsers.Any(u => u.Sid == p.Sid)))
                    _knownUsers.Add(new LocalUser { Sid = p.Sid, Name = (p.Name ?? p.Sid) + " (غير موجود حاليًا)" });
                _users.Items.Clear();
                foreach (var u in _knownUsers)
                {
                    string label = u.Name + (u.IsCaller ? " — الحساب الحالي" : "") + (u.SignedIn ? " — مسجّل الدخول" : "") + (u.IsAdmin ? " — مسؤول" : "");
                    _users.Items.Add(label, ctx.Working.ProtectedUsers.Any(p => string.Equals(p.Sid, u.Sid, StringComparison.OrdinalIgnoreCase)));
                }
                _binding = false;
                UpdateUsersNote();
            });
        }

        void SyncUsers()
        {
            var list = new List<ProtectedUser>();
            for (int i = 0; i < _users.Items.Count && i < _knownUsers.Count; i++)
                if (_users.GetItemChecked(i)) list.Add(new ProtectedUser { Sid = _knownUsers[i].Sid, Name = _knownUsers[i].Name });
            _ctx.Working.ProtectedUsers = list;
            _ctx.MarkDirty();
            UpdateUsersNote();
        }

        void UpdateUsersNote()
        {
            var admins = _knownUsers.Where(u => u.IsAdmin && _ctx.Working.ProtectedUsers.Any(p => p.Sid == u.Sid)).ToList();
            _usersNote.Text = _ctx.Working.ProtectedUsers.Count == 0 ? "لم يُحدد أي مستخدم محمي بعد؛ لا يمكن تفعيل حظر التطبيقات أو المواقع قبل تحديد مستخدم واحد على الأقل." :
                admins.Count > 0 ? "⚠ مستخدم محمي لديه صلاحيات مسؤول: يستطيع مسؤول Windows تجاوز أي قيود (مثل إيقاف الخدمة). منع التثبيت لا يكون فعالًا إلا لحساب قياسي (Standard)." :
                "المستخدمون المحددون حسابات قياسية — هذا الإعداد الأقوى.";
            _usersNote.ForeColor = admins.Count > 0 || _ctx.Working.ProtectedUsers.Count == 0 ? Theme.Warn : Theme.Muted;
        }

        void Pause()
        {
            int[] minutes = { 15, 30, 60, 120, 240 };
            Immediate(Ops.PauseProtection, new PauseBody { Minutes = minutes[Math.Max(0, _pauseFor.SelectedIndex)] }, "أُوقفت الحماية مؤقتًا وستعود تلقائيًا.");
        }

        void Immediate(string op, object body, string okText)
        {
            if (_ctx.IsDirty()) { Kit.Warn(this, "احفظ التغييرات الحالية أو تجاهلها أولًا."); return; }
            var ctx = _ctx;
            ctx.Run(() => ctx.Backend.Call(op, body), r =>
            {
                TxResult tx = null;
                try { tx = r.BodyAs<TxResult>(); } catch { }
                if (r.Ok) { ctx.ReloadAll(); if (okText != null || (tx != null && tx.MessageAr != null)) Kit.Info(this, okText ?? tx.MessageAr); }
                else ErrorDialog.Show(this, r.MessageAr ?? ArabicMessages.For(r.Code), r.Code, r.Stage, tx == null ? null : tx.TechnicalDetails, ctx.Logs);
            });
        }
    }

    // =====================================================================
    //  APPS
    // =====================================================================
    public class AppsPanel : UserControl, IAdminPanel
    {
        AdminContext _ctx;
        readonly ToggleSwitch _enabled;
        readonly TextBox _search;
        readonly CheckBox _onlyBlocked;
        readonly DataGridView _grid;
        readonly Label _info;
        bool _binding;
        List<InstalledApp> _apps = new List<InstalledApp>();
        string _invWarnings;

        public string TitleAr { get { return "التطبيقات"; } }
        public Control View { get { return this; } }

        public AppsPanel()
        {
            var top = Kit.Stack();
            _enabled = Kit.Toggle("حظر التطبيقات مفعّل", "حظر التطبيقات متوقف");
            _enabled.CheckedChanged += (s, e) => { if (_binding) return; _ctx.Working.Apps.Enabled = _enabled.Checked; _ctx.MarkDirty(); Refill(); };
            top.Controls.Add(_enabled);
            top.Controls.Add(Kit.Scope(false));
            top.Controls.Add(Kit.Note("تشغيل هذا المفتاح وحده لا يحظر أي تطبيق. يُحظر فقط ما تحدده في العمود «حظر». إلغاء التحديد يرفع الحظر بعد الحفظ، وعدم تحديد أي تطبيق يعني أن كل التطبيقات مسموحة. Windows وواجهة البرنامج وخدمته وأدوات الاستعادة وأداة الإدارة عن بُعد المعتمدة (مثل TeamViewer) محمية ولا يمكن حظرها."));

            var row = Kit.Row();
            row.Controls.Add(new Label { Text = "بحث:", AutoSize = true, Padding = new Padding(0, 6, 0, 0) });
            _search = new TextBox { Width = 260 };
            _search.TextChanged += (s, e) => Refill();
            _onlyBlocked = new CheckBox { Text = "المحظورة فقط", AutoSize = true, Padding = new Padding(8, 4, 0, 0) };
            _onlyBlocked.CheckedChanged += (s, e) => Refill();
            var refresh = Theme.Button("تحديث القائمة", false);
            refresh.Click += (s, e) => LoadInventory(true);
            var addExe = Theme.Button("إضافة برنامج محمول (exe)…", false);
            addExe.Click += (s, e) => AddExe();
            row.Controls.AddRange(new Control[] { _search, _onlyBlocked, refresh, addExe });
            top.Controls.Add(row);
            _info = Kit.Note("");
            top.Controls.Add(_info);

            _grid = Kit.Grid();
            var block = Kit.CheckColumn("حظر", 8);
            var icon = new DataGridViewImageColumn { HeaderText = "", FillWeight = 5, ImageLayout = DataGridViewImageCellLayout.Zoom, MinimumWidth = 36 };
            icon.DefaultCellStyle.NullValue = null;   // no red "missing image" cross for apps without an icon
            _grid.Columns.Add(block);
            _grid.Columns.Add(icon);
            _grid.Columns.Add(Kit.TextColumn("التطبيق", 34, true));
            _grid.Columns.Add(Kit.TextColumn("الناشر", 20, true));
            _grid.Columns.Add(Kit.TextColumn("النوع", 12, true));
            _grid.Columns.Add(Kit.TextColumn("الحالة", 22, true));
            _grid.CellValueChanged += OnCellChanged;

            var bottom = Kit.Note("حدود التعرف: تطبيقات المتجر (MSIX/Appx) تُعرف باسم الحزمة فيبقى الحظر بعد التحديث. البرامج الكلاسيكية تُعرف بمجلد التثبيت (يشمل المجلدات الفرعية التي تتغير مع كل إصدار) وبالمسار الكامل، وإذا نُقل البرنامج يُتعرف عليه باسم الملف + الشركة + المنتج معًا. نسخة البرنامج المنسوخة إلى مكان آخر مع تغيير اسمها أو تعديل بياناتها قد لا تُكتشف. الحظر يغلق البرنامج عند تشغيله (خلال ثانيتين على الأكثر) لحساب المستخدم المحمي فقط.");
            bottom.Dock = DockStyle.Bottom;
            Controls.Add(_grid);
            Controls.Add(top);
            Controls.Add(bottom);
        }

        public void Bind(AdminContext ctx)
        {
            _ctx = ctx;
            _binding = true;
            _enabled.Checked = ctx.Working.Apps.Enabled;
            _binding = false;
            if (_apps.Count == 0) LoadInventory(false); else Refill();
        }

        void LoadInventory(bool refresh)
        {
            var ctx = _ctx;
            _info.Text = "جارٍ قراءة التطبيقات المثبتة على " + ctx.Backend.TargetNameAr + "... (قد يستغرق حتى دقيقة)";
            ctx.Run(() => ctx.Backend.CallOrThrow<InventoryResult>(Ops.GetInventory, new InventoryBody { Refresh = refresh }), inv =>
            {
                _apps = inv.Apps ?? new List<InstalledApp>();
                _invWarnings = inv.Warnings.Count == 0 ? null : string.Join(" ", inv.Warnings);
                Refill();
            });
        }

        class RowTag { public InstalledApp App; public AppRule Rule; }

        void Refill()
        {
            if (_ctx == null) return;
            _binding = true;
            _grid.Rows.Clear();
            string q = (_search.Text ?? "").Trim();
            var rules = _ctx.Working.Apps.Rules;
            var rows = new List<RowTag>();
            foreach (var a in _apps) rows.Add(new RowTag { App = a, Rule = rules.FirstOrDefault(r => r.Id == a.Id) });
            foreach (var r in rules.Where(r => !_apps.Any(a => a.Id == r.Id))) rows.Add(new RowTag { Rule = r });
            int blocked = 0;
            foreach (var t in rows.OrderByDescending(x => x.Rule != null).ThenBy(x => x.App != null ? x.App.Name : x.Rule.DisplayName, StringComparer.CurrentCultureIgnoreCase))
            {
                string name = t.App != null ? t.App.Name : t.Rule.DisplayName;
                string pub = t.App != null ? t.App.Publisher : t.Rule.Publisher;
                if (q.Length > 0 && (name ?? "").IndexOf(q, StringComparison.CurrentCultureIgnoreCase) < 0 && (pub ?? "").IndexOf(q, StringComparison.CurrentCultureIgnoreCase) < 0) continue;
                if (_onlyBlocked.Checked && t.Rule == null) continue;
                string kind = KindAr(t.App != null ? t.App.Kind : t.Rule.Kind) + (t.App != null && t.App.Scope == "user" ? " (للمستخدم)" : "");
                int i = _grid.Rows.Add(t.Rule != null, Kit.DecodePng(t.App == null ? null : t.App.IconPng), name, pub, kind, "");
                var row = _grid.Rows[i];
                row.Tag = t;
                if (t.App != null && !t.App.Blockable) { row.Cells[0].ReadOnly = true; row.Cells[0].ToolTipText = t.App.NotBlockableReasonAr; }
                PaintRow(row);
                if (t.Rule != null) blocked++;
            }
            _binding = false;
            _info.Text = _apps.Count + " تطبيقًا مثبتًا — " + rules.Count + " محدد للحظر" + (_ctx.Working.Apps.Enabled ? "" : " (لن يُحظر شيء ما دام المفتاح متوقفًا)") +
                         (_invWarnings == null ? "" : "\n⚠ " + _invWarnings);
        }

        void PaintRow(DataGridViewRow row)
        {
            var t = (RowTag)row.Tag;
            var status = row.Cells[5];
            if (t.App != null && !t.App.Blockable)
            {
                bool isProtected = (t.App.NotBlockableReasonAr ?? "").StartsWith("محمي");
                status.Value = isProtected ? "محمي — لا يمكن حظره" : "تعذّر تحديد ملفه — أضِفه يدويًا (exe)";
                row.DefaultCellStyle.ForeColor = Theme.Muted;
                status.ToolTipText = t.App.NotBlockableReasonAr;
            }
            else if (t.Rule != null && _ctx.Working.Apps.Enabled && _ctx.Working.ProtectionEnabled)
            {
                status.Value = "محظور" + (t.App == null ? " (غير موجود في القائمة الحالية)" : "");
                row.DefaultCellStyle.BackColor = Theme.DangerBack;
                status.Style.ForeColor = Theme.Danger;
                status.Style.Font = Theme.Bold;
            }
            else if (t.Rule != null)
            {
                status.Value = "محدد للحظر — المفتاح متوقف";
                row.DefaultCellStyle.BackColor = Theme.WarnBack;
                status.Style.ForeColor = Theme.Warn;
            }
            else
            {
                status.Value = "مسموح";
                row.DefaultCellStyle.BackColor = Color.White;
                status.Style.ForeColor = Theme.Ok;
                status.Style.Font = Theme.Base;
            }
        }

        static string KindAr(string kind)
        {
            if (kind == AppKinds.Packaged) return "متجر / MSIX";
            if (kind == AppKinds.Executable) return "ملف exe (محمول)";
            return "برنامج سطح مكتب";
        }

        bool _offeredEnable;

        /// <summary>Ticking an app while the feature switch is off blocks nothing: say so once and offer to turn it on.</summary>
        void OfferEnable()
        {
            if (_ctx == null || _ctx.Working.Apps.Enabled || _offeredEnable) return;
            _offeredEnable = true;
            BeginInvoke((Action)(() =>
            {
                if (!_ctx.Working.Apps.Enabled && Kit.Ask(FindForm(), "مفتاح «حظر التطبيقات» في أعلى الصفحة متوقف، لذلك لن يُحظر أي تطبيق تحدده.\n\nهل تريد تشغيله الآن؟\n(يبدأ الحظر بعد الضغط على «حفظ وتطبيق».)"))
                    _enabled.Checked = true;
            }));
        }

        void OnCellChanged(object sender, DataGridViewCellEventArgs e)
        {
            if (_binding || e.RowIndex < 0 || e.ColumnIndex != 0) return;
            var row = _grid.Rows[e.RowIndex];
            var t = (RowTag)row.Tag;
            bool want = (bool)(row.Cells[0].Value ?? false);
            if (want && t.Rule == null)
            {
                if (t.App == null || !t.App.Blockable) { _binding = true; row.Cells[0].Value = false; _binding = false; return; }
                t.Rule = AppRuleFactory.FromInstalledApp(t.App, DateTime.UtcNow);
                _ctx.Working.Apps.Rules.Add(t.Rule);
                OfferEnable();
            }
            else if (!want && t.Rule != null)
            {
                _ctx.Working.Apps.Rules.RemoveAll(r => r.Id == t.Rule.Id);
                t.Rule = null;
            }
            PaintRow(row);
            _ctx.MarkDirty();
        }

        void AddExe()
        {
            string path;
            FileVersionInfo vi = null;
            if (_ctx.Backend.IsRemote)
            {
                path = Kit.Input(this, "إضافة برنامج", "اكتب المسار الكامل لملف البرنامج على الجهاز المحمي، مثل:\nC:\\Users\\Child\\Downloads\\game\\game.exe", "", false);
                if (string.IsNullOrWhiteSpace(path)) return;
                path = path.Trim().Trim('"');
            }
            else
            {
                path = Kit.OpenFile(this, "برامج (*.exe)|*.exe");
                if (path == null) return;
                try { vi = FileVersionInfo.GetVersionInfo(path); } catch { }
            }
            if (!path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) { Kit.Warn(this, "يجب اختيار ملف ينتهي بـ ‎.exe"); return; }
            var rule = AppRuleFactory.FromExecutable(path, vi, DateTime.UtcNow);
            if (_ctx.Working.Apps.Rules.Any(r => r.Id == rule.Id)) { Kit.Info(this, "هذا البرنامج محدد للحظر بالفعل."); return; }
            _ctx.Working.Apps.Rules.Add(rule);
            _ctx.MarkDirty();
            Refill();
            OfferEnable();
        }
    }
}

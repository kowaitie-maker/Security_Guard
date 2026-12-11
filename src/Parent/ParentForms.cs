using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;
using SecurityGuard.Common;
using SecurityGuard.UI;

namespace SecurityGuard.Parent
{
    /// <summary>List of paired devices; every state shown here was reported (confirmed) by the device itself.</summary>
    public class ParentMainForm : Form
    {
        readonly ParentStore _store;
        readonly DataGridView _grid;
        readonly Banner _banner;
        readonly Dictionary<string, string> _state = new Dictionary<string, string>();

        public ParentMainForm(ParentStore store)
        {
            _store = store;
            Theme.Apply(this);
            Text = "حارس الأمن — تطبيق ولي الأمر";
            ClientSize = new Size(960, 560);
            MinimumSize = new Size(760, 420);

            _banner = new Banner();
            var top = Kit.Stack();
            top.Controls.Add(Kit.Head("الأجهزة المحمية المرتبطة"));
            top.Controls.Add(Kit.Note("هذا التطبيق: «" + store.Identity.Name + "» — بصمته: " + store.Identity.Fingerprint + "\n" +
                                      "الحالة المعروضة هنا هي ما أكّده الجهاز المحمي نفسه عبر اتصال مشفّر، وليست ما أُرسل إليه فقط. يعمل الربط والإدارة على الشبكة المحلية نفسها."));

            _grid = Kit.Grid();
            _grid.ReadOnly = true;
            _grid.MultiSelect = false;
            _grid.Columns.Add(Kit.TextColumn("الجهاز", 20, true));
            _grid.Columns.Add(Kit.TextColumn("العنوان", 14, true));
            _grid.Columns.Add(Kit.TextColumn("الحالة المؤكدة من الجهاز", 34, true));
            _grid.Columns.Add(Kit.TextColumn("آخر اتصال", 14, true));
            _grid.Columns.Add(Kit.TextColumn("بصمة الجهاز", 18, true));
            _grid.CellDoubleClick += (s, e) => { if (e.RowIndex >= 0) Manage(); };

            var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 52, Padding = new Padding(10, 8, 10, 6), FlowDirection = FlowDirection.LeftToRight, BackColor = Theme.Surface };
            var pair = Theme.Button("ربط جهاز جديد…", true);
            var manage = Theme.Button("إدارة الجهاز المحدد", false);
            var refresh = Theme.Button("تحديث الحالة", false);
            var address = Theme.Button("تغيير العنوان…", false);
            var unpair = Theme.Button("إلغاء الربط", false);
            var logs = Theme.Button("سجل الأخطاء", false);
            pair.Click += (s, e) => Pair();
            manage.Click += (s, e) => Manage();
            refresh.Click += (s, e) => RefreshAll();
            address.Click += (s, e) => ChangeAddress();
            unpair.Click += (s, e) => Unpair();
            logs.Click += (s, e) => LogViewer.Show(this, () => Log.ReadRecent(Log.FilePath, 400, "INFO"));
            bar.Controls.AddRange(new Control[] { pair, manage, refresh, address, unpair, logs });

            Controls.Add(_grid);
            Controls.Add(top);
            Controls.Add(_banner);
            Controls.Add(bar);
            Shown += (s, e) => RefreshAll();
        }

        StoredDevice Selected()
        {
            if (_grid.SelectedRows.Count == 0) { Kit.Info(this, "اختر جهازًا من القائمة أولًا."); return null; }
            return (StoredDevice)_grid.SelectedRows[0].Tag;
        }

        void Fill()
        {
            string sel = _grid.SelectedRows.Count > 0 ? ((StoredDevice)_grid.SelectedRows[0].Tag).DeviceId : null;
            _grid.Rows.Clear();
            foreach (var d in _store.Devices.OrderBy(x => x.Name))
            {
                string st;
                if (!_state.TryGetValue(d.DeviceId, out st)) st = "…";
                int i = _grid.Rows.Add(d.Name, d.Address, st, Fmt.Local(d.LastContactUtc), d.Fingerprint);
                _grid.Rows[i].Tag = d;
                if (st.StartsWith("⚠") || st.StartsWith("✗")) _grid.Rows[i].DefaultCellStyle.ForeColor = Theme.Danger;
                else if (st.StartsWith("✓")) _grid.Rows[i].DefaultCellStyle.ForeColor = Theme.Ok;
                if (d.DeviceId == sel) _grid.Rows[i].Selected = true;
            }
            _banner.Set(_store.Devices.Count == 0 ? "لا توجد أجهزة مرتبطة بعد. اضغط «ربط جهاز جديد…»." : null, Theme.PrimaryDark, Theme.Surface);
        }

        void RefreshAll()
        {
            Fill();
            foreach (var d in _store.Devices) Probe(d);
        }

        void Probe(StoredDevice d)
        {
            _state[d.DeviceId] = "جارٍ الاتصال...";
            Fill();
            Background.Run(this, () => QueryStatus(d), r =>
            {
                _state[d.DeviceId] = Describe(r, d);
                Fill();
            }, ex => { _state[d.DeviceId] = "✗ " + ex.Message; Fill(); });
        }

        Response QueryStatus(StoredDevice d)
        {
            Response r;
            using (var b = new RemoteBackend(_store.Identity, d, _store.Touch)) r = b.Call(Ops.GetStatus, null);
            if (!r.Ok && r.Code == ErrorCodes.NetUnreachable)
            {
                // The address may have changed (DHCP): look for the same device id on the LAN and retry once.
                var found = DiscoveryClient.Discover(1500, AppInfo.DiscoveryPort).FirstOrDefault(x => x.DeviceId == d.DeviceId);
                if (found != null && (found.Address != d.Address || found.Port != d.Port))
                {
                    Log.Info("Parent", "تغيّر عنوان الجهاز «" + d.Name + "» على الشبكة؛ حُدّث تلقائيًا.");
                    d.Address = found.Address;
                    d.Port = found.Port;
                    _store.Touch(d);
                    using (var b = new RemoteBackend(_store.Identity, d, _store.Touch)) r = b.Call(Ops.GetStatus, null);
                }
            }
            if (r.Ok)
            {
                var st = r.BodyAs<StatusInfo>();
                d.LastConfirmedRevision = st.Revision;
                d.LastConfirmedUtc = DateTime.UtcNow.ToString("o");
                _store.Touch(d);
            }
            return r;
        }

        static string Describe(Response r, StoredDevice d)
        {
            if (r.Ok)
            {
                var st = r.BodyAs<StatusInfo>();
                if (!st.Ready) return "الجهاز يبدأ التشغيل...";
                if (st.RescueActive) return "⚠ وضع الإنقاذ: كل القيود متوقفة";
                if (st.SafeMode) return "⚠ الوضع الآمن: " + st.SafeModeReasonAr;
                if (st.PausedUntilUtc != null) return "موقوفة مؤقتًا حتى " + Fmt.Local(st.PausedUntilUtc);
                if (!st.ProtectionEnabled) return "الحماية متوقفة (المفتاح الرئيسي)";
                if (!st.LastApplySuccess) return "⚠ آخر حفظ لم ينجح: " + st.LastApplyMessageAr;
                return "✓ الحماية تعمل — المراجعة " + st.Revision;
            }
            switch (r.Code)
            {
                case ErrorCodes.NetUnreachable: return "✗ تعذّر الوصول (الجهاز مغلق أو على شبكة أخرى)";
                case ErrorCodes.NetIdentityMismatch: return "⚠ هوية الجهاز لا تطابق المحفوظة — رُفض الاتصال حمايةً لك";
                case ErrorCodes.NetUnknownParent: return "✗ أُلغي ربط هذا التطبيق من الجهاز المحمي";
                default: return "✗ " + (r.MessageAr ?? ArabicMessages.For(r.Code));
            }
        }

        void Pair()
        {
            using (var w = new PairWizard(_store))
                if (w.ShowDialog(this) == DialogResult.OK) RefreshAll();
        }

        void Manage()
        {
            var d = Selected();
            if (d == null) return;
            var backend = new RemoteBackend(_store.Identity, d, _store.Touch);
            var f = new AdminForm(backend, tx =>
            {
                d.LastConfirmedRevision = tx.ConfirmedRevision;
                d.LastConfirmedUtc = DateTime.UtcNow.ToString("o");
                _store.Touch(d);
            });
            f.FormClosed += (s, e) => { backend.Dispose(); Probe(d); };
            f.Show(this);
        }

        void ChangeAddress()
        {
            var d = Selected();
            if (d == null) return;
            string a = Kit.Input(this, "تغيير العنوان", "عنوان الجهاز المحمي على الشبكة المحلية (IP أو اسم الجهاز). هوية الجهاز ستُتحقق منها كالعادة:", d.Address, false);
            if (string.IsNullOrWhiteSpace(a)) return;
            d.Address = a.Trim();
            _store.Upsert(d);
            Probe(d);
        }

        void Unpair()
        {
            var d = Selected();
            if (d == null) return;
            if (!Kit.Ask(this, "إلغاء ربط «" + d.Name + "»؟ سيُطلب من الجهاز المحمي حذف هذا التطبيق من قائمة الأجهزة الموثوقة.")) return;
            Background.Run(this, () =>
            {
                using (var b = new RemoteBackend(_store.Identity, d, null))
                    return b.Call(Ops.RevokeDevice, new RevokeBody { ParentId = _store.Identity.ParentId });
            }, r =>
            {
                _store.Remove(d.DeviceId);
                _state.Remove(d.DeviceId);
                Fill();
                if (r.Ok || r.Code == ErrorCodes.NetUnknownParent) Kit.Info(this, "أُلغي الربط على الجهازين.");
                else Kit.Warn(this, "حُذف الجهاز من هذا التطبيق، لكن تعذّر الوصول إليه لإلغاء الربط هناك (" + (r.MessageAr ?? ArabicMessages.For(r.Code)) + ").\nسيبقى هذا التطبيق في قائمة الجهاز المحمي حتى تحذفه من: لوحة الإدارة ← الأجهزة المرتبطة ← «إلغاء ربط المحدد».");
            }, ex => ErrorDialog.ShowException(this, ex, null));
        }
    }

    /// <summary>LAN discovery or manual address → one-time code (SRP) → owner approves on the protected device.</summary>
    public class PairWizard : Form
    {
        readonly ParentStore _store;
        readonly DataGridView _found;
        readonly TextBox _host, _code;
        readonly Label _status;
        readonly Button _pair, _search;
        int _port = AppInfo.TcpPort;

        public PairWizard(ParentStore store)
        {
            _store = store;
            Theme.Apply(this);
            Text = "ربط جهاز محمي جديد";
            ClientSize = new Size(720, 560);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false; MinimizeBox = false;

            var stack = Kit.Stack();
            stack.Controls.Add(Kit.Head("1) اختر الجهاز المحمي من الشبكة المحلية أو اكتب عنوانه"));
            _found = Kit.Grid();
            _found.Dock = DockStyle.None;
            _found.Size = new Size(680, 140);
            _found.ReadOnly = true;
            _found.MultiSelect = false;
            _found.Columns.Add(Kit.TextColumn("الجهاز", 30, true));
            _found.Columns.Add(Kit.TextColumn("العنوان", 25, true));
            _found.Columns.Add(Kit.TextColumn("البصمة", 30, true));
            _found.Columns.Add(Kit.TextColumn("الإصدار", 15, true));
            _found.SelectionChanged += (s, e) =>
            {
                if (_found.SelectedRows.Count == 0) return;
                var d = (DiscoveredDevice)_found.SelectedRows[0].Tag;
                _host.Text = d.Address;
                _port = d.Port > 0 ? d.Port : AppInfo.TcpPort;
            };
            stack.Controls.Add(_found);
            var row = Kit.Row();
            _search = Theme.Button("بحث في الشبكة", false);
            _search.Click += (s, e) => Search();
            _host = new TextBox { Width = 220, RightToLeft = RightToLeft.No };
            _host.TextChanged += (s, e) => { if (_found.SelectedRows.Count == 0 || ((DiscoveredDevice)_found.SelectedRows[0].Tag).Address != _host.Text) _port = AppInfo.TcpPort; };
            row.Controls.AddRange(new Control[] { _search, new Label { Text = "أو العنوان (IP أو IP:منفذ):", AutoSize = true, Padding = new Padding(10, 6, 0, 0) }, _host });
            stack.Controls.Add(row);
            stack.Controls.Add(Kit.Note("إذا لم يظهر الجهاز: تأكد أن الجهازين على الشبكة نفسها وأن جدار الحماية يسمح بحارس الأمن (يضيف المثبّت قاعدة للشبكة المحلية فقط)."));

            stack.Controls.Add(Kit.Head("2) أنشئ رمز ربط على الجهاز المحمي واكتبه هنا"));
            stack.Controls.Add(Kit.Note("على الجهاز المحمي: أيقونة الدرع ← لوحة الإدارة ← «الأجهزة المرتبطة» ← «إنشاء رمز ربط». الرمز صالح 5 دقائق ولمرة واحدة."));
            _code = new TextBox { Width = 200, MaxLength = 7, Font = new Font("Consolas", 18f, FontStyle.Bold), CharacterCasing = CharacterCasing.Upper, RightToLeft = RightToLeft.No, TextAlign = HorizontalAlignment.Center };
            stack.Controls.Add(_code);

            stack.Controls.Add(Kit.Head("3) وافق على الطلب من الجهاز المحمي بعد مقارنة البصمات"));
            _status = new Label { AutoSize = true, MaximumSize = new Size(680, 0), Font = Theme.Bold, ForeColor = Theme.PrimaryDark, Margin = new Padding(3, 6, 3, 6) };
            stack.Controls.Add(_status);

            var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 52, Padding = new Padding(10, 8, 10, 6), FlowDirection = FlowDirection.LeftToRight };
            _pair = Theme.Button("ربط", true);
            var close = Theme.Button("إغلاق", false);
            _pair.Click += (s, e) => DoPair();
            close.Click += (s, e) => Close();
            bar.Controls.AddRange(new Control[] { _pair, close });
            AcceptButton = _pair;
            CancelButton = close;
            Controls.Add(stack);
            Controls.Add(bar);
            Shown += (s, e) => Search();
        }

        void Search()
        {
            _search.Enabled = false;
            _status.Text = "جارٍ البحث عن أجهزة حارس الأمن على الشبكة المحلية...";
            Background.Run(this, () => DiscoveryClient.Discover(2500, AppInfo.DiscoveryPort), list =>
            {
                _search.Enabled = true;
                _found.Rows.Clear();
                foreach (var d in list)
                {
                    int i = _found.Rows.Add(d.Name, d.Address, d.Fingerprint, d.Version);
                    _found.Rows[i].Tag = d;
                }
                _status.Text = list.Count == 0 ? "لم يُعثر على أجهزة. يمكنك كتابة العنوان يدويًا." : "عُثر على " + list.Count + " جهاز. اختر الجهاز ثم اكتب الرمز.";
                if (list.Count == 1) _found.Rows[0].Selected = true;
            }, ex => { _search.Enabled = true; _status.Text = "تعذّر البحث في الشبكة: " + ex.Message; });
        }

        void DoPair()
        {
            string host = (_host.Text ?? "").Trim();
            string code = (_code.Text ?? "").Trim();
            if (host.Length == 0) { Kit.Warn(this, "اختر جهازًا أو اكتب عنوانه."); return; }
            if (!PairingCode.IsWellFormed(code)) { Kit.Warn(this, "رمز الربط يتكون من 6 أحرف/أرقام كما يظهر على الجهاز المحمي."); return; }
            if (_store.Devices.Count >= 10) { Kit.Warn(this, "الحد الأقصى 10 أجهزة."); return; }
            // optional "host:port" (IPv4 or name; a bare IPv6 address has several colons and is left as is)
            int colon = host.LastIndexOf(':');
            int explicitPort;
            if (colon > 0 && host.IndexOf(':') == colon && int.TryParse(host.Substring(colon + 1), out explicitPort) && explicitPort > 0 && explicitPort < 65536)
            {
                _port = explicitPort;
                host = host.Substring(0, colon);
            }
            _pair.Enabled = false;
            _status.ForeColor = Theme.PrimaryDark;
            _status.Text = "جارٍ الاتصال المشفّر بالجهاز والتحقق من الرمز...";
            int port = _port;
            var me = _store.Identity;
            Background.Run(this, () =>
            {
                using (var c = NetClient.Connect(host, port, null, 8000))
                {
                    var o = c.Pair(me, code, (deviceName, myFingerprint) =>
                    {
                        string devFp = c.ObservedFingerprint;
                        try
                        {
                            BeginInvoke((Action)(() =>
                            {
                                _status.ForeColor = Theme.Warn;
                                _status.Text = "✓ الرمز صحيح. بانتظار موافقة المالك على الجهاز «" + deviceName + "» (حتى دقيقتين)...\n" +
                                               "قارن على الجهاز المحمي: بصمة هذا التطبيق = " + myFingerprint + "\nوبصمة الجهاز المحمي = " + devFp;
                            }));
                        }
                        catch { }
                    }, 130000);
                    return o;
                }
            }, o =>
            {
                var d = new StoredDevice
                {
                    DeviceId = o.DeviceId, Name = o.DeviceName, Address = host, Port = port, CertHash = o.CertHash, Fingerprint = o.Fingerprint,
                    PairedUtc = DateTime.UtcNow.ToString("o"), LastContactUtc = DateTime.UtcNow.ToString("o")
                };
                _store.Upsert(d);
                Log.Info("Parent", "تم ربط الجهاز «" + d.Name + "».");
                _status.ForeColor = Theme.Ok;
                _status.Text = "✓ تم الربط بنجاح.";
                Kit.Info(this, "تم ربط «" + d.Name + "». يمكنك الآن إدارته من القائمة.");
                DialogResult = DialogResult.OK;
                Close();
            }, ex =>
            {
                _pair.Enabled = true;
                _status.ForeColor = Theme.Danger;
                var gx = ex as GuardException;
                string msg = gx != null ? (gx.MessageAr ?? ArabicMessages.For(gx.Code)) : ex.Message;
                _status.Text = "✗ " + msg;
                ErrorDialog.ShowException(this, ex, () => Log.ReadRecent(Log.FilePath, 400, "INFO"));
            });
        }
    }
}

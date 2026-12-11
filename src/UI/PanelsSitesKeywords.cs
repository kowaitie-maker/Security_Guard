using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows.Forms;
using SecurityGuard.Common;

namespace SecurityGuard.UI
{
    // =====================================================================
    //  WEBSITES
    // =====================================================================
    public class SitesPanel : UserControl, IAdminPanel
    {
        bool _offeredEnable;
        AdminContext _ctx;
        readonly ToggleSwitch _enabled;
        readonly CheckBox _hosts;
        readonly DataGridView _grid;
        bool _binding;

        public string TitleAr { get { return "المواقع"; } }
        public Control View { get { return this; } }

        public SitesPanel()
        {
            var top = Kit.Stack();
            _enabled = Kit.Toggle("حظر المواقع مفعّل", "حظر المواقع متوقف");
            _enabled.CheckedChanged += (s, e) => { if (_binding) return; _ctx.Working.Websites.Enabled = _enabled.Checked; _ctx.MarkDirty(); };
            top.Controls.Add(_enabled);
            top.Controls.Add(Kit.Note("القائمة جاهزة من البداية لكن لا يُحظر شيء قبل تشغيل المفتاح والحفظ. كل نطاق يشمل نطاقاته الفرعية فقط (مثل m.facebook.com) ولا يشمل نطاقات متشابهة الاسم. القائمة لا تغطي كل الشبكات الاجتماعية الموجودة؛ يمكنك الإضافة."));
            var scopes = Kit.Row();
            scopes.Controls.Add(new Label { Text = "Chrome وEdge وBrave:", AutoSize = true, Padding = new Padding(0, 4, 0, 0) });
            scopes.Controls.Add(Kit.Scope(false));
            scopes.Controls.Add(new Label { Text = "Firefox:", AutoSize = true, Padding = new Padding(8, 4, 0, 0) });
            scopes.Controls.Add(Kit.Scope(true));
            top.Controls.Add(scopes);
            _hosts = new CheckBox { Text = "طبقة إضافية: ملف hosts (يشمل المتصفحات والبرامج الأخرى)", AutoSize = true };
            _hosts.CheckedChanged += (s, e) => { if (_binding) return; _ctx.Working.Websites.HostsLayer = _hosts.Checked; _ctx.MarkDirty(); };
            top.Controls.Add(_hosts);
            top.Controls.Add(Kit.Note("ملف hosts يطبَّق على كل مستخدمي الجهاز وكل البرامج، ويتجاوزه DNS عبر HTTPS (DoH) أو VPN أو بروكسي، وقد ينبّه عليه برنامج مكافحة الفيروسات. المتصفحات غير المدعومة بالسياسات (مثل Opera وVivaldi وTor) لا تُغطى إلا جزئيًا عبر قراءة شريط العنوان، ولا يمكن لأي وسيلة هنا قراءة محتوى صفحات HTTPS."));

            var row = Kit.Row();
            var add = Theme.Button("إضافة موقع", false);
            var edit = Theme.Button("تعديل", false);
            var del = Theme.Button("حذف", false);
            var all = Theme.Button("تحديد الكل", false);
            var none = Theme.Button("إلغاء الكل", false);
            var defaults = Theme.Button("استعادة القائمة الافتراضية", false);
            var imp = Theme.Button("استيراد…", false);
            var exp = Theme.Button("تصدير…", false);
            add.Click += (s, e) => Edit(null);
            edit.Click += (s, e) => { var t = Selected(); if (t != null) Edit(t); };
            del.Click += (s, e) => Delete();
            all.Click += (s, e) => SetAll(true);
            none.Click += (s, e) => SetAll(false);
            defaults.Click += (s, e) => RestoreDefaults();
            imp.Click += (s, e) => Import();
            exp.Click += (s, e) => Export();
            row.Controls.AddRange(new Control[] { add, edit, del, all, none, defaults, imp, exp });
            top.Controls.Add(row);

            _grid = Kit.Grid();
            _grid.Columns.Add(Kit.CheckColumn("حظر", 8));
            _grid.Columns.Add(Kit.TextColumn("الموقع", 20, true));
            _grid.Columns.Add(Kit.TextColumn("النطاقات", 52, true));
            _grid.Columns.Add(Kit.TextColumn("ملاحظة", 20, true));
            _grid.CellValueChanged += (s, e) =>
            {
                if (_binding || e.RowIndex < 0 || e.ColumnIndex != 0) return;
                var site = (SiteEntry)_grid.Rows[e.RowIndex].Tag;
                site.Enabled = (bool)(_grid.Rows[e.RowIndex].Cells[0].Value ?? false);
                _ctx.MarkDirty();
                if (site.Enabled && !_ctx.Working.Websites.Enabled && !_offeredEnable)
                {
                    // ticking a site while the feature switch is off blocks nothing: say so once
                    _offeredEnable = true;
                    BeginInvoke((Action)(() =>
                    {
                        if (!_ctx.Working.Websites.Enabled && Kit.Ask(FindForm(), "مفتاح «حظر المواقع» في أعلى الصفحة متوقف، لذلك لن يُحظر أي موقع في القائمة.\n\nهل تريد تشغيله الآن؟\n(يبدأ الحظر بعد الضغط على «حفظ وتطبيق».)"))
                            _enabled.Checked = true;
                    }));
                }
            };
            _grid.CellDoubleClick += (s, e) => { if (e.RowIndex >= 0 && e.ColumnIndex > 0) Edit((SiteEntry)_grid.Rows[e.RowIndex].Tag); };
            Controls.Add(_grid);
            Controls.Add(top);
        }

        public void Bind(AdminContext ctx)
        {
            _ctx = ctx;
            _binding = true;
            _enabled.Checked = ctx.Working.Websites.Enabled;
            _hosts.Checked = ctx.Working.Websites.HostsLayer;
            _binding = false;
            Refill();
        }

        void Refill()
        {
            _binding = true;
            _grid.Rows.Clear();
            foreach (var s in _ctx.Working.Websites.Sites)
            {
                int i = _grid.Rows.Add(s.Enabled, s.Name, string.Join("، ", s.Domains.Select(DomainNormalizer.ToUnicode)), s.Note);
                _grid.Rows[i].Tag = s;
            }
            _binding = false;
        }

        SiteEntry Selected() { return _grid.SelectedRows.Count == 0 ? null : (SiteEntry)_grid.SelectedRows[0].Tag; }

        void Edit(SiteEntry site)
        {
            string name = Kit.Input(this, site == null ? "إضافة موقع" : "تعديل موقع", "اسم الموقع:", site == null ? "" : site.Name, false);
            if (string.IsNullOrWhiteSpace(name)) return;
            string domainsText = Kit.Input(this, "النطاقات", "اكتب نطاقًا في كل سطر (مثل example.com أو موقع.السعودية). يُقبل الرابط الكامل وسيؤخذ منه النطاق فقط:", site == null ? "" : string.Join("\r\n", site.Domains.Select(DomainNormalizer.ToUnicode)), true);
            if (domainsText == null) return;
            var ok = new List<string>();
            var errors = new List<string>();
            foreach (var line in domainsText.Split(new[] { '\r', '\n', ',', '،', ' ' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string err;
                string n = DomainNormalizer.Normalize(line, out err);
                if (n == null) errors.Add(line + " — " + err);
                else if (!ok.Contains(n)) ok.Add(n);
            }
            if (errors.Count > 0) { IssuesDialog.ShowText(this, "نطاقات غير صالحة (لم تُضف):", errors); if (ok.Count == 0) return; }
            if (ok.Count == 0) { Kit.Warn(this, "لم تُكتب أي نطاقات."); return; }
            if (site == null)
            {
                site = new SiteEntry { Id = "custom-" + CryptoUtil.RandomHex(6), Enabled = true };
                _ctx.Working.Websites.Sites.Add(site);
            }
            site.Name = name.Trim();
            site.Domains = ok;
            _ctx.MarkDirty();
            Refill();
        }

        void Delete()
        {
            var sel = _grid.SelectedRows.Cast<DataGridViewRow>().Select(r => (SiteEntry)r.Tag).ToList();
            if (sel.Count == 0) return;
            if (!Kit.Ask(this, "حذف " + sel.Count + " موقع من القائمة؟ (يمكن استعادة المواقع الافتراضية لاحقًا)")) return;
            foreach (var s in sel) _ctx.Working.Websites.Sites.Remove(s);
            _ctx.MarkDirty();
            Refill();
        }

        void SetAll(bool on)
        {
            foreach (var s in _ctx.Working.Websites.Sites) s.Enabled = on;
            _ctx.MarkDirty();
            Refill();
        }

        void RestoreDefaults()
        {
            int added = 0;
            foreach (var d in DefaultSites.All())
            {
                var cur = _ctx.Working.Websites.Sites.FirstOrDefault(s => s.Id == d.Id);
                if (cur == null) { _ctx.Working.Websites.Sites.Add(d); added++; }
                else foreach (var dom in d.Domains) if (!cur.Domains.Contains(dom)) { cur.Domains.Add(dom); added++; }
            }
            _ctx.MarkDirty();
            Refill();
            Kit.Info(this, added == 0 ? "القائمة الافتراضية موجودة بالكامل." : "أُضيف " + added + " عنصرًا من القائمة الافتراضية (لم يُحذف شيء أضفته أنت).");
        }

        void Export()
        {
            string path = Kit.SaveFile(this, "SecurityGuard-sites.json", "JSON (*.json)|*.json");
            if (path == null) return;
            try { File.WriteAllText(path, Json.Pretty(Json.Serialize(_ctx.Working.Websites.Sites)), new UTF8Encoding(false)); Kit.Info(this, "صُدّرت القائمة."); }
            catch (Exception ex) { ErrorDialog.Show(this, "تعذّر حفظ الملف.", ErrorCodes.ImportFormat, "export", Log.DescribeException(ex), null); }
        }

        void Import()
        {
            string path = Kit.OpenFile(this, "قائمة مواقع (*.json;*.txt)|*.json;*.txt");
            if (path == null) return;
            try
            {
                string text = File.ReadAllText(path, Encoding.UTF8);
                var incoming = new List<SiteEntry>();
                if (text.TrimStart().StartsWith("["))
                    incoming = Json.Deserialize<List<SiteEntry>>(text) ?? new List<SiteEntry>();
                else
                {
                    var doms = text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith("#")).ToList();
                    incoming.Add(new SiteEntry { Id = "import-" + CryptoUtil.RandomHex(6), Name = Path.GetFileNameWithoutExtension(path), Domains = doms, Enabled = true });
                }
                int added = 0, bad = 0;
                foreach (var s in incoming)
                {
                    var good = new List<string>();
                    foreach (var d in s.Domains ?? new List<string>()) { string err; var n = DomainNormalizer.Normalize(d, out err); if (n != null) good.Add(n); else bad++; }
                    if (good.Count == 0) continue;
                    var existing = _ctx.Working.Websites.Sites.FirstOrDefault(x => x.Id == s.Id);
                    if (existing != null) { foreach (var g in good) if (!existing.Domains.Contains(g)) existing.Domains.Add(g); }
                    else _ctx.Working.Websites.Sites.Add(new SiteEntry { Id = string.IsNullOrEmpty(s.Id) ? "import-" + CryptoUtil.RandomHex(6) : s.Id, Name = s.Name ?? "مستورد", Domains = good, Enabled = s.Enabled, Note = s.Note });
                    added++;
                }
                _ctx.MarkDirty();
                Refill();
                Kit.Info(this, "استُورد " + added + " موقع." + (bad > 0 ? " تُجوهل " + bad + " نطاقًا غير صالح." : ""));
            }
            catch (Exception ex) { ErrorDialog.Show(this, ArabicMessages.For(ErrorCodes.ImportFormat), ErrorCodes.ImportFormat, "import", Log.DescribeException(ex), null); }
        }
    }

    // =====================================================================
    //  KEYWORDS
    // =====================================================================
    public class KeywordsPanel : UserControl, IAdminPanel
    {
        AdminContext _ctx;
        readonly ToggleSwitch _enabled;
        readonly CheckBox _safe, _addr;
        readonly ComboBox _yt, _filter;
        readonly FlowLayoutPanel _cats;
        readonly DataGridView _grid;
        bool _binding;

        public string TitleAr { get { return "الكلمات"; } }
        public Control View { get { return this; } }

        public KeywordsPanel()
        {
            var top = Kit.Stack();
            _enabled = Kit.Toggle("حظر الكلمات مفعّل", "حظر الكلمات متوقف");
            _enabled.CheckedChanged += (s, e) => { if (_binding) return; _ctx.Working.Keywords.Enabled = _enabled.Checked; _ctx.MarkDirty(); };
            top.Controls.Add(_enabled);
            top.Controls.Add(Kit.Scope(false));
            top.Controls.Add(Kit.Note("كيف يعمل: تقرأ واجهة حارس الأمن (الظاهرة في شريط المهام) عنوان نافذة المتصفح وشريط العنوان فقط. إذا احتوى بحثٌ أو رابطٌ أو عنوانُ صفحةٍ كلمةً مفعّلة تُغلق علامة التبويب وتظهر رسالة «تم الحظر بواسطة حارس الأمن». لا يقرأ البرنامج محتوى الصفحات ولا يعترض اتصالات HTTPS ولا يسجّل ضغطات المفاتيح.\n" +
                                       "حظر عبارة البحث (مثل البحث عن كلمة في Google) مضمون أكثر من حظر صفحة تحتوي الكلمة داخل نصها: الصفحة لا تُحظر إلا إذا ظهرت الكلمة في عنوانها أو رابطها. المطابقة تتجاهل حالة الأحرف والتشكيل والهمزات وترميز الروابط، وتطابق كلمات كاملة لتقليل الأخطاء (مثل عدم حظر Sussex بسبب كلمة sex)."));
            var opts = Kit.Row();
            _safe = new CheckBox { Text = "فرض البحث الآمن في Google وBing", AutoSize = true };
            _safe.CheckedChanged += (s, e) => { if (_binding) return; _ctx.Working.Keywords.ForceSafeSearch = _safe.Checked; _ctx.MarkDirty(); };
            _yt = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 210 };
            _yt.Items.AddRange(new object[] { "YouTube: بدون تقييد", "YouTube: وضع تقييد معتدل", "YouTube: وضع تقييد صارم" });
            _yt.SelectedIndexChanged += (s, e) => { if (_binding) return; _ctx.Working.Keywords.YouTubeRestrict = _yt.SelectedIndex; _ctx.MarkDirty(); };
            _addr = new CheckBox { Text = "قراءة شريط العنوان (أدق من عنوان النافذة)", AutoSize = true };
            _addr.CheckedChanged += (s, e) => { if (_binding) return; _ctx.Working.Keywords.ReadAddressBar = _addr.Checked; _ctx.MarkDirty(); };
            opts.Controls.AddRange(new Control[] { _safe, _yt, _addr });
            top.Controls.Add(opts);
            top.Controls.Add(Kit.Head("الفئات"));
            _cats = Kit.Row();
            top.Controls.Add(_cats);

            var row = Kit.Row();
            _filter = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 200 };
            _filter.SelectedIndexChanged += (s, e) => { if (!_binding) Refill(); };
            var add = Theme.Button("إضافة كلمة", false);
            var del = Theme.Button("حذف المحدد", false);
            var imp = Theme.Button("استيراد…", false);
            var exp = Theme.Button("تصدير…", false);
            add.Click += (s, e) => Add();
            del.Click += (s, e) => Delete();
            imp.Click += (s, e) => Import();
            exp.Click += (s, e) => Export();
            row.Controls.Add(new Label { Text = "عرض:", AutoSize = true, Padding = new Padding(0, 6, 0, 0) });
            row.Controls.AddRange(new Control[] { _filter, add, del, imp, exp });
            top.Controls.Add(row);

            _grid = Kit.Grid();
            _grid.Columns.Add(Kit.CheckColumn("مفعّلة", 8));
            _grid.Columns.Add(Kit.TextColumn("الكلمة / العبارة", 30, true));
            _grid.Columns.Add(Kit.TextColumn("الفئة", 16, true));
            _grid.Columns.Add(Kit.TextColumn("المطابقة", 16, true));
            _grid.Columns.Add(Kit.TextColumn("ملاحظة", 30, true));
            _grid.CellValueChanged += (s, e) =>
            {
                if (_binding || e.RowIndex < 0 || e.ColumnIndex != 0) return;
                var k = (KeywordEntry)_grid.Rows[e.RowIndex].Tag;
                k.Enabled = (bool)(_grid.Rows[e.RowIndex].Cells[0].Value ?? false);
                _ctx.MarkDirty();
            };
            Controls.Add(_grid);
            Controls.Add(top);
        }

        public void Bind(AdminContext ctx)
        {
            _ctx = ctx;
            _binding = true;
            var k = ctx.Working.Keywords;
            _enabled.Checked = k.Enabled;
            _safe.Checked = k.ForceSafeSearch;
            _yt.SelectedIndex = Math.Max(0, Math.Min(2, k.YouTubeRestrict));
            _addr.Checked = k.ReadAddressBar;
            _cats.Controls.Clear();
            foreach (var c in k.Categories)
            {
                var cat = c;
                var cb = new CheckBox { Text = cat.Name, Checked = cat.Enabled, AutoSize = true, Margin = new Padding(3, 3, 14, 3) };
                cb.CheckedChanged += (s, e) => { if (_binding) return; cat.Enabled = cb.Checked; _ctx.MarkDirty(); };
                _cats.Controls.Add(cb);
            }
            _filter.Items.Clear();
            _filter.Items.Add("كل الفئات");
            foreach (var c in k.Categories) _filter.Items.Add(c.Name);
            _filter.SelectedIndex = 0;
            _binding = false;
            Refill();
        }

        string CatName(string id) { var c = _ctx.Working.Keywords.Categories.FirstOrDefault(x => x.Id == id); return c == null ? id : c.Name; }

        void Refill()
        {
            _binding = true;
            _grid.Rows.Clear();
            string catFilter = _filter.SelectedIndex <= 0 ? null : _ctx.Working.Keywords.Categories[_filter.SelectedIndex - 1].Id;
            foreach (var w in _ctx.Working.Keywords.Words.Where(x => catFilter == null || x.CategoryId == catFilter))
            {
                int i = _grid.Rows.Add(w.Enabled, w.Text, CatName(w.CategoryId), w.Mode == MatchModes.Prefix ? "بداية الكلمة" : "كلمة كاملة", w.Note);
                _grid.Rows[i].Tag = w;
                if (!w.Enabled) _grid.Rows[i].DefaultCellStyle.ForeColor = Theme.Muted;
            }
            _binding = false;
        }

        void Add()
        {
            if (_ctx.Working.Keywords.Categories.Count == 0) return;
            using (var f = new Form())
            {
                Theme.Apply(f);
                f.Text = "إضافة كلمة أو عبارة";
                f.FormBorderStyle = FormBorderStyle.FixedDialog;
                f.ClientSize = new Size(500, 250);
                var t = new TextBox { Location = new Point(140, 20), Width = 330 };
                var cat = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Location = new Point(140, 62), Width = 330 };
                foreach (var c in _ctx.Working.Keywords.Categories) cat.Items.Add(c.Name);
                cat.SelectedIndex = Math.Max(0, _filter.SelectedIndex - 1);
                var mode = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Location = new Point(140, 104), Width = 330 };
                mode.Items.AddRange(new object[] { "كلمة كاملة (موصى به)", "بداية الكلمة (يشمل الكلمات المشتقة)" });
                mode.SelectedIndex = 0;
                var note = new Label { Text = "تجنب الكلمات العامة (مثل «فيديو» أو «chat») لأنها تحظر صفحات سليمة.", Location = new Point(20, 146), Size = new Size(460, 40), ForeColor = Theme.Muted };
                var ok = Theme.Button("إضافة", true); ok.Location = new Point(20, 196); ok.DialogResult = DialogResult.OK;
                var cancel = Theme.Button("إلغاء", false); cancel.Location = new Point(120, 196); cancel.DialogResult = DialogResult.Cancel;
                f.Controls.AddRange(new Control[] { new Label { Text = "الكلمة:", Location = new Point(20, 24), AutoSize = true }, t, new Label { Text = "الفئة:", Location = new Point(20, 66), AutoSize = true }, cat, new Label { Text = "المطابقة:", Location = new Point(20, 108), AutoSize = true }, mode, note, ok, cancel });
                f.AcceptButton = ok; f.CancelButton = cancel;
                if (f.ShowDialog(this) != DialogResult.OK) return;
                string text = (t.Text ?? "").Trim();
                var norm = TextNormalizer.NormalizeAndTokenize(text);
                if (norm.Count == 0 || string.Join("", norm).Length < 3) { Kit.Warn(this, "الكلمة قصيرة جدًا (3 أحرف على الأقل)."); return; }
                if (SettingsValidator.IsGeneralWord(text) && !Kit.Ask(this, "«" + text + "» كلمة عامة وقد تحظر صفحات سليمة كثيرة. إضافتها مع ذلك؟")) return;
                if (_ctx.Working.Keywords.Words.Any(w => string.Join(" ", TextNormalizer.NormalizeAndTokenize(w.Text)) == string.Join(" ", norm))) { Kit.Info(this, "الكلمة موجودة بالفعل."); return; }
                _ctx.Working.Keywords.Words.Add(new KeywordEntry { Id = "kw-" + CryptoUtil.RandomHex(6), Text = text, CategoryId = _ctx.Working.Keywords.Categories[cat.SelectedIndex].Id, Mode = mode.SelectedIndex == 1 ? MatchModes.Prefix : MatchModes.Word, Enabled = true });
                _ctx.MarkDirty();
                Refill();
            }
        }

        void Delete()
        {
            var sel = _grid.SelectedRows.Cast<DataGridViewRow>().Select(r => (KeywordEntry)r.Tag).ToList();
            if (sel.Count == 0 || !Kit.Ask(this, "حذف " + sel.Count + " عنصرًا؟")) return;
            foreach (var w in sel) _ctx.Working.Keywords.Words.Remove(w);
            _ctx.MarkDirty();
            Refill();
        }

        void Export()
        {
            string path = Kit.SaveFile(this, "SecurityGuard-keywords.txt", "نص (*.txt)|*.txt|JSON (*.json)|*.json");
            if (path == null) return;
            try
            {
                if (path.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) File.WriteAllText(path, Json.Pretty(Json.Serialize(_ctx.Working.Keywords.Words)), new UTF8Encoding(false));
                else File.WriteAllLines(path, new[] { "# category<TAB>word<TAB>mode(word|prefix)<TAB>enabled(1|0)" }.Concat(_ctx.Working.Keywords.Words.Select(w => w.CategoryId + "\t" + w.Text + "\t" + w.Mode + "\t" + (w.Enabled ? "1" : "0"))), new UTF8Encoding(false));
                Kit.Info(this, "صُدّرت القائمة.");
            }
            catch (Exception ex) { ErrorDialog.Show(this, "تعذّر حفظ الملف.", ErrorCodes.ImportFormat, "export", Log.DescribeException(ex), null); }
        }

        void Import()
        {
            string path = Kit.OpenFile(this, "قائمة كلمات (*.txt;*.json)|*.txt;*.json");
            if (path == null) return;
            try
            {
                var k = _ctx.Working.Keywords;
                var incoming = new List<KeywordEntry>();
                string text = File.ReadAllText(path, Encoding.UTF8);
                if (text.TrimStart().StartsWith("[")) incoming = Json.Deserialize<List<KeywordEntry>>(text) ?? new List<KeywordEntry>();
                else
                {
                    string defCat = k.Categories.Count > 0 ? k.Categories[Math.Max(0, _filter.SelectedIndex - 1)].Id : null;
                    foreach (var line in text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        if (line.TrimStart().StartsWith("#")) continue;
                        var p = line.Split('\t');
                        if (p.Length >= 2) incoming.Add(new KeywordEntry { CategoryId = p[0].Trim(), Text = p[1].Trim(), Mode = p.Length > 2 && p[2].Trim() == MatchModes.Prefix ? MatchModes.Prefix : MatchModes.Word, Enabled = p.Length <= 3 || p[3].Trim() != "0" });
                        else incoming.Add(new KeywordEntry { CategoryId = defCat, Text = line.Trim(), Mode = MatchModes.Word, Enabled = true });
                    }
                }
                int added = 0, skipped = 0;
                foreach (var w in incoming)
                {
                    if (string.IsNullOrWhiteSpace(w.Text) || !k.Categories.Any(c => c.Id == w.CategoryId)) { skipped++; continue; }
                    string norm = string.Join(" ", TextNormalizer.NormalizeAndTokenize(w.Text));
                    if (norm.Replace(" ", "").Length < 3 || k.Words.Any(x => string.Join(" ", TextNormalizer.NormalizeAndTokenize(x.Text)) == norm)) { skipped++; continue; }
                    w.Id = "kw-" + CryptoUtil.RandomHex(6);
                    w.BuiltIn = false;
                    if (w.Mode != MatchModes.Prefix) w.Mode = MatchModes.Word;
                    k.Words.Add(w);
                    added++;
                }
                _ctx.MarkDirty();
                Refill();
                Kit.Info(this, "استُوردت " + added + " كلمة." + (skipped > 0 ? " تُجوهل " + skipped + " (مكرر أو قصير أو فئة غير معروفة)." : "") + " راجع القائمة قبل الحفظ.");
            }
            catch (Exception ex) { ErrorDialog.Show(this, ArabicMessages.For(ErrorCodes.ImportFormat), ErrorCodes.ImportFormat, "import", Log.DescribeException(ex), null); }
        }
    }
}

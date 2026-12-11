using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;
using SecurityGuard.Common;

namespace SecurityGuard.UI
{
    /// <summary>Shared state for the admin panels.</summary>
    public class AdminContext
    {
        public IGuardBackend Backend;
        public Form Owner;
        public GuardSettings Working;
        public StatusInfo Status;
        public Action MarkDirty;
        public Action ReloadAll;
        public Func<bool> IsDirty;

        /// <summary>Runs a backend call off the UI thread; errors become a copyable Arabic error dialog.</summary>
        public void Run<T>(Func<T> work, Action<T> done)
        {
            Background.Run(Owner, work, done, ex => ErrorDialog.ShowException(Owner, ex, Logs));
        }

        public Func<List<LogEntry>> Logs
        {
            get
            {
                var b = Backend;
                if (b.IsRemote) return () => b.CallOrThrow<List<LogEntry>>(Ops.GetLogs, new LogsBody { Max = 400, MinLevel = "INFO" });
                return UiApp.ServiceLogs(() => b.Token);
            }
        }
    }

    public interface IAdminPanel
    {
        string TitleAr { get; }
        Control View { get; }
        void Bind(AdminContext ctx);
    }

    /// <summary>
    /// The admin window used by both SecurityGuard.exe (this device, named pipe) and SecurityGuard-Parent.exe (paired device, TLS).
    /// Edits a working copy; «حفظ وتطبيق» validates, previews the impact, saves, and shows only what the device confirmed.
    /// </summary>
    public class AdminForm : Form
    {
        readonly AdminContext _ctx = new AdminContext();
        readonly TabControl _tabs;
        readonly Banner _banner;
        readonly Label _target, _dirtyLabel;
        readonly Button _save, _discard;
        readonly List<IAdminPanel> _panels = new List<IAdminPanel>();
        bool _dirty;
        readonly Action<TxResult> _onConfirmed;

        public AdminForm(IGuardBackend backend, Action<TxResult> onConfirmed)
        {
            _onConfirmed = onConfirmed;
            Theme.Apply(this);
            Text = "لوحة إدارة حارس الأمن — " + backend.TargetNameAr;
            ClientSize = new Size(1040, 720);
            MinimumSize = new Size(860, 600);
            _ctx.Backend = backend;
            _ctx.Owner = this;
            _ctx.MarkDirty = () => SetDirty(true);
            _ctx.IsDirty = () => _dirty;
            _ctx.ReloadAll = () => LoadAll(null);

            _banner = new Banner { Height = 52 };
            var header = new Panel { Dock = DockStyle.Top, Height = 34, Padding = new Padding(12, 6, 12, 0) };
            _target = new Label { Dock = DockStyle.Fill, Font = Theme.Bold, ForeColor = Theme.PrimaryDark, Text = (backend.IsRemote ? "إدارة عن بُعد: " : "الجهاز: ") + backend.TargetNameAr };
            header.Controls.Add(_target);

            _tabs = new TabControl { Dock = DockStyle.Fill, RightToLeftLayout = true, Padding = new Point(14, 6) };
            AddPanel(new StatusPanel());
            AddPanel(new AppsPanel());
            AddPanel(new SitesPanel());
            AddPanel(new KeywordsPanel());
            AddPanel(new InstallPanel());
            AddPanel(new DevicesPanel());
            AddPanel(new SecurityPanel());

            var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 52, Padding = new Padding(10, 8, 10, 6), FlowDirection = FlowDirection.LeftToRight, BackColor = Theme.Surface };
            _save = Theme.Button("حفظ وتطبيق", true);
            _discard = Theme.Button("تجاهل التغييرات", false);
            var refresh = Theme.Button("تحديث", false);
            var logs = Theme.Button("سجل الأخطاء", false);
            _dirtyLabel = new Label { AutoSize = true, ForeColor = Theme.Warn, Font = Theme.Bold, Padding = new Padding(10, 8, 10, 0) };
            _save.Click += (s, e) => Save();
            _discard.Click += (s, e) => { if (Confirm("تجاهل كل التغييرات غير المحفوظة؟")) LoadAll(null); };
            refresh.Click += (s, e) => { if (!_dirty || Confirm("توجد تغييرات غير محفوظة ستضيع. متابعة؟")) LoadAll(null); };
            logs.Click += (s, e) => LogViewer.Show(this, _ctx.Logs);
            bar.Controls.AddRange(new Control[] { _save, _discard, refresh, logs, _dirtyLabel });

            Controls.Add(_tabs);
            Controls.Add(header);
            Controls.Add(_banner);
            Controls.Add(bar);
            SetDirty(false);
            FormClosing += (s, e) =>
            {
                if (_dirty && e.CloseReason == CloseReason.UserClosing && !Confirm("توجد تغييرات غير محفوظة. إغلاق النافذة سيتجاهلها (الحماية الحالية تبقى كما هي). متابعة؟")) e.Cancel = true;
            };
            Shown += (s, e) => LoadAll(null);
        }

        void AddPanel(IAdminPanel p)
        {
            var page = new TabPage(p.TitleAr) { Padding = new Padding(8), BackColor = Color.White };
            p.View.Dock = DockStyle.Fill;
            page.Controls.Add(p.View);
            _tabs.TabPages.Add(page);
            _panels.Add(p);
        }

        void SetDirty(bool d)
        {
            _dirty = d;
            _save.Enabled = d;
            _discard.Enabled = d;
            _dirtyLabel.Text = d ? "● توجد تغييرات غير محفوظة — لن تُطبَّق قبل «حفظ وتطبيق»" : "";
        }

        bool Confirm(string text)
        {
            return MessageBox.Show(this, text, "حارس الأمن", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2, MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign) == DialogResult.Yes;
        }

        void LoadAll(Action after)
        {
            UseWaitCursor = true;
            _ctx.Run(() =>
            {
                var st = _ctx.Backend.CallOrThrow<StatusInfo>(Ops.GetStatus, null);
                var s = _ctx.Backend.CallOrThrow<GuardSettings>(Ops.GetSettings, null);
                return Tuple.Create(st, s);
            }, t =>
            {
                UseWaitCursor = false;
                _ctx.Status = t.Item1;
                _ctx.Working = t.Item2.Normalize();
                foreach (var p in _panels) { try { p.Bind(_ctx); } catch (Exception ex) { Log.Warn("AdminForm", "bind", "تعذّر عرض قسم " + p.TitleAr, ex); } }
                SetDirty(false);
                ShowStatusBanner();
                if (after != null) after();
            });
        }

        void ShowStatusBanner()
        {
            var st = _ctx.Status;
            if (st == null) return;
            if (st.RescueActive) _banner.Set("وضع الإنقاذ: كل القيود متوقفة. من تبويب «الحالة» اختر «إعادة تفعيل الحماية».", Theme.Danger, Theme.DangerBack);
            else if (st.SafeMode) _banner.Set("الوضع الآمن: " + st.SafeModeReasonAr, Theme.Danger, Theme.DangerBack);
            else if (!st.ProtectionEnabled) _banner.Set(st.PausedUntilUtc != null ? "الحماية موقوفة مؤقتًا حتى " + Fmt.Local(st.PausedUntilUtc) : "الحماية متوقفة (المفتاح الرئيسي مطفأ).", Theme.Warn, Theme.WarnBack);
            else if (!st.LastApplySuccess) _banner.Set("آخر حفظ لم ينجح: " + st.LastApplyMessageAr, Theme.Danger, Theme.DangerBack);
            else if (!st.AppsEnabled && !st.WebsitesEnabled && !st.KeywordsEnabled && !st.InstallBlocked && !st.ExtensionsBlocked)
                _banner.Set("البرنامج يعمل لكنه لا يحظر شيئًا بعد: كل الميزات متوقفة. شغّل المفتاح في أعلى تبويب «التطبيقات» أو «المواقع» أو «الكلمات» أو «التثبيت»، ثم «حفظ وتطبيق».", Theme.Warn, Theme.WarnBack);
            else if (st.ProtectedUserNames == null || st.ProtectedUserNames.Count == 0)
                _banner.Set("لم يُحدَّد أي مستخدم محمي: حظر التطبيقات والمواقع في Chrome/Edge/Brave لا يعمل. حدّد حساب الطفل في تبويب «الحالة» ثم «حفظ وتطبيق».", Theme.Warn, Theme.WarnBack);
            else _banner.Set("الحماية تعمل — المراجعة " + st.Revision + (st.LastApplyUtc != null ? " — آخر تحقق: " + Fmt.Local(st.LastApplyUtc) : "") + (_ctx.Backend.IsRemote ? " (حالة مؤكدة من الجهاز)" : ""), Theme.Ok, Theme.OkBack);
        }

        void Save()
        {
            var w = _ctx.Working;
            if (w.Apps.Rules.Count > 0 && !w.Apps.Enabled &&
                Confirm("حددت " + w.Apps.Rules.Count + " تطبيقًا للحظر، لكن مفتاح «حظر التطبيقات» متوقف، فلن يُحظر أي منها.\n\nهل تريد تشغيل حظر التطبيقات ثم الحفظ؟\n(«لا» يحفظ الإعدادات كما هي.)"))
            {
                w.Apps.Enabled = true;
                foreach (var p in _panels) if (p is AppsPanel) p.Bind(_ctx);
            }
            var working = Json.Clone(_ctx.Working);
            _save.Enabled = false;
            _ctx.Run(() => _ctx.Backend.CallOrThrow<ImpactReport>(Ops.PreviewImpact, working), impact =>
            {
                _save.Enabled = _dirty;
                if (impact.HasErrors)
                {
                    IssuesDialog.Show(this, "لا يمكن الحفظ — يرجى تصحيح ما يلي (لم يُطبَّق أي شيء):", impact.Issues.Where(i => i.Severity == "error").ToList(), false);
                    return;
                }
                var warnings = impact.Issues.Where(i => i.Severity == "warning").ToList();
                if ((impact.HasDangerousChanges || warnings.Count > 0) && !ImpactDialog.Confirm(this, impact, warnings)) return;
                DoSave(working, true);
            });
        }

        void DoSave(GuardSettings working, bool ack)
        {
            _save.Enabled = false;
            _banner.Set("جارٍ الحفظ والتطبيق والتحقق على " + _ctx.Backend.TargetNameAr + "...", Theme.PrimaryDark, Theme.Surface);
            _ctx.Run(() => _ctx.Backend.Call(Ops.SaveSettings, new SaveBody { Settings = working, ExpectedRevision = working.Revision, AcknowledgeWarnings = ack }), r =>
            {
                TxResult tx = null;
                try { tx = r.Body == null ? null : r.BodyAs<TxResult>(); } catch { }
                if (r.Ok && tx != null && tx.Success)
                {
                    if (_onConfirmed != null) _onConfirmed(tx);
                    LoadAll(() =>
                    {
                        string extra = tx.Features.Any(f => f.State == "pending-logon") ? " بعض الإعدادات بانتظار تسجيل دخول المستخدم المحمي." : "";
                        _banner.Set("✓ " + tx.MessageAr + " (المراجعة " + tx.ConfirmedRevision + " — أكّدها الجهاز)" + extra, Theme.Ok, Theme.OkBack);
                        if (tx.Warnings.Count > 0) IssuesDialog.ShowText(this, "تم الحفظ مع ملاحظات:", tx.Warnings);
                    });
                    return;
                }
                _save.Enabled = _dirty;
                string code = r.Code ?? (tx == null ? ErrorCodes.Internal : tx.Code);
                string msg = r.MessageAr ?? (tx == null ? ArabicMessages.For(code) : tx.MessageAr);
                if (code == ErrorCodes.Validation && tx != null && tx.Issues.Count > 0) { IssuesDialog.Show(this, msg, tx.Issues, false); return; }
                if (code == ErrorCodes.NeedsConfirmation && tx != null)
                {
                    if (IssuesDialog.Show(this, msg, tx.Issues, true)) DoSave(working, true);
                    return;
                }
                if (code == ErrorCodes.RevisionConflict)
                {
                    _banner.Set(msg, Theme.Warn, Theme.WarnBack);
                    MessageBox.Show(this, msg, "حارس الأمن", MessageBoxButtons.OK, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button1, MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign);
                    return;
                }
                string state = tx != null && tx.SafeMode ? " دخل الجهاز الوضع الآمن (أُزيلت قيود البرنامج حتى لا يبقى مقيّدًا بالخطأ)." :
                               tx != null && tx.RolledBack ? " أُعيدت الإعدادات السابقة السليمة وتم التحقق منها." : "";
                _banner.Set("✗ " + msg + state, Theme.Danger, Theme.DangerBack);
                ErrorDialog.Show(this, msg + state, code, r.Stage ?? (tx == null ? null : tx.Stage), tx == null ? null : tx.TechnicalDetails, _ctx.Logs);
                LoadAll(null);
            });
        }
    }

    public static class Fmt
    {
        public static string Local(string isoUtc)
        {
            DateTime d;
            if (string.IsNullOrEmpty(isoUtc) || !DateTime.TryParse(isoUtc, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out d)) return isoUtc;
            return d.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
        }

        public static string StateAr(string state)
        {
            switch (state)
            {
                case "applied": return "مطبّق ومؤكد";
                case "off": return "متوقف";
                case "pending-logon": return "بانتظار دخول المستخدم";
                case "conflict": return "تعارض مع سياسة أخرى";
                case "failed": return "فشل";
                default: return state;
            }
        }

        public static string ScopeAr(string scope) { return scope == "machine" ? "كل مستخدمي الجهاز" : "المستخدم المحمي فقط"; }
    }

    /// <summary>Lists validation issues; optionally asks to continue (warnings).</summary>
    public static class IssuesDialog
    {
        public static bool Show(IWin32Window owner, string title, List<ValidationIssue> issues, bool askContinue)
        {
            var lines = (issues ?? new List<ValidationIssue>()).Select(i => (i.Severity == "error" ? "✗ " : "⚠ ") + i.MessageAr + (string.IsNullOrEmpty(i.ItemId) ? "" : "  [" + i.ItemId + "]")).ToList();
            return ShowLines(owner, title, lines, askContinue);
        }

        public static void ShowText(IWin32Window owner, string title, List<string> lines) { ShowLines(owner, title, lines, false); }

        static bool ShowLines(IWin32Window owner, string title, List<string> lines, bool ask)
        {
            using (var f = new Form())
            {
                Theme.Apply(f);
                f.Text = "حارس الأمن";
                f.ClientSize = new Size(640, 420);
                var lbl = new Label { Text = title, Dock = DockStyle.Top, Height = 46, Font = Theme.Bold, Padding = new Padding(10, 10, 10, 0) };
                var box = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill, Text = string.Join("\r\n", lines), BackColor = Theme.Surface };
                var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 46, Padding = new Padding(8), FlowDirection = FlowDirection.LeftToRight };
                var ok = Theme.Button(ask ? "متابعة الحفظ" : "حسنًا", true);
                ok.DialogResult = DialogResult.OK;
                bar.Controls.Add(ok);
                if (ask) { var no = Theme.Button("رجوع للتعديل", false); no.DialogResult = DialogResult.Cancel; bar.Controls.Add(no); f.CancelButton = no; }
                var copy = Theme.Button("نسخ التفاصيل", false);
                copy.Click += (s, e) => Clip.Set(title + "\r\n" + box.Text);
                bar.Controls.Add(copy);
                f.Controls.Add(box); f.Controls.Add(lbl); f.Controls.Add(bar);
                f.AcceptButton = ok;
                return f.ShowDialog(owner) == DialogResult.OK && ask;
            }
        }
    }

    /// <summary>Shows what a save will do before it happens (machine-wide changes, apps that will be closed, warnings).</summary>
    public static class ImpactDialog
    {
        public static bool Confirm(IWin32Window owner, ImpactReport r, List<ValidationIssue> warnings)
        {
            var lines = new List<string>();
            if (warnings.Count > 0) { lines.Add("تحذيرات تحتاج مراجعتك:"); lines.AddRange(warnings.Select(w => "  ⚠ " + w.MessageAr)); lines.Add(""); }
            if (r.RunningProcessesToClose.Count > 0) { lines.Add("برامج مفتوحة الآن وستُغلق فورًا:"); lines.AddRange(r.RunningProcessesToClose.Select(x => "  • " + x)); lines.Add(""); }
            if (r.AppsToBlock.Count > 0) { lines.Add("التطبيقات المحظورة (" + r.AppsToBlock.Count + "):"); lines.AddRange(r.AppsToBlock.Take(40).Select(x => "  • " + x)); if (r.AppsToBlock.Count > 40) lines.Add("  …"); lines.Add(""); }
            if (r.MachineWideChanges.Count > 0) { lines.Add("تغييرات على مستوى الجهاز كله (كل المستخدمين):"); lines.AddRange(r.MachineWideChanges.Select(x => "  • " + x)); lines.Add(""); }
            if (r.UserScopedChanges.Count > 0) { lines.Add("تغييرات للمستخدمين المحميين فقط:"); lines.AddRange(r.UserScopedChanges.Select(x => "  • " + x)); lines.Add(""); }
            lines.Add("لن يُحظر أبدًا:");
            lines.AddRange(r.ProtectedExclusions.Select(x => "  ✓ " + x));
            using (var f = new Form())
            {
                Theme.Apply(f);
                f.Text = "مراجعة أثر التغييرات قبل التطبيق";
                f.ClientSize = new Size(700, 520);
                var lbl = new Label { Text = "راجع ما سيحدث عند الحفظ. لن يُطبَّق شيء قبل أن تؤكد.", Dock = DockStyle.Top, Height = 40, Font = Theme.Bold, Padding = new Padding(10, 10, 10, 0) };
                var box = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill, Text = string.Join("\r\n", lines), BackColor = Theme.Surface };
                var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 46, Padding = new Padding(8), FlowDirection = FlowDirection.LeftToRight };
                var ok = Theme.Button("تأكيد الحفظ والتطبيق", true); ok.DialogResult = DialogResult.OK;
                var no = Theme.Button("رجوع للتعديل", false); no.DialogResult = DialogResult.Cancel;
                bar.Controls.Add(ok); bar.Controls.Add(no);
                f.CancelButton = no;
                f.Controls.Add(box); f.Controls.Add(lbl); f.Controls.Add(bar);
                return f.ShowDialog(owner) == DialogResult.OK;
            }
        }
    }
}

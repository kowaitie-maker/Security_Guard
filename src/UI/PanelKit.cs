using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;
using SecurityGuard.Common;

namespace SecurityGuard.UI
{
    /// <summary>Layout helpers for the admin panels (RTL, auto-sized stacks, notes, grids).</summary>
    public static class Kit
    {
        public static FlowLayoutPanel Stack()
        {
            return new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, FlowDirection = FlowDirection.TopDown, WrapContents = false, Padding = new Padding(4) };
        }

        public static FlowLayoutPanel Row()
        {
            return new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, FlowDirection = FlowDirection.LeftToRight, WrapContents = true, Margin = new Padding(0, 2, 0, 2) };
        }

        public static Label Head(string text)
        {
            return new Label { Text = text, AutoSize = true, Font = Theme.Bold, ForeColor = Theme.PrimaryDark, Margin = new Padding(3, 10, 3, 2) };
        }

        public static Label Note(string text)
        {
            return new Label { Text = text, AutoSize = true, MaximumSize = new Size(960, 0), ForeColor = Theme.Muted, Font = Theme.Small, Margin = new Padding(3, 1, 3, 6) };
        }

        public static Label Scope(bool machine)
        {
            return new Label
            {
                Text = machine ? "⚠ على مستوى الجهاز: يطبَّق على كل مستخدمي هذا الكمبيوتر" : "👤 للمستخدمين المحميين فقط",
                AutoSize = true, Font = Theme.Small, ForeColor = machine ? Theme.Warn : Theme.Ok,
                BackColor = machine ? Theme.WarnBack : Theme.OkBack, Padding = new Padding(6, 2, 6, 2), Margin = new Padding(3, 2, 3, 4)
            };
        }

        public static ToggleSwitch Toggle(string onText, string offText)
        {
            return new ToggleSwitch { OnText = onText, OffText = offText, Size = new Size(520, 30), Margin = new Padding(3, 4, 3, 4) };
        }

        public static DataGridView Grid()
        {
            var g = new DataGridView
            {
                Dock = DockStyle.Fill, AllowUserToAddRows = false, AllowUserToDeleteRows = false, AllowUserToResizeRows = false,
                RowHeadersVisible = false, SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = true,
                BackgroundColor = Color.White, BorderStyle = BorderStyle.FixedSingle, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
                EditMode = DataGridViewEditMode.EditOnEnter, ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize
            };
            g.RowTemplate.Height = 30;
            g.DefaultCellStyle.SelectionBackColor = Color.FromArgb(214, 232, 245);
            g.DefaultCellStyle.SelectionForeColor = Color.Black;
            g.ColumnHeadersDefaultCellStyle.Font = Theme.Bold;
            g.EnableHeadersVisualStyles = false;
            g.ColumnHeadersDefaultCellStyle.BackColor = Theme.Surface;
            // commit checkbox edits immediately so "changed" is raised at once
            g.CurrentCellDirtyStateChanged += (s, e) => { if (g.IsCurrentCellDirty && g.CurrentCell is DataGridViewCheckBoxCell) g.CommitEdit(DataGridViewDataErrorContexts.Commit); };
            g.DataError += (s, e) => { e.ThrowException = false; };
            return g;
        }

        public static DataGridViewCheckBoxColumn CheckColumn(string header, int weight)
        {
            return new DataGridViewCheckBoxColumn { HeaderText = header, FillWeight = weight, MinimumWidth = 50 };
        }

        public static DataGridViewTextBoxColumn TextColumn(string header, int weight, bool readOnly)
        {
            return new DataGridViewTextBoxColumn { HeaderText = header, FillWeight = weight, ReadOnly = readOnly };
        }

        public static bool Ask(IWin32Window owner, string text)
        {
            return MessageBox.Show(owner, text, "حارس الأمن", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2, MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign) == DialogResult.Yes;
        }

        public static void Info(IWin32Window owner, string text)
        {
            MessageBox.Show(owner, text, "حارس الأمن", MessageBoxButtons.OK, MessageBoxIcon.Information, MessageBoxDefaultButton.Button1, MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign);
        }

        public static void Warn(IWin32Window owner, string text)
        {
            MessageBox.Show(owner, text, "حارس الأمن", MessageBoxButtons.OK, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button1, MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign);
        }

        /// <summary>Simple text input dialog (one or more lines).</summary>
        public static string Input(IWin32Window owner, string title, string prompt, string initial, bool multiline)
        {
            using (var f = new Form())
            {
                Theme.Apply(f);
                f.Text = title;
                f.FormBorderStyle = FormBorderStyle.FixedDialog;
                f.MaximizeBox = false; f.MinimizeBox = false;
                f.ClientSize = new Size(520, multiline ? 330 : 170);
                var lbl = new Label { Text = prompt, Location = new Point(14, 12), Size = new Size(490, 44) };
                var box = new TextBox { Text = initial ?? "", Location = new Point(14, 60), Size = new Size(490, multiline ? 200 : 28), Multiline = multiline, ScrollBars = multiline ? ScrollBars.Vertical : ScrollBars.None, AcceptsReturn = multiline };
                var ok = Theme.Button("موافق", true); ok.DialogResult = DialogResult.OK;
                var cancel = Theme.Button("إلغاء", false); cancel.DialogResult = DialogResult.Cancel;
                ok.Location = new Point(14, multiline ? 280 : 110); cancel.Location = new Point(120, multiline ? 280 : 110);
                f.Controls.AddRange(new Control[] { lbl, box, ok, cancel });
                f.AcceptButton = multiline ? null : ok; f.CancelButton = cancel;
                return f.ShowDialog(owner) == DialogResult.OK ? box.Text : null;
            }
        }

        public static string SaveFile(IWin32Window owner, string defaultName, string filter)
        {
            using (var d = new SaveFileDialog { FileName = defaultName, Filter = filter, RestoreDirectory = true })
                return d.ShowDialog(owner) == DialogResult.OK ? d.FileName : null;
        }

        public static string OpenFile(IWin32Window owner, string filter)
        {
            using (var d = new OpenFileDialog { Filter = filter, RestoreDirectory = true, CheckFileExists = true })
                return d.ShowDialog(owner) == DialogResult.OK ? d.FileName : null;
        }

        public static Image DecodePng(string b64)
        {
            if (string.IsNullOrEmpty(b64)) return null;
            try { using (var ms = new MemoryStream(Convert.FromBase64String(b64))) return new Bitmap(Image.FromStream(ms)); }
            catch { return null; }
        }
    }
}

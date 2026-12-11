using System;
using System.Windows.Forms;
using SecurityGuard.Common;
using SecurityGuard.UI;

namespace SecurityGuard.Parent
{
    /// <summary>SecurityGuard-Parent.exe — manage paired protected devices on the local network. Runs without admin rights.</summary>
    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            UiApp.Init("parent", false);
            var store = new ParentStore();
            if (store.HasIdentity)
            {
                try { store.LoadIdentity(); }
                catch (Exception ex)
                {
                    Log.Error("Parent", "identity", ErrorCodes.Internal, "تعذّر قراءة هوية تطبيق ولي الأمر.", ex);
                    if (!Kit.Ask(null, "تعذّر قراءة هوية هذا التطبيق (قد تكون الملفات نُسخت من حساب Windows آخر؛ المفتاح محمي لحسابك فقط).\n" +
                                       "إنشاء هوية جديدة يتطلب إعادة ربط الأجهزة المحمية. إنشاء هوية جديدة الآن؟")) return 1;
                }
            }
            if (store.Identity == null)
            {
                string name = Kit.Input(null, "حارس الأمن — تطبيق ولي الأمر", "اسم يظهر على الأجهزة المحمية عند الربط (مثل: جوال/كمبيوتر الأب):", "ولي الأمر — " + Environment.MachineName, false);
                if (string.IsNullOrWhiteSpace(name)) return 1;
                try { store.CreateIdentity(name.Trim()); }
                catch (Exception ex) { ErrorDialog.ShowException(null, ex, null); return 1; }
            }
            Application.Run(new ParentMainForm(store));
            return 0;
        }
    }
}

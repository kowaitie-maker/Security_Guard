using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Automation;
using SecurityGuard.Common;

namespace SecurityGuard.App
{
    /// <summary>
    /// Keyword / website watcher for the signed-in protected user.
    /// It looks ONLY at the foreground browser window: its title and (optionally) the text of its address bar.
    /// It never reads page content, never hooks the keyboard, never stores what it saw.
    /// The keyword list arrives as salted hashes, so this process never holds the plain words.
    /// On a match it closes the tab (Ctrl+W, only if that window is still in front) and reports the category, not the text.
    /// </summary>
    public sealed class KeywordWatcher : IDisposable
    {
        public class Hit
        {
            public string Kind;          // keyword / website
            public string Browser;
            public string CategoryName;
            public string Domain;        // shown locally only, never sent to the log
        }

        static readonly Dictionary<string, string> BrowserNames = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "chrome", "Google Chrome" }, { "msedge", "Microsoft Edge" }, { "brave", "Brave" }, { "firefox", "Firefox" },
            { "opera", "Opera" }, { "opera_gx", "Opera GX" }, { "vivaldi", "Vivaldi" }, { "browser", "Yandex Browser" },
            { "iexplore", "Internet Explorer" }, { "chromium", "Chromium" }, { "waterfox", "Waterfox" }, { "librewolf", "LibreWolf" },
            { "floorp", "Floorp" }, { "thorium", "Thorium" }, { "arc", "Arc" }, { "duckduckgo", "DuckDuckGo" }, { "zen", "Zen Browser" }
        };

        /// <summary>Browsers whose website blocking is done by policy (the watcher then only handles keywords).</summary>
        static readonly HashSet<string> PolicyCovered = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "chrome", "msedge", "brave", "firefox" };

        readonly Action<Hit> _onHit;
        readonly object _sync = new object();
        KeywordWatchConfig _config;
        KeywordMatcher _matcher;
        Thread _thread;
        volatile bool _stop;

        IntPtr _lastHwnd;
        string _lastText;
        bool _lastWasHit;
        int _actionsForSameText;
        DateTime _lastActionUtc;
        DateTime _lastErrorLogUtc;
        readonly Dictionary<uint, string> _procNames = new Dictionary<uint, string>();

        IntPtr _uiaHwnd;
        AutomationElement _uiaEdit;
        DateTime _uiaSearchUtc;

        public KeywordWatcher(Action<Hit> onHit) { _onHit = onHit; }

        public bool Active
        {
            get
            {
                lock (_sync) return _config != null && ((_config.Enabled && _matcher != null && _matcher.Count > 0) || _config.BlockedDomains.Count > 0);
            }
        }

        public void Update(KeywordWatchConfig cfg)
        {
            lock (_sync)
            {
                _config = cfg;
                _matcher = cfg != null && cfg.Enabled ? new KeywordMatcher(cfg) : null;
                _lastText = null;
            }
        }

        public void Start()
        {
            if (_thread != null) return;
            _thread = new Thread(Loop) { IsBackground = true, Name = "SG keyword watcher", Priority = ThreadPriority.BelowNormal };
            _thread.SetApartmentState(ApartmentState.MTA);
            _thread.Start();
        }

        void Loop()
        {
            while (!_stop)
            {
                try { Tick(); }
                catch (Exception ex)
                {
                    _uiaEdit = null;
                    if ((DateTime.UtcNow - _lastErrorLogUtc).TotalMinutes > 10)
                    {
                        _lastErrorLogUtc = DateTime.UtcNow;
                        Log.Warn("KeywordWatcher", "tick", "تعذّر فحص نافذة المتصفح هذه المرة؛ سيُعاد المحاولة.", ex);
                    }
                }
                Thread.Sleep(800);
            }
        }

        void Tick()
        {
            KeywordWatchConfig cfg; KeywordMatcher matcher;
            lock (_sync) { cfg = _config; matcher = _matcher; }
            if (cfg == null) return;
            bool kwOn = cfg.Enabled && matcher != null && matcher.Count > 0;
            bool domOn = cfg.BlockedDomains.Count > 0;
            if (!kwOn && !domOn) return;

            IntPtr hwnd = GetForegroundWindow();
            if (hwnd == IntPtr.Zero) return;
            string proc = ProcessNameOf(hwnd);
            if (proc == null || !BrowserNames.ContainsKey(proc)) return;

            string title = WindowTitle(hwnd);
            bool needUrl = (kwOn && cfg.ReadAddressBar) || (domOn && !PolicyCovered.Contains(proc));
            string url = needUrl ? ReadAddressBar(hwnd, proc) : null;
            string combined = title + "\n" + url;

            bool same = hwnd == _lastHwnd && combined == _lastText;
            var now = DateTime.UtcNow;
            if (same && !_lastWasHit) return;
            if (same && _lastWasHit && ((now - _lastActionUtc).TotalSeconds < 3 || _actionsForSameText >= 3)) return;
            _lastHwnd = hwnd;
            _lastText = combined;

            Hit hit = null;
            if (kwOn)
            {
                var m = matcher.Match(title);
                if (m == null && !string.IsNullOrEmpty(url)) m = matcher.Match(DecodeUrl(url));
                if (m != null)
                {
                    string cat = null;
                    if (m.CategoryId != null) cfg.CategoryNames.TryGetValue(m.CategoryId, out cat);
                    hit = new Hit { Kind = "keyword", CategoryName = cat ?? "كلمات محظورة" };
                }
            }
            if (hit == null && domOn && !PolicyCovered.Contains(proc) && !string.IsNullOrEmpty(url))
            {
                string err;
                string host = DomainNormalizer.Normalize(url.Trim(), out err);
                if (host != null && cfg.BlockedDomains.Any(d => DomainNormalizer.HostMatches(host, d)))
                    hit = new Hit { Kind = "website", Domain = DomainNormalizer.ToUnicode(host) };
            }

            _lastWasHit = hit != null;
            if (hit == null) { _actionsForSameText = 0; return; }
            hit.Browser = BrowserNames[proc];
            _actionsForSameText = same ? _actionsForSameText + 1 : 1;
            _lastActionUtc = now;
            CloseTab(hwnd);
            try { _onHit(hit); } catch { }
        }

        static string DecodeUrl(string url)
        {
            string s = url.Replace('+', ' ');
            try { s = Uri.UnescapeDataString(s); } catch { }
            return s;
        }

        string ProcessNameOf(IntPtr hwnd)
        {
            uint pid;
            GetWindowThreadProcessId(hwnd, out pid);
            if (pid == 0) return null;
            string name;
            if (_procNames.TryGetValue(pid, out name)) return name;
            try { using (var p = Process.GetProcessById((int)pid)) name = p.ProcessName; }
            catch { name = null; }
            if (_procNames.Count > 300) _procNames.Clear();
            _procNames[pid] = name;
            return name;
        }

        static string WindowTitle(IntPtr hwnd)
        {
            int len = GetWindowTextLength(hwnd);
            if (len <= 0) return "";
            var sb = new StringBuilder(Math.Min(len, 2048) + 1);
            GetWindowText(hwnd, sb, sb.Capacity);
            return sb.ToString();
        }

        /// <summary>Text of the address bar through UI Automation (Chromium omnibox / Firefox urlbar). Cached per window.</summary>
        string ReadAddressBar(IntPtr hwnd, string proc)
        {
            try
            {
                if (_uiaHwnd != hwnd) { _uiaHwnd = hwnd; _uiaEdit = null; _uiaSearchUtc = DateTime.MinValue; }
                if (_uiaEdit == null)
                {
                    if ((DateTime.UtcNow - _uiaSearchUtc).TotalSeconds < 10) return null;
                    _uiaSearchUtc = DateTime.UtcNow;
                    var root = AutomationElement.FromHandle(hwnd);
                    if (root == null) return null;
                    Condition cond = proc.Equals("firefox", StringComparison.OrdinalIgnoreCase) || proc.Equals("waterfox", StringComparison.OrdinalIgnoreCase) || proc.Equals("librewolf", StringComparison.OrdinalIgnoreCase) || proc.Equals("floorp", StringComparison.OrdinalIgnoreCase) || proc.Equals("zen", StringComparison.OrdinalIgnoreCase)
                        ? (Condition)new PropertyCondition(AutomationElement.AutomationIdProperty, "urlbar-input")
                        : new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Edit);
                    _uiaEdit = root.FindFirst(TreeScope.Descendants, cond);
                    if (_uiaEdit == null) return null;
                }
                object pattern;
                if (_uiaEdit.TryGetCurrentPattern(ValuePattern.Pattern, out pattern))
                    return ((ValuePattern)pattern).Current.Value;
                return null;
            }
            catch (ElementNotAvailableException) { _uiaEdit = null; return null; }
        }

        /// <summary>Ctrl+W to the browser, but only if it is still the foreground window and no Shift/Alt is held (Ctrl+Shift+W would close the whole window).</summary>
        static void CloseTab(IntPtr hwnd)
        {
            if (GetForegroundWindow() != hwnd) return;
            if ((GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0 || (GetAsyncKeyState(VK_MENU) & 0x8000) != 0) return;
            var inputs = new[]
            {
                Key(VK_CONTROL, false), Key(VK_W, false), Key(VK_W, true), Key(VK_CONTROL, true)
            };
            SendInput((uint)inputs.Length, inputs, Marshal.SizeOf(typeof(INPUT)));
        }

        static INPUT Key(ushort vk, bool up)
        {
            return new INPUT { type = 1, u = new InputUnion { ki = new KEYBDINPUT { wVk = vk, dwFlags = up ? 2u : 0u } } };
        }

        public void Dispose() { _stop = true; }

        const ushort VK_CONTROL = 0x11, VK_W = 0x57;
        const int VK_SHIFT = 0x10, VK_MENU = 0x12;

        [StructLayout(LayoutKind.Sequential)]
        struct INPUT { public uint type; public InputUnion u; }

        [StructLayout(LayoutKind.Explicit)]
        struct InputUnion
        {
            [FieldOffset(0)] public MOUSEINPUT mi;
            [FieldOffset(0)] public KEYBDINPUT ki;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct MOUSEINPUT { public int dx, dy; public uint mouseData, dwFlags, time; public IntPtr dwExtraInfo; }

        [StructLayout(LayoutKind.Sequential)]
        struct KEYBDINPUT { public ushort wVk, wScan; public uint dwFlags, time; public IntPtr dwExtraInfo; }

        [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr hWnd, StringBuilder sb, int max);
        [DllImport("user32.dll")] static extern int GetWindowTextLength(IntPtr hWnd);
        [DllImport("user32.dll")] static extern short GetAsyncKeyState(int vKey);
        [DllImport("user32.dll", SetLastError = true)] static extern uint SendInput(uint n, INPUT[] inputs, int size);
    }
}

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace SecurityGuard.Service
{
    static class NativeMethods
    {
        public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        public const uint PROCESS_TERMINATE = 0x0001;
        public const uint TOKEN_QUERY = 0x0008;
        public const uint TOKEN_DUPLICATE = 0x0002;
        public const uint TOKEN_ASSIGN_PRIMARY = 0x0001;
        public const uint TOKEN_ALL_ACCESS = 0xF01FF;

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr h);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool QueryFullProcessImageName(IntPtr hProcess, int flags, StringBuilder name, ref int size);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        public static extern int GetPackageFamilyName(IntPtr hProcess, ref int length, StringBuilder name);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool ProcessIdToSessionId(int pid, out int sessionId);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetProcessTimes(IntPtr h, out long creation, out long exit, out long kernel, out long user);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool TerminateProcess(IntPtr h, uint exitCode);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool GetTokenInformation(IntPtr token, int infoClass, IntPtr info, int length, out int returnLength);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool ConvertSidToStringSid(IntPtr sid, out IntPtr stringSid);

        [DllImport("kernel32.dll")]
        public static extern IntPtr LocalFree(IntPtr p);

        [DllImport("kernel32.dll")]
        public static extern int WTSGetActiveConsoleSessionId();

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetNamedPipeClientSessionId(IntPtr pipe, out int sessionId);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetNamedPipeClientProcessId(IntPtr pipe, out int processId);

        // ---------------- WTS ----------------
        public enum WTS_CONNECTSTATE_CLASS { Active, Connected, ConnectQuery, Shadow, Disconnected, Idle, Listen, Reset, Down, Init }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct WTS_SESSION_INFO
        {
            public int SessionId;
            [MarshalAs(UnmanagedType.LPWStr)] public string WinStationName;
            public WTS_CONNECTSTATE_CLASS State;
        }

        [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr sessionInfo, out int count);

        [DllImport("wtsapi32.dll")]
        public static extern void WTSFreeMemory(IntPtr p);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        public static extern bool WTSQueryUserToken(int sessionId, out IntPtr token);

        [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool WTSSendMessage(IntPtr server, int sessionId, string title, int titleLength, string message, int messageLength, int style, int timeout, out int response, bool wait);

        [DllImport("userenv.dll", SetLastError = true)]
        public static extern bool CreateEnvironmentBlock(out IntPtr env, IntPtr token, bool inherit);

        /// <summary>Asks Windows to refresh policy; this signals the policy-change notification that Chrome and Edge listen to.</summary>
        [DllImport("userenv.dll", SetLastError = true)]
        public static extern bool RefreshPolicyEx(bool bMachine, uint dwOptions);

        [DllImport("userenv.dll", SetLastError = true)]
        public static extern bool DestroyEnvironmentBlock(IntPtr env);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct STARTUPINFO
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2;
            public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

        public const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        public const uint CREATE_NEW_PROCESS_GROUP = 0x00000200;

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool CreateProcessAsUser(IntPtr token, string app, string cmdLine, IntPtr procAttr, IntPtr threadAttr, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFO si, out PROCESS_INFORMATION pi);

        // ---------------- shell ----------------
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        public static extern int ExtractIconEx(string file, int index, IntPtr[] large, IntPtr[] small, int count);

        [DllImport("user32.dll")]
        public static extern bool DestroyIcon(IntPtr h);

        [DllImport("shlwapi.dll", CharSet = CharSet.Unicode)]
        public static extern int SHLoadIndirectString(string source, StringBuilder output, int size, IntPtr reserved);

        // ---------------- helpers ----------------
        public static string GetProcessImagePath(int pid)
        {
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                var sb = new StringBuilder(1024);
                int size = sb.Capacity;
                return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString() : null;
            }
            finally { CloseHandle(h); }
        }

        public static string GetPackageFamily(IntPtr hProcess)
        {
            int len = 0;
            int rc = GetPackageFamilyName(hProcess, ref len, null);
            if (rc != 122 /*ERROR_INSUFFICIENT_BUFFER*/ || len <= 0) return null; // 15700 = APPMODEL_ERROR_NO_PACKAGE
            var sb = new StringBuilder(len);
            rc = GetPackageFamilyName(hProcess, ref len, sb);
            return rc == 0 ? sb.ToString() : null;
        }

        /// <summary>Owner SID, package family and creation time for a process (null fields when not accessible).</summary>
        public static void GetProcessIdentity(int pid, out string ownerSid, out string packageFamily, out long creationTime)
        {
            ownerSid = null; packageFamily = null; creationTime = 0;
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return;
            try
            {
                long c, e, k, u;
                if (GetProcessTimes(h, out c, out e, out k, out u)) creationTime = c;
                try { packageFamily = GetPackageFamily(h); } catch (EntryPointNotFoundException) { }
                IntPtr tok;
                if (OpenProcessToken(h, TOKEN_QUERY, out tok))
                {
                    try { ownerSid = GetTokenUserSid(tok); }
                    finally { CloseHandle(tok); }
                }
            }
            finally { CloseHandle(h); }
        }

        public static string GetTokenUserSid(IntPtr token)
        {
            int len;
            GetTokenInformation(token, 1 /*TokenUser*/, IntPtr.Zero, 0, out len);
            if (len <= 0) return null;
            IntPtr buf = Marshal.AllocHGlobal(len);
            try
            {
                if (!GetTokenInformation(token, 1, buf, len, out len)) return null;
                IntPtr sid = Marshal.ReadIntPtr(buf);
                IntPtr str;
                if (!ConvertSidToStringSid(sid, out str)) return null;
                try { return Marshal.PtrToStringUni(str); }
                finally { LocalFree(str); }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        public static bool Terminate(int pid)
        {
            IntPtr h = OpenProcess(PROCESS_TERMINATE, false, pid);
            if (h == IntPtr.Zero) return false;
            try { return TerminateProcess(h, 0xC0DE); }
            finally { CloseHandle(h); }
        }

        public static List<WTS_SESSION_INFO> EnumerateSessions()
        {
            var list = new List<WTS_SESSION_INFO>();
            IntPtr p; int count;
            if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out p, out count)) return list;
            try
            {
                int size = Marshal.SizeOf(typeof(WTS_SESSION_INFO));
                for (int i = 0; i < count; i++)
                    list.Add((WTS_SESSION_INFO)Marshal.PtrToStructure(new IntPtr(p.ToInt64() + i * size), typeof(WTS_SESSION_INFO)));
            }
            finally { WTSFreeMemory(p); }
            return list;
        }

        /// <summary>SID of the user signed in to a session (null if none / not accessible).</summary>
        public static string GetSessionUserSid(int sessionId)
        {
            IntPtr tok;
            if (!WTSQueryUserToken(sessionId, out tok)) return null;
            try { return GetTokenUserSid(tok); }
            finally { CloseHandle(tok); }
        }

        /// <summary>Starts a process on the user's desktop in the given session (service context only).</summary>
        public static int StartProcessInSession(int sessionId, string exePath, string args)
        {
            IntPtr tok;
            if (!WTSQueryUserToken(sessionId, out tok)) throw new Win32Exception(Marshal.GetLastWin32Error());
            IntPtr env = IntPtr.Zero;
            try
            {
                CreateEnvironmentBlock(out env, tok, false);
                var si = new STARTUPINFO();
                si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                si.lpDesktop = "winsta0\\default";
                PROCESS_INFORMATION pi;
                string cmd = "\"" + exePath + "\" " + args;
                if (!CreateProcessAsUser(tok, exePath, cmd, IntPtr.Zero, IntPtr.Zero, false, CREATE_UNICODE_ENVIRONMENT, env, System.IO.Path.GetDirectoryName(exePath), ref si, out pi))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                return pi.dwProcessId;
            }
            finally
            {
                if (env != IntPtr.Zero) DestroyEnvironmentBlock(env);
                CloseHandle(tok);
            }
        }

        public static void ShowMessageInSession(int sessionId, string title, string message)
        {
            int resp;
            // MB_OK | MB_ICONWARNING | MB_RTLREADING | MB_RIGHT | MB_TOPMOST | MB_SETFOREGROUND
            int style = 0x0 | 0x30 | 0x00100000 | 0x00080000 | 0x00040000 | 0x00010000;
            WTSSendMessage(IntPtr.Zero, sessionId, title, title.Length * 2, message, message.Length * 2, style, 15, out resp, false);
        }

        public static bool IsWellKnownServiceSid(string sid)
        {
            return sid == null || sid == "S-1-5-18" || sid == "S-1-5-19" || sid == "S-1-5-20" || sid.StartsWith("S-1-5-90-", StringComparison.Ordinal) || sid.StartsWith("S-1-5-96-", StringComparison.Ordinal);
        }

        public static string SidToName(string sid)
        {
            try { return new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value; }
            catch { return sid; }
        }
    }
}

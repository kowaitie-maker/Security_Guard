using System;
using System.Globalization;
using SecurityGuard.Common;

namespace SecurityGuard.Engine
{
    public class AuthState
    {
        public PinHash Pin { get; set; }
        public PinHash Recovery { get; set; }
        public int FailedAttempts { get; set; }
        public string LastFailureUtc { get; set; }
        public string NextAllowedUtc { get; set; }
        public int RecoveryFailedAttempts { get; set; }
        public string RecoveryNextAllowedUtc { get; set; }
    }

    public class PinCheckResult
    {
        public bool Ok { get; set; }
        public string Code { get; set; }
        public int RetryAfterSeconds { get; set; }
        public string MessageAr { get; set; }
    }

    /// <summary>
    /// Admin PIN + recovery number storage with progressive delays (never a permanent lock-out).
    /// File lives in the SYSTEM/Administrators-only folder. Secrets are never logged.
    /// </summary>
    public class AuthStore
    {
        readonly string _path;
        readonly Func<DateTime> _now;
        readonly int _iterations;
        readonly object _sync = new object();
        AuthState _state;

        public AuthStore(string path, Func<DateTime> utcNow, int iterations)
        {
            _path = path;
            _now = utcNow ?? (() => DateTime.UtcNow);
            _iterations = iterations;
            _state = (_path == null ? null : JsonFile.Load<AuthState>(_path)) ?? new AuthState();
            if (_state.Recovery == null)
            {
                _state.Recovery = PinHasher.Create(AppInfo.DefaultRecoveryCode, _iterations);
                Save();
            }
        }

        public bool PinConfigured { get { lock (_sync) return _state.Pin != null; } }

        void Save()
        {
            if (_path != null) JsonFile.Save(_path, _state);
        }

        static string Iso(DateTime t) { return t.ToString("o", CultureInfo.InvariantCulture); }

        static DateTime ParseOr(string s, DateTime fallback)
        {
            DateTime t;
            return DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out t) ? t.ToUniversalTime() : fallback;
        }

        public PinCheckResult VerifyPin(string pin)
        {
            lock (_sync)
            {
                if (_state.Pin == null) return new PinCheckResult { Code = ErrorCodes.PinNotSet, MessageAr = ArabicMessages.For(ErrorCodes.PinNotSet) };
                var now = _now();
                var next = ParseOr(_state.NextAllowedUtc, DateTime.MinValue);
                if (now < next)
                {
                    int wait = (int)Math.Ceiling((next - now).TotalSeconds);
                    return new PinCheckResult { Code = ErrorCodes.PinThrottled, RetryAfterSeconds = wait, MessageAr = ArabicMessages.For(ErrorCodes.PinThrottled) + " (" + wait + " ثانية)" };
                }
                if (PinHasher.IsValidPinFormat(pin) && PinHasher.Verify(pin, _state.Pin))
                {
                    if (_state.FailedAttempts != 0 || _state.NextAllowedUtc != null)
                    {
                        _state.FailedAttempts = 0; _state.NextAllowedUtc = null; Save();
                    }
                    return new PinCheckResult { Ok = true };
                }
                _state.FailedAttempts++;
                _state.LastFailureUtc = Iso(now);
                int delay = AttemptThrottle.DelayAfterFailures(_state.FailedAttempts);
                _state.NextAllowedUtc = delay > 0 ? Iso(now.AddSeconds(delay)) : null;
                Save();
                string msg = ArabicMessages.For(ErrorCodes.PinWrong);
                if (delay > 0) msg += " يجب الانتظار " + delay + " ثانية قبل المحاولة التالية.";
                else msg += " المحاولات المتبقية قبل بدء التأخير: " + Math.Max(0, AttemptThrottle.FreeAttempts - _state.FailedAttempts + 1) + ".";
                return new PinCheckResult { Code = ErrorCodes.PinWrong, RetryAfterSeconds = delay, MessageAr = msg };
            }
        }

        /// <summary>Recovery number check (only called for callers already verified as elevated administrators).</summary>
        public PinCheckResult VerifyRecoveryCode(string code)
        {
            lock (_sync)
            {
                var now = _now();
                var next = ParseOr(_state.RecoveryNextAllowedUtc, DateTime.MinValue);
                if (now < next)
                {
                    int wait = (int)Math.Ceiling((next - now).TotalSeconds);
                    return new PinCheckResult { Code = ErrorCodes.PinThrottled, RetryAfterSeconds = wait, MessageAr = "محاولات كثيرة لرقم الاستعادة. انتظر " + wait + " ثانية." };
                }
                if (code != null && PinHasher.Verify(code.Trim(), _state.Recovery))
                {
                    _state.RecoveryFailedAttempts = 0; _state.RecoveryNextAllowedUtc = null; Save();
                    return new PinCheckResult { Ok = true };
                }
                _state.RecoveryFailedAttempts++;
                int delay = AttemptThrottle.DelayAfterFailures(_state.RecoveryFailedAttempts);
                _state.RecoveryNextAllowedUtc = delay > 0 ? Iso(now.AddSeconds(delay)) : null;
                Save();
                return new PinCheckResult { Code = ErrorCodes.RecoveryCodeWrong, RetryAfterSeconds = delay, MessageAr = ArabicMessages.For(ErrorCodes.RecoveryCodeWrong) };
            }
        }

        public string SetPin(string newPin)
        {
            string weak = PinHasher.WeakPinReasonAr(newPin);
            if (weak != null) return weak;
            lock (_sync)
            {
                _state.Pin = PinHasher.Create(newPin, _iterations);
                _state.FailedAttempts = 0;
                _state.NextAllowedUtc = null;
                Save();
            }
            return null;
        }

        public void ResetThrottle()
        {
            lock (_sync) { _state.FailedAttempts = 0; _state.NextAllowedUtc = null; _state.RecoveryFailedAttempts = 0; _state.RecoveryNextAllowedUtc = null; Save(); }
        }
    }
}

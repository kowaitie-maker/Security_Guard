using System;

namespace SecurityGuard.Common
{
    public static class ErrorCodes
    {
        public const string Validation = "SG-VALIDATION";
        public const string ApplyFailed = "SG-APPLY";
        public const string VerifyFailed = "SG-VERIFY";
        public const string RolledBack = "SG-ROLLED-BACK";
        public const string RollbackFailed = "SG-ROLLBACK-FAILED";
        public const string SafeMode = "SG-SAFE-MODE";
        public const string ServiceUnavailable = "SG-SERVICE-UNAVAILABLE";
        public const string PinWrong = "SG-PIN-WRONG";
        public const string PinThrottled = "SG-PIN-THROTTLED";
        public const string PinFormat = "SG-PIN-FORMAT";
        public const string PinNotSet = "SG-PIN-NOT-SET";
        public const string NotAuthorized = "SG-NOT-AUTHORIZED";
        public const string NotElevated = "SG-NOT-ELEVATED";
        public const string RecoveryCodeWrong = "SG-RECOVERY-CODE";
        public const string RevisionConflict = "SG-REVISION-CONFLICT";
        public const string PairCodeInvalid = "SG-PAIR-CODE";
        public const string PairNoActiveCode = "SG-PAIR-NO-CODE";
        public const string PairRejected = "SG-PAIR-REJECTED";
        public const string PairTimeout = "SG-PAIR-TIMEOUT";
        public const string PairTooMany = "SG-PAIR-TOO-MANY";
        public const string NetUnreachable = "SG-NET-UNREACHABLE";
        public const string NetIdentityMismatch = "SG-NET-IDENTITY";
        public const string NetUnknownParent = "SG-NET-UNKNOWN-PARENT";
        public const string NetProtocol = "SG-NET-PROTOCOL";
        public const string Inventory = "SG-INVENTORY";
        public const string ImportFormat = "SG-IMPORT";
        public const string Internal = "SG-INTERNAL";
        public const string UnknownOperation = "SG-UNKNOWN-OP";
        public const string SetupFailed = "SG-SETUP";
        public const string UacCancelled = "SG-UAC-CANCELLED";
        public const string NeedsConfirmation = "SG-CONFIRM";
        public const string RescueActive = "SG-RESCUE-ACTIVE";
    }

    /// <summary>User-facing Arabic messages. Technical detail goes to the log, never replaces these.</summary>
    public static class ArabicMessages
    {
        public static string For(string code)
        {
            switch (code)
            {
                case ErrorCodes.Validation: return "الإعدادات تحتوي على قيم غير صالحة، ولم يُطبَّق أي تغيير.";
                case ErrorCodes.ApplyFailed: return "تعذّر تطبيق الإعدادات على Windows.";
                case ErrorCodes.VerifyFailed: return "كُتبت الإعدادات لكن فحص التأكد منها لم ينجح، لذلك لم تُعتمد.";
                case ErrorCodes.RolledBack: return "فشل الحفظ، واستُعيدت الإعدادات السابقة السليمة وتم التأكد منها.";
                case ErrorCodes.RollbackFailed: return "فشل الحفظ وتعذّرت استعادة الإعدادات السابقة بالكامل.";
                case ErrorCodes.SafeMode: return "دخل البرنامج الوضع الآمن: أُزيلت قيود حارس الأمن مؤقتًا حتى لا يبقى الجهاز مقيّدًا بالخطأ.";
                case ErrorCodes.ServiceUnavailable: return "خدمة الحماية لا تستجيب. الواجهة لا تستطيع الحفظ الآن. يمكنك استخدام أداة الاستعادة أو الإنقاذ.";
                case ErrorCodes.PinWrong: return "رمز الإدارة غير صحيح.";
                case ErrorCodes.PinThrottled: return "محاولات خاطئة كثيرة. انتظر قليلًا ثم حاول مجددًا، أو استخدم أداة الاستعادة بصلاحيات المسؤول.";
                case ErrorCodes.PinFormat: return "رمز الإدارة يجب أن يتكون من ستة أرقام.";
                case ErrorCodes.PinNotSet: return "لم يُحدَّد رمز إدارة بعد.";
                case ErrorCodes.NotAuthorized: return "انتهت جلسة الإدارة أو لم تُفتح. أدخل رمز الإدارة مجددًا.";
                case ErrorCodes.NotElevated: return "هذه العملية تتطلب موافقة مسؤول Windows عبر نافذة التحكم في حساب المستخدم (UAC).";
                case ErrorCodes.RecoveryCodeWrong: return "رقم الاستعادة غير صحيح.";
                case ErrorCodes.RevisionConflict: return "تغيّرت الإعدادات من مكان آخر قبل الحفظ. أعد تحميلها ثم كرر التعديل.";
                case ErrorCodes.PairCodeInvalid: return "رمز الربط غير صحيح.";
                case ErrorCodes.PairNoActiveCode: return "لا يوجد رمز ربط فعّال على الجهاز المحمي، أو انتهت صلاحيته. أنشئ رمزًا جديدًا.";
                case ErrorCodes.PairRejected: return "رُفض طلب الربط على الجهاز المحمي.";
                case ErrorCodes.PairTimeout: return "انتهت مهلة انتظار الموافقة على الجهاز المحمي.";
                case ErrorCodes.PairTooMany: return "محاولات ربط خاطئة كثيرة؛ أُلغي الرمز. أنشئ رمزًا جديدًا على الجهاز المحمي.";
                case ErrorCodes.NetUnreachable: return "تعذّر الاتصال بالجهاز. تأكد أنه يعمل وعلى نفس الشبكة وأن العنوان صحيح.";
                case ErrorCodes.NetIdentityMismatch: return "هوية الجهاز لا تطابق الجهاز المرتبط. قد يكون جهازًا مزيفًا أو أُعيد تثبيت البرنامج؛ لن يُرسل أي أمر.";
                case ErrorCodes.NetUnknownParent: return "هذا الجهاز غير مرتبط أو أُلغي ربطه من الجهاز المحمي.";
                case ErrorCodes.NetProtocol: return "استجابة غير متوقعة من الجهاز الآخر (قد يكون إصدارًا غير متوافق).";
                case ErrorCodes.Inventory: return "تعذّر قراءة قائمة التطبيقات المثبتة.";
                case ErrorCodes.ImportFormat: return "صيغة الملف المستورد غير صحيحة.";
                case ErrorCodes.UnknownOperation: return "عملية غير معروفة (قد يكون الإصدار غير متوافق).";
                case ErrorCodes.SetupFailed: return "فشل التثبيت.";
                case ErrorCodes.UacCancelled: return "تم إلغاء طلب صلاحيات المسؤول، ولم يتغير أي شيء.";
                case ErrorCodes.NeedsConfirmation: return "توجد تحذيرات تحتاج إلى مراجعتك قبل الحفظ. لم يُطبَّق أي تغيير بعد.";
                case ErrorCodes.RescueActive: return "وضع الإنقاذ مفعّل: أُزيلت كل قيود البرنامج. أعد تفعيل الحماية من الواجهة بعد إدخال رمز الإدارة.";
                default: return "حدث خطأ غير متوقع.";
            }
        }
    }

    public class GuardException : Exception
    {
        public string Code { get; private set; }
        public string Stage { get; private set; }
        public string MessageAr { get; private set; }
        public int RetryAfterSeconds { get; set; }

        public GuardException(string code, string messageAr) : this(code, null, messageAr, null) { }
        public GuardException(string code, string stage, string messageAr, Exception inner)
            : base((messageAr ?? ArabicMessages.For(code)) + " [" + code + "]", inner)
        {
            Code = code;
            Stage = stage;
            MessageAr = messageAr ?? ArabicMessages.For(code);
        }
    }
}

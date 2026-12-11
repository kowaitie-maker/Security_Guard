using System.Collections.Generic;

namespace SecurityGuard.Common
{
    /// <summary>
    /// Initial keyword list. Shown to the owner before activation; the global switch is OFF by default.
    /// Selection principles: prefer distinctive words/phrases and well-known site names; avoid single general words
    /// (e.g. "sex", "جنس", "breast", "قمار") that appear in education, health and religious content.
    /// Entries with a higher false-positive risk ship disabled and carry a note.
    /// </summary>
    public static class DefaultKeywords
    {
        public const string CatAdult = "adult";
        public const string CatGambling = "gambling";
        public const string CatRandomChat = "randomchat";

        public static List<KeywordCategory> Categories()
        {
            return new List<KeywordCategory>
            {
                new KeywordCategory { Id = CatAdult, Name = "المحتوى الإباحي والجنسي الصريح", Enabled = true },
                new KeywordCategory { Id = CatGambling, Name = "القمار والمراهنات", Enabled = true },
                new KeywordCategory { Id = CatRandomChat, Name = "محادثات الفيديو العشوائية ومحادثات البالغين", Enabled = true },
            };
        }

        static int _n;
        static KeywordEntry W(string cat, string text, string mode = MatchModes.Word, bool enabled = true, string note = null)
        {
            _n++;
            return new KeywordEntry { Id = "kw-" + cat + "-" + _n.ToString("D3"), CategoryId = cat, Text = text, Mode = mode, Enabled = enabled, BuiltIn = true, Note = note };
        }

        public static List<KeywordEntry> Words()
        {
            _n = 0;
            const string A = CatAdult, G = CatGambling, R = CatRandomChat;
            return new List<KeywordEntry>
            {
                // ---------------- adult (English) ----------------
                W(A, "porn"), W(A, "porno"), W(A, "pornhub"), W(A, "xvideos"), W(A, "xnxx"), W(A, "xhamster"), W(A, "redtube"),
                W(A, "youporn"), W(A, "brazzers"), W(A, "spankbang"), W(A, "eporner"), W(A, "onlyfans"), W(A, "chaturbate"),
                W(A, "stripchat"), W(A, "bongacams"), W(A, "livejasmin"), W(A, "camsoda"), W(A, "hentai"), W(A, "rule34"), W(A, "rule 34"),
                W(A, "xxx"), W(A, "nsfw"), W(A, "sex video"), W(A, "sex videos"), W(A, "free sex"), W(A, "sex cam"), W(A, "sexcam"),
                W(A, "milf"), W(A, "nudes"), W(A, "erotic", MatchModes.Prefix),
                W(A, "nude", MatchModes.Word, false, "معطلة افتراضيًا: تُستخدم أيضًا لوصف ألوان المكياج والأزياء."),
                // ---------------- adult (Arabic) ----------------
                W(A, "سكس"), W(A, "افلام سكس"), W(A, "مقاطع سكس"), W(A, "سكس عربي"), W(A, "افلام اباحيه"), W(A, "مواقع اباحيه"),
                W(A, "مقاطع اباحيه"), W(A, "صور اباحيه"), W(A, "صور عاريه"), W(A, "بنات عاريات"), W(A, "عاريات"), W(A, "افلام ساخنه"),
                W(A, "مقاطع ساخنه"), W(A, "نيك", MatchModes.Word, false, "معطلة افتراضيًا: تطابق اسم العلم «نيك» (Nick)."),
                W(A, "شرموطه"), W(A, "قحبه"), W(A, "سحاق"),
                // ---------------- gambling (English) ----------------
                W(G, "online casino"), W(G, "casino"), W(G, "casinos"), W(G, "sports betting"), W(G, "betting"), W(G, "bet365"), W(G, "1xbet"),
                W(G, "betway"), W(G, "melbet"), W(G, "parimatch"), W(G, "mostbet"), W(G, "22bet"), W(G, "roulette"), W(G, "blackjack"),
                W(G, "online slots"), W(G, "slot machine"), W(G, "slot machines"), W(G, "poker online"), W(G, "online poker"), W(G, "sportsbook"),
                W(G, "online gambling"), W(G, "crypto casino"),
                // ---------------- gambling (Arabic) ----------------
                W(G, "كازينو"), W(G, "كازينوهات"), W(G, "مراهنات"), W(G, "مراهنات رياضيه"), W(G, "مواقع مراهنات"), W(G, "روليت"), W(G, "بوكر"),
                W(G, "العاب قمار"), W(G, "ماكينات القمار"), W(G, "مواقع قمار"), W(G, "قمار اونلاين"), W(G, "بلاك جاك"),
                // ---------------- random / adult chat ----------------
                W(R, "omegle"), W(R, "ometv"), W(R, "ome tv"), W(R, "chatroulette"), W(R, "chatrandom"), W(R, "camsurf"), W(R, "emeraldchat"),
                W(R, "emerald chat"), W(R, "shagle"), W(R, "chathub"), W(R, "bazoocam"), W(R, "chatspin"), W(R, "coomeet"), W(R, "flingster"),
                W(R, "random video chat"), W(R, "talk to strangers"), W(R, "chat with strangers"), W(R, "stranger chat"), W(R, "adult chat"),
                W(R, "sex chat"), W(R, "dirty chat"), W(R, "video chat with girls"),
                W(R, "azar", MatchModes.Word, false, "معطلة افتراضيًا: اسم تطبيق دردشة لكنه أيضًا اسم شخصي شائع."),
                W(R, "دردشه عشوائيه"), W(R, "شات عشوائي"), W(R, "دردشه فيديو عشوائيه"), W(R, "شات فيديو عشوائي"), W(R, "دردشه مع الغرباء"),
                W(R, "دردشه مع غرباء"), W(R, "شات بنات"), W(R, "دردشه بنات"), W(R, "دردشه جنسيه"), W(R, "شات سكس"),
            };
        }
    }
}

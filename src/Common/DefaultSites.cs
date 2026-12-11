using System.Collections.Generic;

namespace SecurityGuard.Common
{
    /// <summary>
    /// Ready-made, editable list (verified 2026-12-10, see docs/DOMAINS.md). The list is present from the start,
    /// but nothing is blocked until the owner turns website blocking on.
    /// Each domain also covers its sub-domains (e.g. youtube.com covers m.youtube.com) and never look-alike domains.
    /// Shared infrastructure (googlevideo.com, facebook.net, fbcdn.net, cdninstagram.com, whatsapp.net, t.me, bsky.social…)
    /// is deliberately NOT included, so other sites/apps keep working. This is not a list of every social network in the world.
    /// </summary>
    public static class DefaultSites
    {
        static SiteEntry S(string id, string name, string note, params string[] domains)
        {
            return new SiteEntry { Id = "site-" + id, Name = name, Enabled = true, BuiltIn = true, Note = note, Domains = new List<string>(domains) };
        }

        public static List<SiteEntry> All()
        {
            return new List<SiteEntry>
            {
                S("facebook", "Facebook", "يشمل Messenger وروابطه المختصرة. لا يشمل facebook.net (زر تسجيل الدخول في مواقع أخرى).",
                    "facebook.com", "fb.com", "fb.me", "fb.watch", "messenger.com", "m.me"),
                S("instagram", "Instagram", "لا يشمل cdninstagram.com لأنه مشترك مع Threads.",
                    "instagram.com", "instagr.am", "ig.me"),
                S("tiktok", "TikTok", null,
                    "tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com", "ttwstatic.com", "tiktokw.us"),
                S("snapchat", "Snapchat", "يشمل نسخة الويب www.snapchat.com/web.",
                    "snapchat.com", "sc-cdn.net", "sc-static.net"),
                S("x", "X / Twitter", null,
                    "x.com", "twitter.com", "t.co", "twimg.com"),
                S("youtube", "YouTube", "لا يشمل youtube-nocookie.com وgooglevideo.com المستخدمة في خدمات Google الأخرى. يُنصح أيضًا بتفعيل وضع YouTube المقيّد.",
                    "youtube.com", "youtu.be"),
                S("reddit", "Reddit", null,
                    "reddit.com", "redd.it", "redditstatic.com", "redditmedia.com"),
                S("discord", "Discord", "يحظر موقع Discord في المتصفح؛ تطبيق Discord المثبت يُحظر من قسم التطبيقات.",
                    "discord.com", "discordapp.com", "discord.gg", "dis.gd", "discord.gift", "discord.new", "discordapp.net", "discord.media"),
                S("telegram-web", "Telegram Web", "يحظر نسخة الويب فقط؛ لا يحظر t.me ولا تطبيق Telegram المثبت.",
                    "web.telegram.org", "webk.telegram.org", "weba.telegram.org", "webz.telegram.org"),
                S("whatsapp-web", "WhatsApp Web", "يحظر نسخة الويب فقط؛ لا يحظر whatsapp.com ولا تطبيق WhatsApp المثبت.",
                    "web.whatsapp.com"),
                S("pinterest", "Pinterest", "تشمل القائمة أشهر النطاقات الدولية وليس جميعها.",
                    "pinterest.com", "pin.it", "pinimg.com", "pinterest.co.uk", "pinterest.ca", "pinterest.de", "pinterest.fr", "pinterest.es",
                    "pinterest.it", "pinterest.com.au", "pinterest.jp", "pinterest.com.mx", "pinterest.ch", "pinterest.at", "pinterest.ie",
                    "pinterest.nz", "pinterest.se", "pinterest.dk", "pinterest.pt", "pinterest.cl", "pinterest.co.kr", "pinterest.ph",
                    "pinterest.nl", "pinterest.co.in", "pinterest.com.br"),
                S("threads", "Threads", "انتقل Threads إلى threads.com في 2025؛ threads.net يحوّل إليه.",
                    "threads.com", "threads.net"),
                S("tumblr", "Tumblr", null,
                    "tumblr.com", "tmblr.co"),
                S("twitch", "Twitch", null,
                    "twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net", "ext-twitch.tv"),
                S("kick", "Kick", null,
                    "kick.com"),
                S("linkedin", "LinkedIn", null,
                    "linkedin.com", "lnkd.in", "licdn.com"),
                S("bluesky", "Bluesky", "يحظر تطبيق الويب bsky.app. لا يشمل bsky.social وbsky.network لأنها بنية مشتركة لتطبيقات AT Protocol.",
                    "bsky.app"),
            };
        }

        public static GuardSettings CreateDefaultSettings()
        {
            var s = new GuardSettings();
            s.Websites.Sites = All();
            s.Keywords.Categories = DefaultKeywords.Categories();
            s.Keywords.Words = DefaultKeywords.Words();
            return s;
        }
    }
}

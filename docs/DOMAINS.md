# قائمة المواقع الجاهزة (17 موقعًا)

* آخر مراجعة: 2026-12-10.
* المصدر في الشيفرة: `src/Common/DefaultSites.cs`.

القائمة **موجودة منذ التثبيت، لكنها لا تحظر شيئًا حتى يشغّل ولي الأمر «حظر المواقع» ثم يحفظ**. يمكن إيقاف أي موقع وحده، أو تعديله، أو حذفه، أو استعادة القائمة الافتراضية.

## قواعد المطابقة

* كل نطاق يشمل نطاقاته الفرعية: `youtube.com` يشمل `m.youtube.com` و`www.youtube.com`.
* لا تُحظر النطاقات المتشابهة في الاسم: `notfacebook.com` لا يتأثر بـ `facebook.com`.
* النطاقات العربية (IDN) تتحول إلى punycode قبل التطبيق.
* القواعد الواسعة مرفوضة: `*`، والنطاقات العليا وحدها مثل `com`، والعناوين الناقصة.

## البنية المشتركة غير المحظورة عمدًا

بعض النطاقات **مستبعدة عن قصد**، لأن مواقع وتطبيقات أخرى تعتمد عليها. لو حُظرت لتعطلت أشياء لا علاقة لها بالموقع المقصود:

* `facebook.net` (زر تسجيل الدخول بـ Facebook في المواقع الأخرى)
* `fbcdn.net`
* `cdninstagram.com` (مشترك مع Threads)
* `googlevideo.com` و`youtube-nocookie.com` (مقاطع مضمّنة في خدمات Google الأخرى)
* `whatsapp.net`
* `t.me`
* `bsky.social` و`bsky.network`

## القائمة

| الموقع | النطاقات | ملاحظة |
|---|---|---|
| Facebook | facebook.com, fb.com, fb.me, fb.watch, messenger.com, m.me | يشمل Messenger |
| Instagram | instagram.com, instagr.am, ig.me | |
| TikTok | tiktok.com, tiktokv.com, tiktokcdn.com, tiktokcdn-us.com, ttwstatic.com, tiktokw.us | |
| Snapchat | snapchat.com, sc-cdn.net, sc-static.net | يشمل نسخة الويب |
| X / Twitter | x.com, twitter.com, t.co, twimg.com | |
| YouTube | youtube.com, youtu.be | يُنصح أيضًا بوضع YouTube المقيّد |
| Reddit | reddit.com, redd.it, redditstatic.com, redditmedia.com | |
| Discord | discord.com, discordapp.com, discord.gg, dis.gd, discord.gift, discord.new, discordapp.net, discord.media | تطبيق Discord المثبت يُحظر من قسم التطبيقات |
| Telegram Web | web.telegram.org, webk.telegram.org, weba.telegram.org, webz.telegram.org | نسخة الويب فقط |
| WhatsApp Web | web.whatsapp.com | نسخة الويب فقط |
| Pinterest | pinterest.com, pin.it, pinimg.com وأشهر النطاقات الدولية (25 نطاقًا) | ليست كل النطاقات الدولية |
| Threads | threads.com, threads.net | |
| Tumblr | tumblr.com, tmblr.co | |
| Twitch | twitch.tv, ttvnw.net, jtvnw.net, twitchcdn.net, ext-twitch.tv | |
| Kick | kick.com | |
| LinkedIn | linkedin.com, lnkd.in, licdn.com | |
| Bluesky | bsky.app | لا يشمل البنية المشتركة لبروتوكول AT |

النطاقات تتغير مع الوقت، فراجع القائمة دوريًا. وهي ليست قائمة بكل الشبكات الاجتماعية في العالم.

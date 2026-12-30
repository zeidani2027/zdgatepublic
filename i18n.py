"""Zdgate translations (Persian / English).  tr(key, **kw) uses the current language."""
import re

LANG = "fa"
RTL = {"fa"}

S = {
 "en": {
  # toasts
  "t_added": "Added {n} servers ({k} skipped)", "t_no_links": "No links found",
  "t_fetching": "Fetching subscription…", "t_fetch_fail": "Could not fetch: {err}",
  "t_sub_empty": "The subscription has no servers", "t_sub_ok": "{name}: {n} servers ({k} skipped)",
  "t_updating": "Updating {n} subscriptions…", "t_no_subs": "No subscriptions to update",
  "t_no_sel": "Pick a server first", "t_not_server": "This row is not a server",
  "t_connect_failed": "Could not connect: {err}", "t_proxy_only": "Proxy only: SOCKS {s} · HTTP {h}",
  "t_testing": "Testing {n} servers…", "t_test_done": "Done: {alive} of {total} alive",
  "t_no_servers_test": "No servers to test", "t_no_dead": "No dead servers",
  "t_free_made": "{name} created with {n} servers", "t_free_none": "No usable servers found",
  "t_error": "Error: {err}", "t_copied": "Copied", "t_repaired": "Network settings restored",
  "t_clip": "A link is in your clipboard", "t_need_admin": "TUN mode needs administrator rights",
  "t_tun_missing": "TUN files are missing in this build",
  # events
  "e_connected": "Connected to {name}", "e_disconnected": "Disconnected",
  "e_connect_failed": "Connection failed: {err}", "e_add_fail": "Could not add {name}: {err}",
  "e_switch_fail": "Switch failed", "e_rollback": "Rolled back from {name}",
  "e_no_alive": "No live server found", "e_core_start_err": "Core error: {err}",
  "e_switched": "Switched to {name} ({why}, {ms})", "e_switch_why": "Reason: {detail}",
  "e_compat": "{name} now works using: {how}",
  "e_compat_plain": "{name} works again without any extra method",
  "e_redial_ok": "{name}: connection was cut, re-dialled the same server and it works again",
  "e_redial_failed": "{name}: re-dialling the same server did not help, trying another server",
  "e_snapshot": "Connection lost: a snapshot of the situation was saved (failure-snapshots.txt)",
  "e_slow_alive": "{name} is alive but slow on this line ({ms}); it was not dead",
  "e_recover": "Connection lost ({why}) - recovering", "e_recovered": "Recovered on {name}",
  "e_recover_fail": "Could not recover yet - traffic stays blocked, retrying", "e_net_change": "Checking connection ({why})",
  "r_core": "core stopped", "r_sleep": "after sleep", "r_network": "network changed", "w_slow": "slow",
  "reconnecting": "Reconnecting…",
  "nav_home": "Home", "nav_file": "Open File", "server_list": "Server List",
  "info_server": "Server", "info_ip": "IP Address", "info_time": "Connection Time", "info_ping": "Ping", "info_traffic": "Traffic",
  "import_title": "Import Servers", "import_sub": "Select a file with links or a subscription, or paste from the clipboard",
  "browse": "Browse", "open_file_title": "Open File", "open_file_sub": "Add servers from a file, a link, a QR image or the clipboard",
  "act_browse": "Open a file", "act_browse_sub": "A text / JSON file that contains server links or a subscription",
  "act_paste": "Paste from clipboard", "act_paste_sub": "Import the links you copied",
  "act_link": "Add link or subscription", "act_link_sub": "Type or paste vless:// vmess:// ... or a subscription URL",
  "act_qr": "Read a QR image", "act_qr_sub": "Pick a picture that contains a QR code",
  "act_free": "Free configs", "act_free_sub": "Paste a public list of free configs",
  "file_filter": "Text and JSON (*.txt *.json *.conf *.yaml *.yml);;All files (*)", "file_empty": "The file has no usable links",
  "tip_test": "Test all servers", "tip_add": "Add servers", "tip_free": "Free configs", "tip_refresh": "Update all subscriptions",
  "version_line": "Version {v}", "maximize": "Maximize", "minimize": "Minimize",
  "plain_tag": "NO TLS",
  "click_copy": "Click to copy the whole log",
  "wl_open_bad": "protocol fails", "wl_closed": "port closed", "wl_tcp_timeout": "no reply", "wl_tls": "TLS fails", "wl_dns": "DNS", "wl_ok": "ok",
  "e_core_err": "{name}: the core rejects this config - {err}",
  "wl_nocore": "needs sing-box", "ws_nocore": "sing-box", "ws_udp": "UDP", "wl_udp": "UDP (no direct check)",
  "d_udp": "this protocol runs over UDP/QUIC, so it cannot be checked directly - the result of the proxy test is what counts",
  "e_no_singbox": "Some links (TUIC / AnyTLS / Hysteria) need the sing-box core: put sing-box.exe next to Zdgate.exe",
  "e_heal_start": "Checking {n} servers that did not answer…", "e_heal_done": "Recovered {fixed}, still down {left} (reasons are shown on the servers)",
  "diagnose": "Why is it down?", "e_diag": "{name}: {why}", "e_why_summary": "Not answering: {top}",
  "wl_timeout": "timeout", "wl_reset": "dropped", "wl_http": "connect failed", "wl_other": "failed", "wl_core": "core error", "wl_tun": "TUN pin",
  "ws_timeout": "timeout", "ws_reset": "dropped", "ws_http": "refused", "ws_other": "fail", "ws_core": "core", "ws_tun": "TUN",
  "ws_dns": "DNS", "ws_closed": "closed", "ws_tcp_timeout": "no reply", "ws_no_route": "no route", "wl_no_route": "no route to server", "ws_tls": "TLS", "ws_open_bad": "proto",
  "d_dns": "the address cannot be resolved (DNS blocked or wrong)", "d_closed": "the port refuses connections (server off or port closed)",
  "d_tcp_timeout": "no reply from the server (blocked on this network or server offline)",
  "d_no_route": "this network has no route to the server (offline, or the address is blocked at the router)",
  "d_reset": "the connection is reset the moment it opens (usually filtering on this network)",
  "d_tls": "the port opens but this direct probe's TLS handshake fails (DPI, wrong SNI, or the probe's TLS fingerprint differs from the core's - a hint only)",
  "d_open_bad": "the server is reachable but traffic does not pass - the protocol layer fails (transport, key or SNI/Reality settings)",
  "d_open_ok": "the server is reachable and answers",
  "stats": "Statistics", "connected_time": "Connected time", "switches_today": "Server switches today", "last7": "Last 7 days",
  "best_servers": "Best servers right now", "no_data": "No data yet",
  "search_ph": "Search servers or countries…  (Ctrl+F)", "f_all": "All", "f_alive": "Alive only",
  "back": "Back", "next": "Next", "skip": "Skip", "done": "Start",
  "ob_t1": "Add your servers", "ob_d1": "Paste a subscription link or server links, or use the free configs.",
  "ob_t2": "Pick the best one", "ob_d2": "Run a test, then choose a server - or let Zdgate choose and switch automatically.",
  "ob_t3": "Connect", "ob_d3": "Press the big button (Ctrl+Enter). The ring turns green when you are protected.",
  "show_tutorial": "Show tutorial", "shortcuts_text": "Shortcuts: Ctrl+Enter connect / disconnect · Ctrl+F search · Ctrl+N add · Ctrl+, settings · Ctrl+I statistics · Esc back",
  "kill_switch": "Kill switch", "kill_switch_hint": "If the connection drops, keep the proxy / tunnel in place so nothing leaks, and recover automatically.",
  "fast_dns": "Fast secure DNS", "fast_dns_hint": "Resolve server names through DNS-over-HTTPS when the system DNS is slow or poisoned, and cache the result.",
  "w_down": "server down", "w_redial": "re-dial", "w_weak": "unstable", "w_faster": "faster", "w_manual": "manual",
  # ui
  "connect": "Connect", "disconnect": "Disconnect", "connecting": "Connecting…", "connected": "Connected",
  "not_connected": "Not connected", "servers": "Servers", "settings": "Settings", "add": "Add",
  "import": "Import", "paste": "Paste", "cancel": "Cancel", "ok": "OK", "save": "Save",
  "test": "Test", "dead": "Dead", "delete": "Delete", "edit": "Edit", "update": "Update",
  "update_all": "Update all", "free_configs": "Free configs", "manual": "Manual",
  "download": "Download", "upload": "Upload", "activity": "Activity", "no_events": "Nothing yet",
  "add_title": "Add servers", "add_hint": "Paste links or a subscription URL",
  "free_title": "Free configs", "free_hint": "Paste a big list of links or a list URL",
  "edit_title": "Edit subscription", "name": "Name", "url": "Link", "interval": "Auto update",
  "manual_update": "Manual only", "min": "{n} min", "hour": "{n} h", "day": "{n} day",
  "sec": "{n} s", "sort": "Sort by ping", "select_dead": "Select dead",
  "theme": "Theme", "dark": "Dark", "light": "Light", "language": "Language",
  "mode": "Mode", "mode_system": "System proxy", "mode_proxy": "Proxy only", "mode_tun": "Whole system (TUN)",
  "tun": "System-wide VPN (TUN)", "tun_hint": "Routes every app through the VPN. Needs administrator rights.",
  "auto_switch": "Smart auto-switch", "scan_every": "Scan the group every (seconds)",
  "gain": "Switch when faster by (%) - fastest mode only", "switch_mode": "Server selection", "sm_stable": "Stable - keep a working server, switch only when it gets unhealthy", "sm_balanced": "Balanced - also switch for a much better, proven server", "sm_fast": "Fastest - always move to the quickest server", "tray": "Keep running in the tray when closed",
  "clip_watch": "Offer to import links from the clipboard", "protocols": "Open vless:// links with Zdgate",
  "repair": "Repair network", "bypass_ir": "Direct for Iranian sites", "restart_needed": "Restart Zdgate to apply",
  "import_clip": "Import", "dismiss": "Dismiss", "clip_banner": "Link found in clipboard: {kind}",
  "kind_links": "{n} server(s)", "kind_sub": "subscription", "made_by": "Made by zeidani2027",
  "quit": "Quit", "show": "Show Zdgate", "used": "Used", "expires": "Expires", "ping": "ping",
  "admin_title": "Administrator rights needed", "admin_text": "TUN mode needs administrator rights. Restart Zdgate as administrator?",
  "restart_admin": "Restart as administrator", "delete_group_q": "Delete this group?",
  "confirm_delete": "Delete {n} servers?", "qr": "Scan QR", "copy_json": "Copy config",
  "about": "About", "about_text": "A fast, smart VPN client with automatic server switching.",
  "version": "Version", "developer": "Developer", "updated": "Last update",
 },
 "fa": {
  "t_added": "{n} سرور اضافه شد ({k} رد شد)", "t_no_links": "لینکی پیدا نشد",
  "t_fetching": "در حال دریافت اشتراک…", "t_fetch_fail": "دریافت نشد: {err}",
  "t_sub_empty": "این اشتراک سروری ندارد", "t_sub_ok": "{name}: {n} سرور ({k} رد شد)",
  "t_updating": "در حال به‌روزرسانی {n} اشتراک…", "t_no_subs": "اشتراکی برای به‌روزرسانی نیست",
  "t_no_sel": "اول یک سرور انتخاب کنید", "t_not_server": "این ردیف سرور نیست",
  "t_connect_failed": "اتصال انجام نشد: {err}", "t_proxy_only": "فقط پروکسی: SOCKS {s} · HTTP {h}",
  "t_testing": "در حال تست {n} سرور…", "t_test_done": "تمام شد: {alive} از {total} سالم",
  "t_no_servers_test": "سروری برای تست نیست", "t_no_dead": "سرور خرابی نیست",
  "t_free_made": "{name} با {n} سرور ساخته شد", "t_free_none": "سرور قابل استفاده‌ای پیدا نشد",
  "t_error": "خطا: {err}", "t_copied": "کپی شد", "t_repaired": "تنظیمات شبکه بازگردانی شد",
  "t_clip": "یک لینک در کلیپ‌بورد است", "t_need_admin": "حالت TUN دسترسی ادمین می‌خواهد",
  "t_tun_missing": "فایل‌های TUN در این نسخه نیست",
  "e_connected": "متصل شد به {name}", "e_disconnected": "قطع شد",
  "e_connect_failed": "اتصال ناموفق: {err}", "e_add_fail": "افزودن {name} ناموفق بود: {err}",
  "e_switch_fail": "تعویض ناموفق بود", "e_rollback": "بازگشت از {name}",
  "e_no_alive": "سرور سالمی پیدا نشد", "e_core_start_err": "خطای هسته: {err}",
  "e_switched": "تعویض به {name} ({why}، {ms})", "e_switch_why": "دلیل: {detail}",
  "e_compat": "{name} با این روش کار کرد: {how}",
  "e_compat_plain": "{name} دوباره بدون هیچ روش اضافه‌ای کار می‌کند",
  "e_redial_ok": "{name}: اتصال قطع شده بود، همان سرور دوباره وصل شد و کار می‌کند",
  "e_redial_failed": "{name}: وصل‌شدن دوباره‌ی همان سرور کمکی نکرد، سرور دیگری امتحان می‌شود",
  "e_snapshot": "اتصال قطع شد: عکس فوری وضعیت ذخیره شد (failure-snapshots.txt)",
  "e_slow_alive": "{name} زنده است ولی روی این خط کند است ({ms})؛ مرده نبود",
  "e_recover": "اتصال قطع شد ({why}) - در حال بازیابی", "e_recovered": "اتصال روی {name} برگشت",
  "e_recover_fail": "هنوز بازیابی نشد - ترافیک مسدود می‌ماند و دوباره تلاش می‌شود", "e_net_change": "بررسی اتصال ({why})",
  "r_core": "توقف هسته", "r_sleep": "بعد از خواب", "r_network": "تغییر شبکه", "w_slow": "کندی",
  "reconnecting": "در حال اتصال مجدد…",
  "nav_home": "خانه", "nav_file": "باز کردن فایل", "server_list": "لیست سرورها",
  "info_server": "سرور", "info_ip": "آدرس IP", "info_time": "زمان اتصال", "info_ping": "پینگ", "info_traffic": "ترافیک",
  "import_title": "افزودن سرور", "import_sub": "یک فایل حاوی لینک یا اشتراک انتخاب کنید، یا از کلیپ‌بورد بچسبانید",
  "browse": "انتخاب فایل", "open_file_title": "باز کردن فایل", "open_file_sub": "سرور را از فایل، لینک، تصویر QR یا کلیپ‌بورد اضافه کنید",
  "act_browse": "باز کردن فایل", "act_browse_sub": "فایل متنی یا JSON که لینک سرور یا اشتراک دارد",
  "act_paste": "چسباندن از کلیپ‌بورد", "act_paste_sub": "لینک‌هایی که کپی کرده‌اید را وارد می‌کند",
  "act_link": "افزودن لینک یا اشتراک", "act_link_sub": "لینک vless:// vmess:// ... یا آدرس اشتراک را بنویسید یا بچسبانید",
  "act_qr": "خواندن تصویر QR", "act_qr_sub": "عکسی که کد QR دارد را انتخاب کنید",
  "act_free": "کانفیگ‌های رایگان", "act_free_sub": "فهرست عمومی کانفیگ‌های رایگان را بچسبانید",
  "file_filter": "متن و JSON (*.txt *.json *.conf *.yaml *.yml);;همهٔ فایل‌ها (*)", "file_empty": "در فایل لینک قابل استفاده‌ای نیست",
  "tip_test": "تست همهٔ سرورها", "tip_add": "افزودن سرور", "tip_free": "کانفیگ‌های رایگان", "tip_refresh": "به‌روزرسانی همهٔ اشتراک‌ها",
  "version_line": "نسخه {v}", "maximize": "بزرگ‌نمایی", "minimize": "کوچک‌کردن",
  "plain_tag": "بی‌رمز",
  "click_copy": "برای کپی کل لاگ کلیک کنید",
  "wl_open_bad": "خطای پروتکل", "wl_closed": "پورت بسته", "wl_tcp_timeout": "بی‌پاسخ", "wl_tls": "خطای TLS", "wl_dns": "DNS", "wl_ok": "سالم",
  "e_core_err": "{name}: هسته این کانفیگ را قبول نمی‌کند - {err}",
  "wl_nocore": "نیاز به sing-box", "ws_nocore": "sing-box", "ws_udp": "UDP", "wl_udp": "UDP (بررسی مستقیم ممکن نیست)",
  "d_udp": "این پروتکل روی UDP/QUIC کار می‌کند و بررسی مستقیم ممکن نیست - نتیجهٔ تست پروکسی ملاک است",
  "e_no_singbox": "بعضی لینک‌ها (TUIC / AnyTLS / Hysteria) به هستهٔ sing-box نیاز دارند: فایل sing-box.exe را کنار Zdgate.exe بگذار",
  "e_heal_start": "بررسی {n} سروری که جواب نداده بود…", "e_heal_done": "{fixed} سرور برگشت، {left} هنوز قطع است (علت روی هر سرور نوشته شده)",
  "diagnose": "چرا قطع است؟", "e_diag": "{name}: {why}", "e_why_summary": "جواب نمی‌دهند: {top}",
  "wl_timeout": "تایم‌اوت", "wl_reset": "قطع‌شده", "wl_http": "اتصال ناموفق", "wl_other": "ناموفق", "wl_core": "خطای هسته", "wl_tun": "پین TUN",
  "ws_timeout": "تایم‌اوت", "ws_reset": "قطع", "ws_http": "رد", "ws_other": "خطا", "ws_core": "هسته", "ws_tun": "TUN",
  "ws_dns": "DNS", "ws_closed": "بسته", "ws_tcp_timeout": "بی‌پاسخ", "ws_no_route": "بدون مسیر", "wl_no_route": "مسیری به سرور نیست", "ws_tls": "TLS", "ws_open_bad": "پروتکل",
  "d_dns": "آدرس سرور حل نمی‌شود (DNS مسدود یا آدرس اشتباه)", "d_closed": "پورت اتصال را رد می‌کند (سرور خاموش یا پورت بسته)",
  "d_tcp_timeout": "سرور جواب نمی‌دهد (روی این شبکه مسدود یا سرور خاموش)",
  "d_no_route": "این شبکه مسیری به سرور ندارد (آفلاین بودن یا مسدود شدن آدرس در مودم/روتر)",
  "d_reset": "اتصال همان لحظه‌ی باز شدن قطع می‌شود (معمولاً فیلترینگ روی این شبکه)",
  "d_tls": "پورت باز می‌شود ولی دست‌دادن TLS همین تست مستقیم شکست می‌خورد (DPI، SNI اشتباه، یا تفاوت اثرانگشت TLS این تست با هسته — فقط یک نشانه است)",
  "d_open_bad": "سرور در دسترس است ولی ترافیک رد نمی‌شود - مشکل در لایهٔ پروتکل (انتقال، کلید یا تنظیمات SNI/Reality)",
  "d_open_ok": "سرور در دسترس است و جواب می‌دهد",
  "stats": "آمار", "connected_time": "زمان اتصال", "switches_today": "تعویض سرور امروز", "last7": "۷ روز اخیر",
  "best_servers": "بهترین سرورها در این لحظه", "no_data": "هنوز داده‌ای نیست",
  "search_ph": "جستجوی سرور یا کشور…  (Ctrl+F)", "f_all": "همه", "f_alive": "فقط سالم",
  "back": "قبلی", "next": "بعدی", "skip": "رد کردن", "done": "شروع",
  "ob_t1": "سرورهایتان را اضافه کنید", "ob_d1": "لینک اشتراک یا لینک سرورها را بچسبانید، یا از کانفیگ‌های رایگان استفاده کنید.",
  "ob_t2": "بهترین را انتخاب کنید", "ob_d2": "یک تست بگیرید و سرور را انتخاب کنید - یا بگذارید زدگیت خودش انتخاب و جابجا کند.",
  "ob_t3": "وصل شوید", "ob_d3": "دکمه بزرگ را بزنید (Ctrl+Enter). وقتی حلقه سبز شد، محافظت فعال است.",
  "show_tutorial": "نمایش آموزش", "shortcuts_text": "میانبرها: Ctrl+Enter اتصال / قطع · Ctrl+F جستجو · Ctrl+N افزودن · Ctrl+, تنظیمات · Ctrl+I آمار · Esc بازگشت",
  "kill_switch": "کیل سوئیچ", "kill_switch_hint": "اگر اتصال قطع شد، پروکسی یا تونل سر جایش می‌ماند تا چیزی لو نرود، و خودکار بازیابی می‌شود.",
  "fast_dns": "DNS سریع و امن", "fast_dns_hint": "وقتی DNS سیستم کند یا مسموم است، نام سرورها از طریق DNS روی HTTPS حل می‌شود و نتیجه ذخیره می‌ماند.",
  "w_down": "قطع شدن سرور", "w_redial": "اتصال دوباره", "w_weak": "ناپایدار", "w_faster": "سریع‌تر", "w_manual": "دستی",
  "connect": "اتصال", "disconnect": "قطع اتصال", "connecting": "در حال اتصال…", "connected": "متصل",
  "not_connected": "متصل نیست", "servers": "سرورها", "settings": "تنظیمات", "add": "افزودن",
  "import": "ورود", "paste": "چسباندن", "cancel": "انصراف", "ok": "تأیید", "save": "ذخیره",
  "test": "تست", "dead": "خراب", "delete": "حذف", "edit": "ویرایش", "update": "به‌روزرسانی",
  "update_all": "به‌روزرسانی همه", "free_configs": "کانفیگ رایگان", "manual": "دستی",
  "download": "دانلود", "upload": "آپلود", "activity": "رویدادها", "no_events": "هنوز چیزی نیست",
  "add_title": "افزودن سرور", "add_hint": "لینک‌ها یا آدرس اشتراک را بچسبانید",
  "free_title": "کانفیگ رایگان", "free_hint": "لیست بزرگ لینک‌ها یا آدرس لیست را بچسبانید",
  "edit_title": "ویرایش اشتراک", "name": "نام", "url": "لینک", "interval": "به‌روزرسانی خودکار",
  "manual_update": "فقط دستی", "min": "{n} دقیقه", "hour": "{n} ساعت", "day": "{n} روز",
  "sec": "{n} ثانیه", "sort": "مرتب‌سازی با پینگ", "select_dead": "انتخاب خراب‌ها",
  "theme": "پوسته", "dark": "تیره", "light": "روشن", "language": "زبان",
  "mode": "حالت", "mode_system": "پروکسی سیستم", "mode_proxy": "فقط پروکسی", "mode_tun": "کل سیستم (TUN)",
  "tun": "وی‌پی‌ان کل سیستم (TUN)", "tun_hint": "همه برنامه‌ها از VPN رد می‌شوند. دسترسی ادمین لازم است.",
  "auto_switch": "تعویض هوشمند خودکار", "scan_every": "اسکن گروه هر (ثانیه)",
  "gain": "تعویض وقتی سریع‌تر بود به اندازه (٪) - فقط حالت سریع‌ترین", "switch_mode": "انتخاب سرور", "sm_stable": "پایدار - سرور سالم را نگه دار و فقط وقتی ناپایدار شد عوض کن", "sm_balanced": "متعادل - برای سرور خیلی بهتر و اثبات‌شده هم عوض کن", "sm_fast": "سریع‌ترین - همیشه به سریع‌ترین سرور برو", "tray": "با بستن پنجره در تری بماند",
  "clip_watch": "پیشنهاد ورود لینک از کلیپ‌بورد", "protocols": "باز کردن لینک‌های vless:// با Zdgate",
  "repair": "تعمیر شبکه", "bypass_ir": "سایت‌های ایرانی مستقیم", "restart_needed": "برای اعمال، Zdgate را دوباره باز کنید",
  "import_clip": "ورود", "dismiss": "بستن", "clip_banner": "لینک در کلیپ‌بورد: {kind}",
  "kind_links": "{n} سرور", "kind_sub": "اشتراک", "made_by": "Made by zeidani2027",
  "quit": "خروج", "show": "نمایش Zdgate", "used": "مصرف", "expires": "انقضا", "ping": "پینگ",
  "admin_title": "دسترسی ادمین لازم است", "admin_text": "حالت TUN دسترسی ادمین می‌خواهد. Zdgate با دسترسی ادمین دوباره باز شود؟",
  "restart_admin": "اجرای دوباره با ادمین", "delete_group_q": "این گروه حذف شود؟",
  "confirm_delete": "{n} سرور حذف شود؟", "qr": "اسکن QR", "copy_json": "کپی کانفیگ",
  "about": "درباره", "about_text": "کلاینت سریع و هوشمند VPN با تعویض خودکار سرور.",
  "version": "نسخه", "developer": "سازنده", "updated": "آخرین به‌روزرسانی",
 },
}


# ---- internet sharing (sharing.py / Share page)
S["en"].update({
  "nav_share": "Share internet", "sh_box_title": "Share", "sh_row_in": "Input", "sh_row_out": "Output", "sh_settings": "Settings",
  "sh_title": "Share · Share VPN internet", "sh_sub": "Let other devices use this VPN through a second adapter (for example a USB Wi-Fi dongle).",
  "sh_how": "How it works: one adapter brings the internet in (cable or Wi-Fi), Zdgate sends it through the VPN, and the output adapter shares that unfiltered connection. Needs TUN mode and administrator rights.",
  "sh_switch": "Sharing", "sh_in_title": "Internet comes in from", "sh_in_hint": "The connection that reaches the internet. The VPN uses it to reach its server.",
  "sh_out_title": "Share through", "sh_out_hint": "A second Wi-Fi adapter creates a hotspot; a LAN port shares over a cable.",
  "sh_scan": "Scan adapters", "sh_scanning": "Scanning…", "sh_found": "{n} adapters found",
  "sh_none_in": "No adapter with internet found", "sh_none_out": "No second adapter found - plug in the USB Wi-Fi adapter and press Scan, or use Same adapter mode",
  "sh_net": "Hotspot", "sh_ssid": "Network name (SSID)", "sh_pass": "Password (8-63 characters)",
  "sh_band": "Wi-Fi band", "sh_band_auto": "Automatic", "sh_band_low": "2.4 GHz", "sh_band_high": "5 GHz",
  "sh_gen": "New password", "sh_save": "Save", "sh_saved": "Saved", "sh_saved_restart": "Saved - the hotspot is restarting", "sh_show": "Show password", "sh_flow": "{a}  →  VPN  →  {b}",
  "sh_flow_none": "Pick the input and output adapters",
  "sh_note_wifi": "Windows decides which Wi-Fi adapter hosts the hotspot. If it picks another one, you will see a warning.",
  "k_wifi": "Wi-Fi", "k_ethernet": "LAN", "k_mobile": "Mobile", "k_vpn": "VPN", "k_virtual": "Virtual", "k_other": "Other",
  "ad_up": "connected", "ad_down": "not connected", "ad_off": "disabled", "ad_usb": "USB", "ad_internet": "has internet",
  "sh_st_off": "Off", "sh_st_waiting": "Waiting for the VPN (TUN mode)…", "sh_st_starting": "Starting…", "sh_st_stopping": "Turning off…",
  "sh_st_on_n": "On · {n} devices", "sh_st_error": "Problem",
  "sh_e_win": "Sharing works on Windows only", "sh_e_admin": "Run Zdgate as administrator",
  "sh_e_tun": "Turn on TUN mode and connect first", "sh_e_no_in": "The input adapter has no internet",
  "sh_e_no_out": "The output adapter was not found - scan again", "sh_e_same": "Input and output must be different adapters",
  "sh_e_ssid": "The network name must be 1-32 characters", "sh_e_pass": "The password must be 8-63 plain characters",
  "sh_e_start": "Could not start sharing: {err}", "sh_e_hotspot": "The hotspot did not start: {err}",
  "sh_e_ics": "Windows Internet Sharing failed: {err}", "sh_e_dropped": "The hotspot was turned off", "sh_e_cut": "The internet stopped when sharing started (the Wi-Fi reconnected and the VPN could not reach its server), so sharing was turned off and the connection was restored. Try again, or use a second Wi-Fi adapter for the hotspot.",
  "t_share_tun": "TUN mode was turned on for sharing", "sh_engine": "Hotspot engine", "sh_engine_auto": "Automatic (recommended): own engine first, the Windows hotspot if it cannot start", "sh_engine_win": "Windows Mobile Hotspot only (works with most cards)", "sh_engine_own": "Own engine: traffic goes straight into the VPN (needs a dongle with hosted-network support)", "sh_engine_hint": "The own engine makes the hotspot itself and hands out addresses itself, so what shared devices send is routed into the VPN with no help from Windows sharing. It needs a Wi-Fi driver that supports hosted network - press the button to ask Windows.", "sh_driver_check": "Check hosted-network support", "sh_driver_yes": "Windows says a Wi-Fi driver supports hosted network - the own engine can work", "sh_driver_no": "No Wi-Fi driver supports hosted network - the own engine cannot work here, use the Windows engine", "sh_driver_unknown": "Windows did not say (the text is in English only) - you can still try the own engine", "sh_e_wfd": "The Wi-Fi Direct hotspot did not start: {err}", "e_share_ap_wfd": "The hotspot is made with Wi-Fi Direct (no Windows sharing)", "e_share_ap_hosted": "The hotspot is made with the hosted network (no Windows sharing)", "sh_e_own_driver": "The Wi-Fi drivers do not support hosted network, so the own engine cannot start. Use the Windows engine", "sh_e_dhcp": "The hotspot's address server could not start: {err}", "sh_e_own_ip": "Windows would not give the hotspot adapter its address: {err}", "sh_traffic_off": "Shared devices: the counter starts after the VPN is reconnected once", "sh_dns_reset": "Set the input adapter's DNS back to automatic", "sh_dns_reset_ask": "Set the DNS of \"{name}\" back to automatic?\n\nUse this if an older Zdgate left 1.1.1.1 / 8.8.8.8 there. Any DNS you chose yourself on that adapter is replaced.", "t_dns_reset_ok": "DNS of {name} is automatic again", "t_dns_reset_fail": "Could not change the DNS of {name} (run as administrator)", "e_dns_leftover": "The DNS of {name} is 1.1.1.1 / 8.8.8.8. If you did not set that yourself, an older Zdgate left it: Share page -> Set the input adapter's DNS back to automatic", "e_hotspot_leftover": "A Windows hotspot is still running. It shares your Wi-Fi radio and can slow the VPN; turn it off in Windows or press Repair network if it is not wanted", "e_share_radios_on": "A Wi-Fi radio was off and has been switched on; the hotspot is tried again", "e_share_builtin": "The USB Wi-Fi adapter could not host the hotspot, so {name} hosts it (and stays connected to your Wi-Fi). The other Wi-Fi adapters stay off until sharing stops", "e_share_own_fallback": "The own engine could not start ({why}); the Windows hotspot is used instead", "e_share_own_on": "Own hotspot engine is running (the PC is {ip} for the devices)", "e_share_dns_direct": "The DNS helper could not start; devices use 1.1.1.1 through the VPN instead", "e_share_dhcp_any": "Devices joined but got no answer: the address server now listens on every address (only the hotspot's devices are answered)", "e_share_no_dhcp": "Devices joined the hotspot but still never asked for an address; try the Windows engine", "sh_traffic_n": "Shared devices: {n} connections went through the VPN (last one {s} s ago)", "sh_traffic_none": "Shared devices: no traffic through the VPN seen yet - open a site on the device", "rep_copy": "Copy all", "rep_save": "Save as file", "rep_close": "Close", "rep_copied": "Copied", "rep_saved": "Saved", "rep_log": "Activity log", "report": "Report", "report_srv": "Connection report for this server", "rep_conn": "Connection report", "rep_conn_hint": "Checking step by step - this can take a few minutes. You can close this window: the checks go on and it comes back when they end. When it ends the whole report is copied: paste it to get help. It is also saved as connection-report.txt in the Zdgate data folder (%APPDATA%\\ZGate).", "rep_conn_done": "Done - the whole report is copied", "t_rep_busy": "A connection report is already running", "sh_src": "What the hotspot shares", "sh_src_tun": "The VPN tunnel (recommended)", "sh_src_in": "The Wi-Fi / LAN connection", "sh_src_hint": "The tunnel makes Windows send the shared devices' traffic through the VPN. If the shared devices connect but have no internet, choose the other option.", "e_share_via_tunnel": "The hotspot shares the VPN tunnel", "e_share_via_input": "The hotspot shares the input connection, not the tunnel (tunnel: {why})", "sh_proxy_info": "If a device does not go through the VPN on its own, set a manual HTTP proxy on it: address {ip}  port {port}", "sh_same": "Same adapter mode: one Wi-Fi adapter receives and shares", "sh_same_hint": "One Wi-Fi adapter connects to your Wi-Fi and also makes the hotspot (both engines work). Speed is roughly halved and Windows chooses the channel (the hotspot uses the same one). It only works if the Wi-Fi driver supports it - many new cards, like Intel AX201, do. If the internet drops while sharing starts, Zdgate repairs the routes, or turns sharing off and restores the connection.", "sh_same_hint_short": "Same adapter as the input", "sh_same_out": "Same adapter as the input", "sh_e_same_wifi": "Same adapter mode needs a Wi-Fi adapter as the input", "sh_e_same_fail": "This Wi-Fi adapter could not share and stay connected at the same time: {err}", "e_share_dirty": "Sharing left a change behind (DNS). Run Zdgate as administrator or press Repair network", "sh_dns": "Also change the DNS of the input adapter (advanced)", "sh_dns_hint": "Usually not needed: shared devices already get correct DNS answers through the VPN. If you turn this on, the input adapter's DNS is temporarily set to 1.1.1.1 / 8.8.8.8 and put back when sharing stops.", "e_share_routes": "The tunnel routes had been removed by Windows and were restored", "e_share_dns_helper": "The DNS helper for shared devices could not start (port 53 busy or blocked); blocked sites may not open on them", "sh_probe": "Test connection", "sh_probing": "Testing…", "sh_probe_done": "The full report is copied - paste it to get help. Press Show Details to read it.", "e_share_dns": "Could not point DNS at the VPN; some blocked sites may not open on shared devices", "tun_test": "Test TUN", "tun_testing": "Testing…", "tun_report_copied": "TUN report copied - paste it to get help. Press Show Details to read it.", "e_share_tun_off": "TUN did not start, so TUN mode and Share were turned off - the VPN works normally again",
  "sh_all": "Show every adapter (if one is missing)", "sh_report": "Copy report", "sh_scan_fail": "No adapters found - press Copy report", "t_report_copied": "Report copied",
  "e_share_on": "Sharing started on {name}", "e_share_off": "Sharing stopped",
  "e_share_fail": "Sharing failed: {err}",
  "e_share_wrong": "Windows hosted the hotspot on {name}, not {want}",
  "e_share_input_differs": "The VPN does not use {name} as its internet input",
})
S["fa"].update({
  "nav_share": "اشتراک اینترنت", "sh_box_title": "Share", "sh_row_in": "ورودی", "sh_row_out": "خروجی", "sh_settings": "تنظیمات",
  "sh_title": "Share · اشتراک اینترنت آزاد", "sh_sub": "با یک کارت شبکه‌ی دوم (مثلاً دانگل وای‌فای USB) این VPN را به دستگاه‌های دیگر بدهید.",
  "sh_how": "روش کار: یک کارت شبکه اینترنت را می‌گیرد (کابل یا وای‌فای)، Zdgate آن را از VPN رد می‌کند و کارت خروجی همین اینترنت بدون فیلتر را پخش می‌کند. حالت TUN و دسترسی ادمین لازم است.",
  "sh_switch": "اشتراک‌گذاری", "sh_in_title": "اینترنت ورودی از", "sh_in_hint": "اتصالی که به اینترنت می‌رسد. VPN از همین مسیر به سرور وصل می‌شود.",
  "sh_out_title": "اشتراک از طریق", "sh_out_hint": "کارت وای‌فای دوم هات‌اسپات می‌سازد؛ پورت LAN با کابل اشتراک می‌گذارد.",
  "sh_scan": "اسکن کارت‌های شبکه", "sh_scanning": "در حال اسکن…", "sh_found": "{n} کارت شبکه پیدا شد",
  "sh_none_in": "کارت شبکه‌ای با اینترنت پیدا نشد", "sh_none_out": "کارت دومی پیدا نشد - دانگل USB را وصل کنید و اسکن بزنید، یا از «حالت یک کارت» استفاده کنید",
  "sh_net": "هات‌اسپات", "sh_ssid": "نام شبکه (SSID)", "sh_pass": "رمز (۸ تا ۶۳ حرف)",
  "sh_band": "باند وای‌فای", "sh_band_auto": "خودکار", "sh_band_low": "۲٫۴ گیگاهرتز", "sh_band_high": "۵ گیگاهرتز",
  "sh_gen": "رمز جدید", "sh_save": "ذخیره", "sh_saved": "ذخیره شد", "sh_saved_restart": "ذخیره شد - هات‌اسپات دوباره روشن می‌شود", "sh_show": "نمایش رمز", "sh_flow": "{a} → VPN → {b}",
  "sh_flow_none": "کارت ورودی و خروجی را انتخاب کنید",
  "sh_note_wifi": "ویندوز خودش تعیین می‌کند کدام کارت وای‌فای هات‌اسپات را بسازد. اگر کارت دیگری را برداشت، هشدار می‌بینید.",
  "k_wifi": "وای‌فای", "k_ethernet": "LAN", "k_mobile": "موبایل", "k_vpn": "VPN", "k_virtual": "مجازی", "k_other": "سایر",
  "ad_up": "متصل", "ad_down": "وصل نیست", "ad_off": "غیرفعال", "ad_usb": "USB", "ad_internet": "اینترنت دارد",
  "sh_st_off": "خاموش", "sh_st_waiting": "منتظر VPN (حالت TUN)…", "sh_st_starting": "در حال روشن شدن…", "sh_st_stopping": "در حال خاموش شدن…",
  "sh_st_on_n": "روشن · {n} دستگاه", "sh_st_error": "مشکل",
  "sh_e_win": "اشتراک فقط روی ویندوز کار می‌کند", "sh_e_admin": "Zdgate را با دسترسی ادمین اجرا کنید",
  "sh_e_tun": "اول حالت TUN را روشن و وصل شوید", "sh_e_no_in": "کارت ورودی اینترنت ندارد",
  "sh_e_no_out": "کارت خروجی پیدا نشد - دوباره اسکن کنید", "sh_e_same": "ورودی و خروجی باید دو کارت متفاوت باشند",
  "sh_e_ssid": "نام شبکه باید ۱ تا ۳۲ حرف باشد", "sh_e_pass": "رمز باید ۸ تا ۶۳ حرف ساده (انگلیسی/عدد) باشد",
  "sh_e_start": "اشتراک روشن نشد: {err}", "sh_e_hotspot": "هات‌اسپات روشن نشد: {err}",
  "sh_e_ics": "اشتراک اینترنت ویندوز خطا داد: {err}", "sh_e_dropped": "هات‌اسپات خاموش شد", "sh_e_cut": "با روشن‌شدن اشتراک اینترنت قطع شد (وای‌فای دوباره وصل شد و VPN به سرورش نرسید)، پس اشتراک خاموش شد و اتصال برگشت. دوباره امتحان کنید یا برای هات‌اسپات یک کارت وای‌فای دوم بگذارید.",
  "t_share_tun": "برای اشتراک، حالت TUN روشن شد", "sh_engine": "موتور هات‌اسپات", "sh_engine_auto": "خودکار (پیشنهادی): اول موتور شخصی، اگر نشد هات‌اسپات ویندوز", "sh_engine_win": "فقط هات‌اسپات ویندوز (با بیشتر کارت‌ها کار می‌کند)", "sh_engine_own": "موتور شخصی: ترافیک مستقیم وارد VPN می‌شود (دانگل با پشتیبانی hosted network لازم است)", "sh_engine_hint": "موتور شخصی خودش هات‌اسپات می‌سازد و خودش آدرس می‌دهد، پس ترافیک دستگاه‌ها بدون کمک اشتراک ویندوز مستقیم وارد VPN می‌شود. به درایور وای‌فایی نیاز دارد که hosted network را پشتیبانی کند؛ با دکمه از ویندوز بپرسید.", "sh_driver_check": "بررسی پشتیبانی hosted network", "sh_driver_yes": "ویندوز می‌گوید یک درایور وای‌فای hosted network را پشتیبانی می‌کند - موتور شخصی می‌تواند کار کند", "sh_driver_no": "هیچ درایور وای‌فایی hosted network را پشتیبانی نمی‌کند - موتور شخصی اینجا کار نمی‌کند، موتور ویندوز را بگذارید", "sh_driver_unknown": "ویندوز نگفت (متن فقط انگلیسی خوانده می‌شود) - باز هم می‌توانید موتور شخصی را امتحان کنید", "sh_e_wfd": "هات‌اسپات Wi-Fi Direct روشن نشد: {err}", "e_share_ap_wfd": "هات‌اسپات با Wi-Fi Direct ساخته شد (بدون اشتراک ویندوز)", "e_share_ap_hosted": "هات‌اسپات با hosted network ساخته شد (بدون اشتراک ویندوز)", "sh_e_own_driver": "درایورهای وای‌فای hosted network را پشتیبانی نمی‌کنند، پس موتور شخصی شروع نمی‌شود. موتور ویندوز را بگذارید", "sh_e_dhcp": "سرور آدرس هات‌اسپات روشن نشد: {err}", "sh_e_own_ip": "ویندوز به کارت هات‌اسپات آدرس نداد: {err}", "sh_traffic_off": "دستگاه‌های وصل‌شده: شمارنده بعد از یک بار قطع و وصل VPN شروع می‌شود", "sh_dns_reset": "DNS کارت ورودی را به خودکار برگردان", "sh_dns_reset_ask": "DNS «{name}» به خودکار برگردد؟\n\nاگر نسخه‌ی قدیمی‌تر Zdgate روی آن 1.1.1.1 / 8.8.8.8 گذاشته این کار را بکنید. هر DNS که خودتان روی آن کارت گذاشته‌اید جایگزین می‌شود.", "t_dns_reset_ok": "DNS کارت {name} دوباره خودکار شد", "t_dns_reset_fail": "DNS کارت {name} عوض نشد (برنامه را با ادمین اجرا کنید)", "e_dns_leftover": "DNS کارت {name} روی 1.1.1.1 / 8.8.8.8 است. اگر خودتان نگذاشته‌اید، نسخه‌ی قدیمی‌تر Zdgate جا گذاشته: صفحه‌ی Share ← «DNS کارت ورودی را به خودکار برگردان»", "e_hotspot_leftover": "یک هات‌اسپات ویندوز هنوز روشن است. رادیوی وای‌فای شما را شریک می‌شود و ممکن است VPN را کند کند؛ اگر لازم نیست در ویندوز خاموشش کنید یا «تعمیر شبکه» را بزنید", "e_share_radios_on": "رادیوی وای‌فای خاموش بود و روشن شد؛ هات‌اسپات دوباره امتحان می‌شود", "e_share_builtin": "دانگل وای‌فای نتوانست هات‌اسپات بسازد، پس {name} آن را می‌سازد (و به وای‌فای شما وصل می‌ماند). کارت‌های وای‌فای دیگر تا پایان اشتراک خاموش می‌مانند", "e_share_own_fallback": "موتور شخصی روشن نشد ({why})؛ به‌جایش هات‌اسپات ویندوز استفاده شد", "e_share_own_on": "موتور شخصی هات‌اسپات روشن است (آدرس PC برای دستگاه‌ها {ip})", "e_share_dns_direct": "دستیار DNS روشن نشد؛ دستگاه‌ها به‌جایش از 1.1.1.1 از راه VPN می‌پرسند", "e_share_dhcp_any": "دستگاه‌ها وصل شدند ولی جوابی نگرفتند: سرور آدرس حالا روی همه‌ی آدرس‌ها گوش می‌دهد (فقط به دستگاه‌های هات‌اسپات جواب می‌دهد)", "e_share_no_dhcp": "دستگاه‌ها به هات‌اسپات وصل شدند ولی هنوز آدرس نخواستند؛ موتور ویندوز را امتحان کنید", "sh_traffic_n": "دستگاه‌های وصل‌شده: {n} اتصال از VPN رد شده (آخرین {s} ثانیه پیش)", "sh_traffic_none": "دستگاه‌های وصل‌شده: هنوز ترافیکی از VPN دیده نشده - در دستگاه یک سایت باز کنید", "rep_copy": "کپی همه", "rep_save": "ذخیره در فایل", "rep_close": "بستن", "rep_copied": "کپی شد", "rep_saved": "ذخیره شد", "rep_log": "لاگ رویدادها", "report": "گزارش", "report_srv": "گزارش اتصال این سرور", "rep_conn": "گزارش اتصال", "rep_conn_hint": "مرحله‌به‌مرحله بررسی می‌شود و ممکن است چند دقیقه طول بکشد. می‌توانید این پنجره را ببندید: بررسی ادامه می‌دهد و با پایان کار دوباره باز می‌شود. وقتی تمام شد کل گزارش کپی می‌شود: آن را بفرستید. همچنین در پوشه‌ی داده‌ی Zdgate با نام connection-report.txt ذخیره می‌شود (%APPDATA%\\ZGate).", "rep_conn_done": "تمام شد - کل گزارش کپی شد", "t_rep_busy": "یک گزارش اتصال هنوز در حال اجراست", "sh_src": "هات‌اسپات چه چیزی را پخش کند", "sh_src_tun": "تونل VPN (پیشنهادی)", "sh_src_in": "اتصال Wi-Fi یا LAN", "sh_src_hint": "با تونل، ویندوز ترافیک دستگاه‌های وصل‌شده را از VPN می‌فرستد. اگر دستگاه‌ها وصل می‌شوند ولی اینترنت ندارند، گزینه‌ی دیگر را انتخاب کنید.", "e_share_via_tunnel": "هات‌اسپات روی تونل VPN ساخته شد", "e_share_via_input": "هات‌اسپات روی اتصال ورودی ساخته شد، نه تونل (تونل: {why})", "sh_proxy_info": "اگر دستگاهی خودش از VPN رد نمی‌شود، در تنظیمات Wi-Fi آن یک پروکسی دستی HTTP بگذارید: آدرس {ip}  پورت {port}", "sh_same": "حالت یک کارت: همان وای‌فای هم می‌گیرد هم پخش می‌کند", "sh_same_hint": "یک کارت وای‌فای هم به وای‌فای شما وصل است و هم هات‌اسپات می‌سازد (هر دو موتور کار می‌کنند). سرعت تقریباً نصف می‌شود و ویندوز کانال را تعیین می‌کند (هات‌اسپات همان کانال را دارد). فقط اگر درایور کارت پشتیبانی کند کار می‌کند؛ بسیاری از کارت‌های جدید مثل Intel AX201 پشتیبانی می‌کنند. اگر با شروع اشتراک اینترنت قطع شود، Zdgate مسیرها را درست می‌کند یا اشتراک را خاموش و اتصال را برمی‌گرداند.", "sh_same_hint_short": "همان کارت ورودی", "sh_same_out": "همان کارت ورودی", "sh_e_same_wifi": "حالت یک کارت فقط با کارت وای‌فای به‌عنوان ورودی کار می‌کند", "sh_e_same_fail": "این کارت وای‌فای نتوانست هم‌زمان وصل بماند و اشتراک بدهد: {err}", "e_share_dirty": "Share یک تغییر (DNS) را جا گذاشته است. برنامه را با ادمین اجرا کنید یا «تعمیر شبکه» را بزنید", "sh_dns": "DNS کارت ورودی را هم عوض کن (پیشرفته)", "sh_dns_hint": "معمولاً لازم نیست: دستگاه‌های وصل‌شده جواب DNS درست را از راه VPN می‌گیرند. اگر روشنش کنید، DNS کارت ورودی موقتاً روی 1.1.1.1 و 8.8.8.8 می‌رود و با پایان اشتراک برمی‌گردد.", "e_share_routes": "ویندوز مسیرهای تونل را پاک کرده بود و دوباره برگردانده شدند", "e_share_dns_helper": "دستیار DNS برای دستگاه‌های وصل‌شده روشن نشد (پورت ۵۳ مشغول یا بسته است)؛ ممکن است سایت‌های بسته روی آن‌ها باز نشوند", "sh_probe": "تست اتصال", "sh_probing": "در حال تست…", "sh_probe_done": "گزارش کامل کپی شد - برای گرفتن کمک آن را بفرستید. برای خواندنش Show Details را بزنید.", "e_share_dns": "DNS روی VPN تنظیم نشد؛ ممکن است بعضی سایت‌های بسته روی دستگاه‌های وصل‌شده باز نشوند", "tun_test": "تست TUN", "tun_testing": "در حال تست…", "tun_report_copied": "گزارش TUN کپی شد - برای گرفتن کمک آن را بفرستید. برای خواندنش Show Details را بزنید.", "e_share_tun_off": "TUN بالا نیامد؛ حالت TUN و Share خاموش شدند و VPN دوباره عادی کار می‌کند",
  "sh_all": "نمایش همه‌ی کارت‌ها (اگر کارتی دیده نمی‌شود)", "sh_report": "کپی گزارش", "sh_scan_fail": "کارتی پیدا نشد - «کپی گزارش» را بزنید", "t_report_copied": "گزارش کپی شد",
  "e_share_on": "اشتراک روی {name} روشن شد", "e_share_off": "اشتراک خاموش شد",
  "e_share_fail": "اشتراک انجام نشد: {err}",
  "e_share_wrong": "ویندوز هات‌اسپات را روی {name} ساخت، نه {want}",
  "e_share_input_differs": "VPN از {name} به‌عنوان ورودی اینترنت استفاده نمی‌کند",
})


def set_lang(l):
    global LANG
    LANG = l if l in S else "fa"


def has(key):
    return key in S.get(LANG, S["en"]) or key in S["en"]


def is_rtl():
    return LANG in RTL


def tr(key, **kw):
    s = S.get(LANG, S["en"]).get(key) or S["en"].get(key) or key
    try:
        return s.format(**kw)
    except Exception:
        return s


def check(*files):
    """Every placeholder / key used in code must exist in both languages."""
    problems = []
    for k in S["en"]:
        if k not in S["fa"]:
            problems.append("missing fa: " + k)
    for k in S["fa"]:
        if k not in S["en"]:
            problems.append("missing en: " + k)
    for k, v in S["en"].items():
        if k in S["fa"] and set(re.findall(r"{(\w+)}", v)) != set(re.findall(r"{(\w+)}", S["fa"][k])):
            problems.append("placeholders differ: " + k)
    for f in files:
        txt = open(f, encoding="utf-8").read()
        for k in set(re.findall(r'(?:say|event|tr|T)\(\s*"([a-z_]+)"', txt)):
            if k not in S["en"]:
                problems.append("%s uses unknown key %s" % (f, k))
    return problems


if __name__ == "__main__":
    import sys
    p = check(*sys.argv[1:])
    print("\n".join(p) or "i18n ok")
    sys.exit(1 if p else 0)

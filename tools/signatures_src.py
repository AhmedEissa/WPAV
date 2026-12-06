# -*- coding: utf-8 -*-
"""
Readable source of the WPAV malware signatures.

build.py encodes every pattern (base64) into wpav/data/signatures.json, so the
plugin itself never contains plain malware-looking strings that host malware
scanners could flag. Patterns are PCRE (PHP preg_*) with ~ delimiters.

Fields:
  id     unique id
  name   short, generic description shown to the site owner
  sev    critical | high | medium | low
  score  risk contribution 0-100
  auto   1 = precise enough to quarantine automatically (in "auto" mode)
  t      targets: php, js, html, htaccess, ini, db, any
  p      the pattern
"""

VERSION = "2026.12.06"

# Shared fragments ---------------------------------------------------------
NOT_METHOD = r"(?<![\w>:$])"            # not ->name, ::name, $name or a longer word
REQ = r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b"
REQ_NOSRV = r"\$_(?:GET|POST|REQUEST|COOKIE)\b"
DECODERS = r"(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|convert_uudecode|hex2bin|rawurldecode|urldecode)"
EXEC_FN = r"(?:eval|assert|system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec|create_function)"
SECURITY_PREPEND = r"(?:wordfence-waf|wordfence|ninjafirewall|malcare|sucuri|aios|wp-firewall|bbq|shieldsecurity|wpcerber)"

SIGNATURES = [
    # ---------------------------------------------------------------- PHP
    {
        "id": "WPAV-PHP-001", "name": "Executes hidden (decoded) code", "sev": "critical", "score": 90, "auto": 1,
        "t": ["php", "db"],
        "p": r"~" + NOT_METHOD + r"(?:eval|assert)\s*\(\s*(?:@\s*)?" + DECODERS + r"\s*\(~i",
    },
    {
        "id": "WPAV-PHP-002", "name": "Executes code downloaded from the internet", "sev": "critical", "score": 90, "auto": 1,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"(?:eval|assert)\s*\(\s*(?:@\s*)?(?:file_get_contents|wp_remote_retrieve_body|curl_exec|stream_get_contents)\s*\(~i",
    },
    {
        "id": "WPAV-PHP-003", "name": "Runs code or commands sent by a visitor (web shell)", "sev": "critical", "score": 95, "auto": 1,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + EXEC_FN + r"\s*\(\s*(?:@\s*)?(?:(?:stripslashes|trim|" + DECODERS[3:-1] + r")\s*\(\s*)*" + REQ + r"~i",
    },
    {
        "id": "WPAV-PHP-004", "name": "Calls a function named by the visitor (web shell)", "sev": "critical", "score": 95, "auto": 1,
        "t": ["php"],
        "p": r"~@?\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\s*\[\s*['\"]?[\w-]*['\"]?\s*\]\s*\(~i",
    },
    {
        "id": "WPAV-PHP-005", "name": "Shell command built from visitor input", "sev": "high", "score": 70, "auto": 0,
        "t": ["php"],
        "p": r"~`[^`\r\n]{0,40}\$_(?:GET|POST|REQUEST|COOKIE)\b[^`\r\n]{0,80}`~",
    },
    {
        "id": "WPAV-PHP-006", "name": "Includes a file chosen by the visitor", "sev": "critical", "score": 90, "auto": 1,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"(?:include|require)(?:_once)?\s*\(?\s*(?:@\s*)?" + REQ_NOSRV + r"~i",
    },
    {
        "id": "WPAV-PHP-007", "name": "Loads PHP code from an image or backup file", "sev": "high", "score": 70, "auto": 0,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"(?:include|require)(?:_once)?\s*\(?\s*['\"][^'\"\r\n]{0,250}\.(?:ico|png|jpe?g|gif|webp|bmp|bak|swp|tmp|log)['\"]~i",
    },
    {
        "id": "WPAV-PHP-008", "name": "Includes a file through an encoded path", "sev": "critical", "score": 90, "auto": 1,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"(?:include|require)(?:_once)?\s*\(?\s*['\"](?:\\(?:[0-7]{3}|x[0-9a-fA-F]{2})){4,}~i",
    },
    {
        "id": "WPAV-PHP-009", "name": "Variable name hidden with escape codes", "sev": "critical", "score": 85, "auto": 1,
        "t": ["php"],
        "p": r"~\$\{\s*['\"](?:\\(?:x[0-9a-fA-F]{2}|[0-7]{3})){3,}~",
    },
    {
        "id": "WPAV-PHP-010", "name": "Decodes a payload in several layers", "sev": "high", "score": 60, "auto": 0,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"(?:gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode)\s*\(\s*(?:base64_decode|str_rot13|strrev|gzinflate|rawurldecode)\s*\(~i",
    },
    {
        "id": "WPAV-PHP-011", "name": "Code execution through the removed /e regex modifier", "sev": "high", "score": 70, "auto": 0,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"preg_replace\s*\(\s*['\"]([^\w\s\\'\"])(?:(?!\1).){1,300}\1[imsxuADSUXJ]*e[imsxuADSUXJ]*['\"]\s*,~",
    },
    {
        "id": "WPAV-PHP-012", "name": "Function name hidden in character codes", "sev": "high", "score": 65, "auto": 0,
        "t": ["php"],
        "p": r"~(?:" + NOT_METHOD + r"chr\s*\(\s*(?:\d{2,3}|0x[0-9a-fA-F]{2})\s*\)\s*\.\s*){6,}~i",
    },
    {
        "id": "WPAV-PHP-013", "name": "Uses a code-execution function as a callback", "sev": "critical", "score": 90, "auto": 1,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"(?:array_(?:map|filter|walk(?:_recursive)?|reduce)|u[ak]?sort|call_user_func(?:_array)?|forward_static_call(?:_array)?|register_shutdown_function|register_tick_function|iterator_apply|set_error_handler|set_exception_handler|ob_start)\s*\(\s*(?:[^;]{0,120},\s*)?['\"](?:assert|eval|system|shell_exec|passthru|exec|popen|proc_open|create_function|pcntl_exec)['\"]~i",
    },
    {
        "id": "WPAV-PHP-014", "name": "Builds a function from hidden or visitor-supplied code", "sev": "critical", "score": 90, "auto": 1,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"create_function\s*\([^;]{0,200}(?:base64_decode|gzinflate|gzuncompress|str_rot13|strrev|\$_(?:GET|POST|REQUEST|COOKIE))~i",
    },
    {
        "id": "WPAV-PHP-015", "name": "Known web shell or hacking tool", "sev": "critical", "score": 95, "auto": 1,
        "t": ["php", "html"],
        "p": r"~\b(?:FilesMan|b374k|r57shell|c99shell|c100shell|IndoXploit|AnonymousFox|WSOsetcookie|wso_version|0byt3m1n1|ALFA_DATA|Leaf\s*PHPMailer|Priv8\s*Mailer|xLeet(?:Shell|\s+Shell)|Ani-Shell|SyRiAn\s*Sh3ll|PhpSpy|Sniper_SA|Locus7s)\b~i",
    },
    {
        "id": "WPAV-PHP-016", "name": "Password-protected backdoor switch", "sev": "high", "score": 70, "auto": 0,
        "t": ["php"],
        "p": r"~\bif\s*\(\s*(?:isset\s*\(\s*)?\$_(?:COOKIE|POST|GET|REQUEST|SERVER)\s*\[[^\]]{1,60}\]\s*\)?\s*(?:&&|and)\s*(?:md5|sha1|crc32|hash)\s*\(\s*\$_(?:COOKIE|POST|GET|REQUEST|SERVER)\s*\[~i",
    },
    {
        "id": "WPAV-PHP-018", "name": "Creates an administrator account", "sev": "high", "score": 75, "auto": 0,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"wp_(?:create|insert)_user\s*\((?:(?!function\b)[\s\S]){0,600}?(?:set_role\s*\(\s*['\"]administrator['\"]|['\"]role['\"]\s*=>\s*['\"]administrator['\"])~i",
    },
    {
        "id": "WPAV-PHP-019", "name": "Hides user accounts from the Users screen", "sev": "high", "score": 70, "auto": 0,
        "t": ["php"],
        "p": r"~\bquery_where\s*=\s*str_replace\s*\(\s*['\"]WHERE\s+1=1['\"]~i",
    },
    {
        "id": "WPAV-PHP-020", "name": "Removes a plugin from the Plugins screen", "sev": "medium", "score": 40, "auto": 0,
        "t": ["php"],
        "p": r"~\bunset\s*\(\s*\$\w+\s*\[\s*(?:plugin_basename\s*\(\s*__FILE__\s*\)|['\"][\w.-]+/[\w.-]+\.php['\"])\s*\]\s*\)~i",
    },
    {
        "id": "WPAV-PHP-021", "name": "Writes decoded data to a file", "sev": "medium", "score": 30, "auto": 0,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"(?:file_put_contents|fwrite|fputs)\s*\([^;]{0,200}?(?:gzinflate|gzuncompress|str_rot13|hex2bin|base64_decode)\s*\(~i",
    },
    {
        "id": "WPAV-PHP-022", "name": "File uploader that keeps the uploaded name", "sev": "medium", "score": 40, "auto": 0,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"move_uploaded_file\s*\(\s*\$_FILES\s*\[[^\]]+\]\s*\[\s*['\"]tmp_name['\"]\s*\]\s*,\s*(?:['\"][^'\"]*['\"]\s*\.\s*)?\$_FILES\s*\[[^\]]+\]\s*\[\s*['\"]name['\"]\s*\]~i",
    },
    {
        "id": "WPAV-PHP-023", "name": "Reverse shell", "sev": "critical", "score": 90, "auto": 1,
        "t": ["php"],
        "p": r"~['\"]\s*/bin/(?:ba|z|k|da)?sh\s+-i\b~i",
    },
    {
        "id": "WPAV-PHP-024", "name": "Sends e-mail built from visitor input (spam mailer)", "sev": "high", "score": 65, "auto": 0,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"mail\s*\(\s*(?:stripslashes\s*\(\s*)?\$_(?:POST|GET|REQUEST)\s*\[~i",
    },
    {
        "id": "WPAV-PHP-025", "name": "Obfuscation through the GLOBALS array", "sev": "high", "score": 65, "auto": 0,
        "t": ["php"],
        "p": r"~\$GLOBALS\s*\[\s*['\"][^'\"]{1,40}['\"]\s*\]\s*\[\s*\d+\s*\]\s*\.\s*\$GLOBALS\s*\[~",
    },
    {
        "id": "WPAV-PHP-026", "name": "Long hex-encoded string", "sev": "medium", "score": 20, "auto": 0,
        "t": ["php"],
        "p": r"~(?:\\x[0-9a-fA-F]{2}){24,}~",
    },
    {
        "id": "WPAV-PHP-027", "name": "Very long encoded data block", "sev": "low", "score": 10, "auto": 0,
        "t": ["php"],
        "p": r"~['\"][A-Za-z0-9+/]{3000,}={0,2}['\"]~",
    },
    {
        "id": "WPAV-PHP-030", "name": "Logs a visitor in from a URL parameter", "sev": "high", "score": 65, "auto": 0,
        "t": ["php"],
        "p": r"~\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,60}\][\s\S]{0,400}?" + NOT_METHOD + r"wp_set_auth_cookie\s*\(~i",
    },
    {
        "id": "WPAV-PHP-033", "name": "Known WordPress malware loader (wp-vcd family)", "sev": "critical", "score": 95, "auto": 1,
        "t": ["php"],
        "p": r"~\bwp_vcd\b|\$tmpcontent\s*=\s*@?\s*file_get_contents\s*\(\s*['\"]https?://~i",
    },
    {
        "id": "WPAV-PHP-034", "name": "Downloads remote code into a PHP file", "sev": "high", "score": 75, "auto": 0,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"(?:file_put_contents|fopen)\s*\(\s*[^;]{0,150}\.php['\"][^;]{0,200}(?:file_get_contents|curl_exec|wp_remote_retrieve_body)\s*\(\s*['\"]https?://~i",
    },
    {
        "id": "WPAV-PHP-035", "name": "Executes code hidden in image metadata", "sev": "high", "score": 70, "auto": 0,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"exif_read_data\s*\([^;]{0,200}\);[\s\S]{0,300}?" + NOT_METHOD + r"(?:eval|assert|preg_replace|create_function)\s*\(~i",
    },
    {
        "id": "WPAV-PHP-036", "name": "Executes code stored in the database", "sev": "critical", "score": 90, "auto": 1,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"(?:eval|assert)\s*\(\s*(?:@\s*)?(?:get_option|get_site_option|get_transient|get_user_meta|get_post_meta|\$wpdb\s*->\s*get_var)\s*\(~i",
    },
    {
        "id": "WPAV-PHP-037", "name": "Unserializes visitor input (object injection)", "sev": "medium", "score": 25, "auto": 0,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"unserialize\s*\(\s*(?:stripslashes\s*\(\s*)?(?:base64_decode\s*\(\s*)?\$_(?:GET|POST|REQUEST|COOKIE)\b~i",
    },
    {
        "id": "WPAV-PHP-038", "name": "Calls a variable function with visitor input", "sev": "medium", "score": 35, "auto": 0,
        "t": ["php"],
        "p": r"~(?<![\w>:])\$\w+\s*\(\s*(?:@\s*)?(?:stripslashes\s*\(\s*)?\$_(?:GET|POST|REQUEST|COOKIE)\s*\[~",
    },
    {
        "id": "WPAV-PHP-040", "name": "Function name written backwards", "sev": "critical", "score": 90, "auto": 1,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"strrev\s*\(\s*['\"](?:edoced_46esab|lave|tressa|etalfnizg|metsys|cexe_llehs|urhtssap|noitcnuf_etaerc)['\"]~i",
    },
    {
        "id": "WPAV-PHP-041", "name": "Function name hidden with ROT13", "sev": "critical", "score": 90, "auto": 1,
        "t": ["php"],
        "p": r"~" + NOT_METHOD + r"str_rot13\s*\(\s*['\"](?:onfr64_qrpbqr|riny|nffreg|tmvasyngr|flfgrz|furyy_rkrp|cnffgueh|perngr_shapgvba)['\"]~i",
    },
    {
        "id": "WPAV-PHP-043", "name": "Sends data to a Telegram bot", "sev": "medium", "score": 35, "auto": 0,
        "t": ["php", "js"],
        "p": r"~api\.telegram\.org/bot~i",
    },
    {
        "id": "WPAV-PHP-044", "name": "Reads the submitted login password", "sev": "medium", "score": 30, "auto": 0,
        "t": ["php"],
        "p": r"~\$_(?:POST|REQUEST)\s*\[\s*['\"]pwd['\"]\s*\][\s\S]{0,600}?(?:" + NOT_METHOD + r"(?:mail|wp_mail|file_put_contents|fwrite|wp_remote_post|curl_exec)\s*\()~i",
    },
    {
        "id": "WPAV-PHP-045", "name": "Disables WordPress security checks for a hidden user", "sev": "high", "score": 60, "auto": 0,
        "t": ["php"],
        "p": r"~add_(?:action|filter)\s*\(\s*['\"](?:pre_user_query|views_users)['\"][\s\S]{0,800}?user_login\s*(?:!=|<>|NOT\s+IN)~i",
    },
    # ---------------------------------------------------------------- Test
    {
        "id": "WPAV-TEST-001", "name": "WPAV test file (harmless detection test)", "sev": "critical", "score": 100, "auto": 1,
        "t": ["any"],
        "p": r"~WPAV-TEST-MALWARE-SIGNATURE-7F3A9C~",
    },
    # ---------------------------------------------------------------- JavaScript
    {
        "id": "WPAV-JS-001", "name": "Packed JavaScript", "sev": "low", "score": 10, "auto": 0,
        "t": ["js", "html", "db"],
        "p": r"~eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[rd]\s*\)~",
    },
    {
        "id": "WPAV-JS-002", "name": "Script hidden in a long character-code list", "sev": "high", "score": 60, "auto": 0,
        "t": ["js", "html", "db", "php"],
        "p": r"~String\.fromCharCode\s*\(\s*(?:\d{2,3}\s*,\s*){40,}~",
    },
    {
        "id": "WPAV-JS-003", "name": "Runs decoded JavaScript", "sev": "high", "score": 70, "auto": 0,
        "t": ["js", "html", "db", "php"],
        "p": r"~\b(?:eval|new\s+Function)\s*\(\s*(?:window\.|self\.)?(?:atob|unescape|decodeURIComponent)\s*\(~",
    },
    {
        "id": "WPAV-JS-004", "name": "Writes hidden HTML into the page", "sev": "high", "score": 60, "auto": 0,
        "t": ["js", "html", "db", "php"],
        "p": r"~document\.write\s*\(\s*(?:unescape|decodeURIComponent|atob)\s*\(~i",
    },
    {
        "id": "WPAV-JS-005", "name": "Invisible iframe", "sev": "high", "score": 60, "auto": 0,
        "t": ["html", "db", "php"],
        "p": r"~<iframe\b(?![^>]*(?:googletagmanager\.com|doubleclick\.net|youtube\.com|youtube-nocookie\.com|vimeo\.com))[^>]{0,300}?(?:\bwidth\s*=\s*['\"]?[01]['\"\s>]|\bheight\s*=\s*['\"]?[01]['\"\s>]|display\s*:\s*none|visibility\s*:\s*hidden)~i",
    },
    {
        "id": "WPAV-JS-007", "name": "Loads a script from a hidden address", "sev": "high", "score": 70, "auto": 0,
        "t": ["js", "html", "db", "php"],
        "p": r"~createElement\s*\(\s*['\"]script['\"]\s*\)[\s\S]{0,300}?\.src\s*=\s*(?:window\.)?(?:atob|String\.fromCharCode|unescape|decodeURIComponent)\s*\(~i",
    },
    {
        "id": "WPAV-JS-009", "name": "Redirects visitors coming from search engines", "sev": "medium", "score": 45, "auto": 0,
        "t": ["js", "html", "db"],
        "p": r"~document\.referrer[\s\S]{0,200}?(?:google|bing|yahoo|yandex)[\s\S]{0,300}?(?:window|document|top|self)\.location(?:\.href)?\s*=~i",
    },
    # ---------------------------------------------------------------- Database
    {
        "id": "WPAV-DB-001", "name": "Script tag containing obfuscated code", "sev": "high", "score": 70, "auto": 0,
        "t": ["db", "html"],
        "p": r"~<script\b[^>]*>[^<]{0,300}?(?:\beval\s*\(|String\.fromCharCode|\batob\s*\(|document\.write\s*\(\s*unescape|\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2})~i",
    },
    {
        "id": "WPAV-DB-002", "name": "Script loaded from a raw IP address", "sev": "medium", "score": 45, "auto": 0,
        "t": ["db", "html"],
        "p": r"~<script\b[^>]*\bsrc\s*=\s*['\"]?(?:https?:)?//\d{1,3}(?:\.\d{1,3}){3}~i",
    },
    # ---------------------------------------------------------------- .htaccess
    {
        "id": "WPAV-HT-001", "name": "Forces PHP code into every page (prepend/append)", "sev": "high", "score": 75, "auto": 0,
        "t": ["htaccess"],
        "p": r"~\bphp_value\s+auto_(?:prepend|append)_file\s+(?!['\"]?[^\r\n'\"]*" + SECURITY_PREPEND + r")~i",
    },
    {
        "id": "WPAV-HT-002", "name": "Makes images or text files run as PHP", "sev": "critical", "score": 90, "auto": 1,
        "t": ["htaccess"],
        "p": r"~\b(?:AddHandler|AddType|SetHandler)\s+(?:application/x-httpd-(?:php|ea-php)[\w.-]*|php\d?-script|x-httpd-php[\w.-]*)\s+[^\r\n]*\.(?:jpe?g|png|gif|ico|txt|css|js|bmp|webp|svg|html?)\b~i",
    },
    {
        "id": "WPAV-HT-003", "name": "Redirects visitors coming from search engines", "sev": "high", "score": 70, "auto": 0,
        "t": ["htaccess"],
        "p": r"~RewriteCond\s+%\{HTTP_REFERER\}[^\r\n]*(?:google|bing|yahoo|yandex|baidu|aol|ask)[^\r\n]*[\r\n]+(?:[^\r\n]*[\r\n]+){0,6}?\s*RewriteRule\s+[^\r\n]*https?://~i",
    },
    {
        "id": "WPAV-HT-004", "name": "Redirects mobile visitors to another site", "sev": "medium", "score": 45, "auto": 0,
        "t": ["htaccess"],
        "p": r"~RewriteCond\s+%\{HTTP_USER_AGENT\}[^\r\n]*(?:android|iphone|mobile|ipad|blackberry)[^\r\n]*[\r\n]+(?:[^\r\n]*[\r\n]+){0,6}?\s*RewriteRule\s+[^\r\n]*https?://~i",
    },
    {
        "id": "WPAV-HT-005", "name": "Allows only specific PHP files to run (malware lock)", "sev": "high", "score": 75, "auto": 1,
        "t": ["htaccess"],
        "p": r"~<FilesMatch\s+['\"]?\^\((?:[\w.-]+\|)+[\w.-]+\)\$['\"]?\s*>\s*(?:Order\s+allow\s*,\s*deny\s+Allow\s+from\s+all|Require\s+all\s+granted)~i",
    },
    {
        "id": "WPAV-HT-006", "name": "Blocks all PHP files (malware lock)", "sev": "high", "score": 75, "auto": 1,
        "t": ["htaccess"],
        "p": r"~<FilesMatch\s+['\"](?:\.\((?:py\|exe\|php|php\|py\|exe)\)\$|[^'\"\r\n]*\|suspected\)\$)['\"]\s*>~i",
    },
    {
        "id": "WPAV-HT-007", "name": "Sends error pages to an external site", "sev": "medium", "score": 35, "auto": 0,
        "t": ["htaccess"],
        "p": r"~^\s*ErrorDocument\s+(?:404|403|500)\s+https?://~im",
    },
    # ---------------------------------------------------------------- php.ini / .user.ini
    {
        "id": "WPAV-INI-001", "name": "Forces PHP code into every page (prepend/append)", "sev": "high", "score": 75, "auto": 0,
        "t": ["ini"],
        "p": r"~^\s*auto_(?:prepend|append)_file\s*=\s*(?!['\"]?[^\r\n'\"]*" + SECURITY_PREPEND + r")['\"]?\S~im",
    },
    {
        "id": "WPAV-INI-002", "name": "Allows including remote code", "sev": "high", "score": 60, "auto": 0,
        "t": ["ini", "htaccess"],
        "p": r"~\ballow_url_include\s*=?\s*['\"]?(?:on|1|true)\b~i",
    },
    # ---------------------------------------------------------------- HTML
    {
        "id": "WPAV-HTML-001", "name": "Page with a password form (possible phishing)", "sev": "medium", "score": 40, "auto": 0,
        "t": ["html"],
        "p": r"~<input\b[^>]*\btype\s*=\s*['\"]?password~i",
    },
    {
        "id": "WPAV-HTML-002", "name": "Instant redirect to another site", "sev": "low", "score": 15, "auto": 0,
        "t": ["html", "db"],
        "p": r"~<meta\s+http-equiv\s*=\s*['\"]?refresh['\"]?[^>]*url\s*=\s*['\"]?https?://~i",
    },
]

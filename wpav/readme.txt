=== AppOne Antivirus with AI Support for WordPress ===
Contributors: wpav
Tags: security, malware, antivirus, malware scanner, ai
Requires at least: 5.8
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 1.0.2
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Finds and removes malware, verifies every file against the official originals, explains suspicious code with Claude AI and stops unauthorized administrator accounts.

== Description ==

AppOne Antivirus with AI Support for WordPress (WPAV for short) is built for sites that were hacked and must stay clean.

* **File integrity:** every WordPress core file is compared with the official checksums, plugins and themes from WordPress.org with their official releases. Modified, unknown and missing files are reported.
* **Malware detection:** signatures plus a PHP code analyser that reads the structure of the code, so obfuscated backdoors, web shells, loaders hidden in images and code that creates administrator accounts are found.
* **Claude AI:** suspicious files (or only the changes in modified official files) are sent to Claude with your own Anthropic API key. Claude explains in plain language what the code does, how sure it is and which lines are malicious.
* **Automatic clean-up:** malware is quarantined, modified official files are restored, injected lines are removed. Everything is backed up, can be undone, and automatic fixes are rolled back if the site stops responding.
* **Database:** injected scripts and redirects in posts and settings, known malware options.
* **Administrator accounts:** a signed list of approved administrators. Accounts that nobody approved are deleted or locked the moment they appear, including accounts inserted directly into the database.
* **Settings guard, login lockouts, hardening:** blocks PHP in uploads, turns off the file editor and XML-RPC attacks, hides usernames, enforces strong administrator passwords.
* **E-mails:** immediate alerts, weekly or daily health reports, flood protection.
* **Tools:** change the WordPress security keys safely, sign everyone out, remove application passwords, self-test, CSV export.

== Installation ==

1. Upload the ZIP in Plugins → Add New → Upload Plugin and activate it.
2. The first full scan starts in the background within a few minutes; you get an e-mail with the result.
3. Check WPAV → Accounts and delete any administrator account you do not know.
4. Optional: connect Claude. Sign in to the Claude Console (platform.claude.com), add billing, create a key under Settings → API keys and paste it into WPAV → Settings → Claude AI. Click "Test connection". Alternatively define `WPAV_ANTHROPIC_API_KEY` in wp-config.php.

== Frequently Asked Questions ==

= Do I need Claude? =

No. Without an API key WPAV still uses official checksums, malware signatures and its own PHP code analysis. Claude adds a second opinion in plain language and makes automatic removal of injected code possible.

= What does Claude cost? =

Anthropic bills the owner of the API key directly; WPAV adds no fees. Only files WPAV flags are sent, and a file is never analysed twice. One analysis usually costs a few US cents. Set a monthly budget in Settings → Claude AI.

= Is my API key safe? =

It is stored encrypted with a key derived from your site's secret keys, never displayed again (only the first and last characters) and never written to logs. You can also keep it in wp-config.php instead of the database.

= Will it break my site? =

Fixes are backed up and can be undone from the Issues screen. Automatic fixes are checked: if the site stops responding, they are rolled back. "Report only" mode changes nothing.

= Does it work on nginx? =

Yes. Only the rule that blocks PHP in the uploads folder is written as .htaccess; on nginx ask your host to add the rule shown in the plugin README.

== External services ==

WPAV connects to these services:

* **WordPress.org API (api.wordpress.org, downloads.wordpress.org):** on each scan the WordPress version and the slugs and versions of installed plugins and themes are sent to download official checksums and, when a file must be restored, the original files. [WordPress.org privacy policy](https://wordpress.org/about/privacy/).
* **Anthropic Claude API (api.anthropic.com):** only if the site owner adds an Anthropic API key. For each file WPAV flags as suspicious, the file content (or only its changes compared with the official original), its path relative to the WordPress folder and WPAV's findings are sent. Passwords and keys inside the code are replaced with "[redacted by WPAV]" first. If the plain-language report summary is enabled, report counts, issue types and file paths are sent. No posts, pages, comments, user names, e-mail or IP addresses are sent. [Anthropic Commercial Terms](https://www.anthropic.com/legal/commercial-terms), [Anthropic Privacy Policy](https://www.anthropic.com/legal/privacy).

== Copyright ==

[©Copyright 2026, AppOne Microservices UK Limited.](https://app-one.co.uk)

AppOne Antivirus with AI Support for WordPress (WPAV) is free software, released under the GNU General Public License version 2 or later. It is an independent product of AppOne Microservices UK Limited and is not affiliated with or endorsed by the WordPress Foundation, WordPress.org or Anthropic. WordPress is a trademark of the WordPress Foundation; Claude is a trademark of Anthropic.

== Changelog ==

= 1.0.2 =
* Change: the plugin is now called "AppOne Antivirus with AI Support for WordPress". WPAV stays its short name in the menu, on its screens and in its e-mails.
* Change: a new logo, which no longer uses the WordPress logo, on the WPAV screens and in the e-mails. It is shown a little larger so the longer name stays readable.
* Change: the readme states that the plugin is an independent product of AppOne Microservices UK Limited, not affiliated with or endorsed by the WordPress Foundation, WordPress.org or Anthropic.

= 1.0.1 =
* New: the "WPAV – Website health" card on the WordPress Dashboard for administrators: health score, open issues per severity, the last full scan, up to three things to do and the threats dealt with so far.
* New: "©Copyright 2026, AppOne Microservices UK Limited.", linked to https://app-one.co.uk, on the WPAV screens and in the e-mails; the Plugins screen names AppOne Microservices UK Limited as the author.
* Fix: on database servers that accept only small statements (max_allowed_packet: 1 MB in XAMPP, 4 MB by default in MySQL 5.7), caching a large official file no longer fails and drops the database connection. Such a file is kept for the current request only.
* Improvement: official files are cached as compressed bytes, a quarter to a third smaller and with much less memory in use.

= 1.0.0 =
* First release.

<p align="center"><img src="assets/images/AppOne%20Antivirus%20AI%20Protection.png" alt="AppOne Antivirus with AI Support for WordPress" width="360"></p>

# AppOne Antivirus with AI Support for WordPress

AppOne Antivirus with AI Support for WordPress (WPAV for short) is a security plugin for WordPress sites that were hacked, or that must not be hacked again. It checks every file against the official originals, reads suspicious PHP code itself and asks Claude (through the site owner's own Anthropic API key) for a second opinion, removes what is malicious, stops administrator accounts that nobody approved, and keeps the owner informed by e-mail.

- **Version:** 1.0.2 · **Requires:** WordPress 5.8+, PHP 7.4+ (8.1+ recommended) · **License:** GPL-2.0-or-later

---

## Contents

1. [What it does](#what-it-does)
2. [Installation](#installation)
3. [Connecting Claude with your own API key](#connecting-claude-with-your-own-api-key)
4. [How scanning and fixing work](#how-scanning-and-fixing-work)
5. [Administrator account protection](#administrator-account-protection)
6. [E-mails](#e-mails)
7. [Hardening and login protection](#hardening-and-login-protection)
8. [After a hack: checklist](#after-a-hack-checklist)
9. [Server notes](#server-notes)
10. [Privacy and external services](#privacy-and-external-services)
11. [Limits](#limits)
12. [Uninstalling](#uninstalling)
13. [Development](#development)

---

## What it does

| Area | What WPAV does |
| --- | --- |
| **File integrity** | Compares every WordPress core file with the official checksums from WordPress.org, and every plugin and theme from WordPress.org with its official release. Reports modified, unknown and missing files. |
| **Malware detection** | Scans PHP, JavaScript, `.htaccess`, `.user.ini` and media files with malware signatures and with a PHP code analyser that reads the code's structure (tokens), so it catches obfuscated backdoors, web shells, loaders hidden in images and code that creates administrator accounts. |
| **Claude AI analysis** | Sends suspicious files (or, for modified official files, only the changes) to Claude, which explains in plain language what the code does, how confident it is, which lines are malicious and what to do. Uses the site owner's own Anthropic API key, with a monthly budget. |
| **Automatic clean-up** | Quarantines malware, restores modified core/plugin/theme files from the official originals, removes only the injected lines Claude identified. Every change is backed up and can be undone; if the site stops responding after automatic fixes, WPAV rolls them back. |
| **Database** | Finds injected `<script>`/`<iframe>` spam and redirects in posts, post meta and options, and known malware options that reinstall malware. |
| **Accounts** | Keeps a signed list of approved administrators. A new administrator that nobody approved (created by malware, by SQL, by a vulnerable plugin) is deleted or locked the moment it appears. |
| **Settings guard** | Blocks code that tries to open registration, make new users administrators, change the admin e-mail or site address, or give roles new rights. |
| **Login protection** | Locks out addresses that keep guessing passwords (login form, XML-RPC, application passwords), same error message for wrong user and wrong password, strong passwords for administrators, alert when an administrator signs in from a new address. |
| **Hardening** | Blocks PHP in the uploads folder (and tests that the block works), turns off the file editor, XML-RPC attacks, user enumeration and application passwords, adds security headers. |
| **Monitoring** | Hourly check of the places malware is usually dropped, new/changed file detection between scans, health score, activity log. |
| **E-mails** | Immediate alerts, daily or weekly health reports with a plain-language summary, flood protection. |
| **Tools** | Change the WordPress security keys safely, sign everyone out, remove all application passwords, self-test, harmless detection test file, CSV export. |

---

## Installation

1. Download `wpav-1.0.2.zip` from the [latest release](https://github.com/AhmedEissa/WPAV/releases/latest), or build it yourself (see [Development](#development)).
2. In WordPress go to **Plugins → Add New → Upload Plugin**, choose the ZIP and click **Install Now**, then **Activate**.
3. WPAV records the administrator accounts that exist now as approved, protects the uploads folder and starts the first full scan in the background within about two minutes. You get an e-mail with the result.
4. Open **WPAV → Accounts** and check the list. If an account is not yours or your developer's, delete it there.
5. Optional but recommended: [connect Claude](#connecting-claude-with-your-own-api-key).
6. Optional: set the e-mail addresses for alerts in **WPAV → Settings → E-mails** and send a test e-mail.

> **On a site that was just hacked:** install WPAV, run a full scan from the WPAV dashboard, then work through the [checklist](#after-a-hack-checklist). The dashboard shows the same checklist and ticks steps off as they are done.

---

## Connecting Claude with your own API key

WPAV talks to Claude directly with **your** Anthropic API key. Anthropic bills the owner of the key; WPAV adds no fees and has no server of its own in between.

### Get a key

1. Sign in to the **Claude Console** at [platform.claude.com](https://platform.claude.com/) (or create an account). This is separate from a Claude.ai chat subscription: Pro or Max plans do not include API use.
2. Under **Settings → Billing**, add a payment method and buy credit. You can set a spending limit and turn on auto-reload there.
3. Open [**Settings → API keys**](https://platform.claude.com/settings/keys), click **Create Key**, name it, for example `WPAV – example.com`, and copy it (it is shown only once).

### Add it to WPAV

**In the dashboard (recommended for most users):**

1. Go to **WPAV → Settings → Claude AI**.
2. Paste the key into **API key** and click **Save changes**.
3. Click **Test connection** (free). **Test an analysis** sends a small harmless sample and costs about one US cent.

The key is stored encrypted (AES-256 with an HMAC, using a key derived from the site's own secret keys in `wp-config.php`), is never shown again (only `sk-ant-…` and the last four characters) and is never written to logs. Leave the field empty to keep the saved key; paste a new one to replace it; **Remove key** deletes it.

**In `wp-config.php` (for developers):** the key then never touches the database. Add this above the line `/* That's all, stop editing! */`:

```php
define( 'WPAV_ANTHROPIC_API_KEY', 'sk-ant-...' );
```

The settings screen then shows the key as "set in wp-config.php" and does not offer to change it.

> If the WordPress security keys are changed by hand, a key saved in the database can no longer be decrypted: WPAV says so and asks for the key again. When the keys are changed with **WPAV → Tools → Change the WordPress security keys**, WPAV re-encrypts the saved API key automatically.

### Model, budget and cost

| Setting | Default | Notes |
| --- | --- | --- |
| Model | Claude Opus 5.5 | Sonnet 5.5 costs half as much; Fable 5.2 is the most capable and costs twice as much. |
| Thoroughness | High | Higher settings let Claude think longer about heavily obfuscated code, at a higher cost. |
| Files per scan | 25 | Most severe first; the rest waits for the next scan. |
| Largest file sent | 120 KB | Bigger files are sent as an excerpt around the suspicious lines. |
| Monthly budget | US$20 | Analysis pauses when the month's estimated cost reaches it. 0 = no limit. |
| Minimum confidence to act | 75 % | Claude's verdict is used for automatic fixes only at or above this confidence. |

A file is sent to Claude only when WPAV's own checks flag it, and a file with the same content is never analysed twice. With Claude Opus 5.5 (US$4 / US$20 per million input/output tokens) one analysis typically costs between US$0.03 and US$0.20. A clean site usually costs a few cents a month; a heavily infected site can use a few dollars during the first clean-up. **Settings → Claude AI** shows this month's estimated usage and the previous months; the Claude Console shows the exact bill.

Claude's safety systems can decline to analyse some malware samples. WPAV asks the API to re-run declined requests on Anthropic's recommended fallback model; if that is declined too, the file is marked "Not analysed" and WPAV's own detection still applies.

---

## How scanning and fixing work

A full scan runs in time-boxed steps (it never hits PHP time limits and continues in the background if you close the page):

1. **Checksums** – downloads the official checksums for your WordPress version and for each plugin/theme from WordPress.org.
2. **Files** – every file is hashed and compared; content is checked with signatures and the PHP analyser; a file baseline is kept so new and changed files are reported on later scans.
3. **Missing core files**, **accounts**, **database**.
4. **Claude** – flagged files are analysed (within your limits).
5. **Fixes** – according to the mode you chose:

| Mode | What happens automatically |
| --- | --- |
| **Recommended** | Quarantine malware; restore modified WordPress, plugin and theme files from the official originals; remove injected code Claude identified with high confidence. Anything uncertain is left for you. |
| **Aggressive** | Also quarantines suspicious files and removes injected scripts from the database. For a site that keeps getting reinfected. |
| **Report only** | Nothing is changed; you get the findings and decide. |

Every fix is recorded on the **Issues** screen with an **Undo** button. Removed files, accounts and database values are kept encrypted in the **Quarantine** (for 30 days by default) and can be restored. Before and after automatic fixes WPAV checks that the site still responds, and rolls the changes back if it stopped responding.

Each issue opens a detail panel with the reason, the matched patterns, the suspicious lines highlighted (or a diff against the official file) and Claude's explanation.

Scheduled scans run daily by default (hourly, twice daily, weekly or manual are possible). Between scans an hourly check looks at the PHP files where malware usually appears (the WordPress folder and `wp-content` top levels, `wp-admin`, `wp-includes`, must-use plugins and the uploads folder) and starts a scan as soon as one is new or changed.

---

## Administrator account protection

Hackers almost always leave an administrator account behind, often re-created by a backdoor after it is deleted.

- On activation, the existing administrators are recorded as **approved** in a list signed with the site's secret keys, so a list edited directly in the database is detected.
- A new account with administrator-level rights that is not on the list is handled the moment it is created or promoted: **deleted** (default; a copy is kept in the quarantine and accounts that own content are locked instead), **locked** (no rights, signed out) or only **reported**.
- Accounts inserted directly with SQL (no WordPress code runs) are caught by the hourly account check.
- When untrusted code demotes an approved administrator or changes its e-mail address, WPAV changes it back. When it deletes one, WPAV keeps a copy in the quarantine so the account can be restored with one click.
- The alert names where the account came from: IP address, request and the files that were running. Those files are the likely backdoor and are flagged for analysis.
- Only approved administrators can change WPAV's settings or approve accounts.

New legitimate administrators are approved in **WPAV → Accounts**.

---

## E-mails

| E-mail | When |
| --- | --- |
| Threat alert | Malware found or fixed, re-infection, blocked settings change. |
| Account alert | Unapproved administrator stopped, account tampering. |
| New sign-in address | An administrator signed in from an IP address not seen before (can be turned off). |
| Lockouts | Off by default; can be frequent on busy sites. |
| Health report | Weekly (default) or daily: health score, issues, fixes, updates waiting, Claude usage and an optional plain-language summary written by Claude. |
| Deactivation | Always: WPAV was switched off (an attacker would do this first). |

At most 10 e-mails an hour are sent (plus 5 for critical alerts); the rest is combined into a digest. E-mails use the site's mail settings; if they do not arrive, install an SMTP plugin.

---

## Hardening and login protection

All of these can be switched on or off in **Settings → Hardening** and **Settings → Login security**:

- Block PHP in `wp-content/uploads` (Apache/LiteSpeed `.htaccess`; WPAV tests that images still load and PHP no longer runs, and removes the rule if the server rejects it).
- Turn off the plugin/theme file editor.
- Turn off XML-RPC (Jetpack keeps working: only the methods used for attacks are removed when Jetpack is active).
- Turn off application passwords.
- Hide usernames (`?author=` scans, REST user lists, sitemaps, oEmbed).
- One error message for wrong username and wrong password.
- Strong passwords for administrators.
- Hide the WordPress version; security headers.
- Login lockouts with an allow-list; correct visitor IP behind Cloudflare or another proxy (choose the header in the settings).

---

## After a hack: checklist

Cleaning files is only half the job. The attacker came in somewhere, and often took passwords with them.

1. **Run a full scan** and deal with every critical and high issue.
2. **Check the administrator accounts** (WPAV → Accounts) and delete what you do not know. Also check accounts at the hosting company, in the hosting control panel and SFTP/FTP.
3. **Change every password**: all WordPress administrators, the hosting account, SFTP/FTP/SSH, the database user (then update `DB_PASSWORD` in `wp-config.php`), and the e-mail account that receives password resets.
4. **Change the WordPress security keys** (WPAV → Tools). This signs out everybody, including stolen sessions.
5. **Update** WordPress, all plugins and themes. **Delete** plugins and themes you do not use – inactive code can still be attacked.
6. **Find the way in**: an outdated or "nulled" plugin or theme is the usual cause. Replace plugins that were closed on WordPress.org (WPAV reports them).
7. **Check the hosting account** for other sites in the same account, unknown cron jobs and files outside the WordPress folder; ask the host for the access logs around the time of the hack.
8. **Make a clean backup** and keep it off the server.
9. **Connect Claude** so new suspicious code is explained to you in plain language.
10. Watch the e-mails for a few weeks: if something comes back, WPAV marks it as **re-infection** and points to the files that brought it back.

---

## Server notes

**Run background tasks with real cron.** WordPress runs scheduled tasks only when the site has visitors. For reliable hourly checks, add to `wp-config.php`:

```php
define( 'DISABLE_WP_CRON', true );
```

and create a cron job at the host that runs every 5 minutes:

```bash
*/5 * * * * curl -s https://example.com/wp-cron.php?doing_wp_cron > /dev/null 2>&1
```

(or `wp cron event run --due-now` with WP-CLI).

**nginx.** `.htaccess` has no effect on nginx. Ask the host to add this rule to the site's server block to stop PHP running in uploads:

```nginx
location ~* ^/wp-content/uploads/.*\.(php|phtml|php[0-9]?|phar|pht)$ {
    deny all;
}
```

**Outgoing connections** to `api.wordpress.org`, `downloads.wordpress.org` and (with Claude) `api.anthropic.com` must be allowed. **WPAV → Tools → Check this server** tests what WPAV needs: PHP extensions and limits, database tables, the quarantine folder, the connections to WordPress.org and Claude, loopback requests, scheduled tasks, the uploads protection and WPAV's own file manifest.

**PHP extensions:** `openssl` (encryption of the API key and the quarantine), `zip` (official theme files), `tokenizer` (PHP code analysis; a simpler fallback is used without it), `mbstring` recommended.

---

## Privacy and external services

| Service | When | What is sent |
| --- | --- | --- |
| **api.wordpress.org** | Each scan | WordPress version and the slugs/versions of installed plugins and themes, to download official checksums. |
| **downloads.wordpress.org** | When an official original is needed | Plugin/theme slug and version. |
| **api.anthropic.com** (Claude) | Only with your API key, for flagged files | The content of the flagged file (or only the changes compared with the official original), its path relative to the WordPress folder and WPAV's findings about it. Values of passwords and keys in the code (for example `define( 'DB_PASSWORD', … )` in `wp-config.php`, `sk-ant-…` keys) are replaced with `[redacted by WPAV]` before sending. If the plain-language report summary is on, the report's counts, issue types and file paths. |

Never sent to anyone: posts, pages, comments or other database content, user names, e-mail or IP addresses, passwords, the server's folder names. Database findings and account decisions are made by WPAV alone.

Anthropic's terms: [Commercial Terms](https://www.anthropic.com/legal/commercial-terms) and [Privacy Policy](https://www.anthropic.com/legal/privacy). WordPress.org: [Privacy Policy](https://wordpress.org/about/privacy/). Mention this processing in the site's privacy policy where required.

---

## Limits

WPAV makes a hacked site much harder to keep hacked, but be aware:

- It is not a web application firewall: it does not filter requests before WordPress runs (use one at the host or a CDN if you need that).
- Premium plugins and themes that are not on WordPress.org cannot be compared with an original; WPAV checks their content and reports changes between scans instead.
- Malware running with the same rights as WordPress can in theory attack WPAV itself. WPAV checks its own files against its manifest, alerts on deactivation and stops unapproved administrators – but a server-level compromise needs the hosting company.
- Database scanning looks for known injection patterns; it does not judge content.
- It does not replace backups.

---

## Uninstalling

Deactivating WPAV removes its scheduled tasks and the rules it added to `uploads/.htaccess`; findings, quarantine and settings stay. Deleting the plugin keeps the data too, unless **Settings → Advanced → Delete all WPAV data when the plugin is deleted** is on: then the tables, settings, saved API key, quarantine folder and WPAV's notes on user accounts are removed. Accounts WPAV locked stay locked.

---

## Development

```
wpav/                      the plugin (this folder is what goes into the ZIP)
  wpav.php                 bootstrap and autoloader
  uninstall.php
  includes/                scanner, integrity, code analyser, signatures, AI client,
                           remediation, quarantine, guards, notifier, cron, tools
  admin/                   admin screens (class-wpav-admin.php, class-wpav-ajax.php, views/)
  assets/                  CSS, JS, images
  data/signatures.json     built malware signatures
  data/manifest.json       SHA-256 of every plugin file (self-integrity check)
tools/
  build.py                 build script
  signatures_src.py        signature sources
assets/images/             original logo artwork
```

Build (Python 3; `images` needs Pillow, NumPy and SciPy):

```bash
python tools/build.py signatures   # data/signatures.json
python tools/build.py images       # logo, e-mail logo and icons from assets/images
python tools/build.py manifest     # data/manifest.json
python tools/build.py zip          # signatures + manifest + dist/wpav-<version>.zip
python tools/build.py all          # everything
```

Rebuild the manifest after every change to a plugin file, otherwise WPAV reports its own changed files as tampering.

Useful filters: `wpav_ai_prices` (price table used for cost estimates), `wpav_ai_endpoint` (send requests through your own gateway, for example for testing).

---

AppOne Antivirus with AI Support for WordPress (WPAV) is an independent product of AppOne Microservices UK Limited. It is not affiliated with or endorsed by the WordPress Foundation, WordPress.org or Anthropic. WordPress is a trademark of the WordPress Foundation; Claude is a trademark of Anthropic.

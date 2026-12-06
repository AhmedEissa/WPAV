# WPAV local test suite

Command-line tests that run against a disposable local WordPress site (XAMPP).
They plant **inert** samples (the code sits inside `if ( false )` or is only
matched in memory), let WPAV deal with them, check the result and clean up.

Never run them against a live site.

## Setup

1. Copy a WordPress release to `C:/xampp/htdocs/wpav-test` and create the
   `wpav_test` database.
2. Create `tests/local-site.env` (git-ignored) with `SITE_URL`, `SITE_DIR`,
   `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `WP_ADMIN_USER`, `WP_ADMIN_PASSWORD`
   and `WP_ADMIN_EMAIL`.
3. `php tests/cli/install-site.php`, then copy `wpav/` to
   `wp-content/plugins/wpav` and run `php tests/cli/activate.php`.
   `install-site.php` turns on pretty permalinks and writes WordPress's
   rewrite rules to the site's `.htaccess`. Without them the REST API
   (`/wp-json/`) answers with Apache's 404 page, which breaks parts of
   wp-admin and `hardening-http.php`. On a site installed another way, save
   Settings → Permalinks once.
4. Optional, to check the alert e-mails: copy `tests/mock/wpav-test-mail.php`
   to the site's `wp-content/mu-plugins/` and add
   `define( 'WPAV_TEST_MAIL_DIR', '<this repository>/tests/mail' );` to its
   `wp-config.php`. E-mails are then written to `tests/mail/` (git-ignored)
   instead of being sent, and `users.php` also checks their content.

Use XAMPP's `php.exe` and run the scripts from `tests/cli`.

## Scripts

| Script | What it checks |
| --- | --- |
| `activate.php` | Tables, approved administrators, cron events, quarantine folder, uploads protection |
| `scan-clean.php` | Self-test and a full scan of the clean site (no false alarms) |
| `threats.php` | Webshell in uploads, PHP hidden in an `.ico`, malicious `.htaccess`, unknown core file, modified core/plugin/theme files: quarantined or restored from the official copies |
| `signatures.php` | Signature engine and code analyser against typical malware snippets (in memory) |
| `users.php untrusted` | Rogue administrators (created, promoted, inserted by SQL) are removed; the approved admin is untouched. Run with `WPAV_TEST_USER=0` |
| `users.php trusted` | An approved administrator in wp-admin can still add administrators. Run with `WPAV_TEST_USER=1 WPAV_TEST_ADMIN=1` |
| `database.php` | Option guard, role tampering, malware settings, scripts injected into posts and the Fix button. Run with `WPAV_TEST_USER=0` |
| `mail.php` | E-mails are built with HTML and plain-text parts and an embedded logo |
| `ai.php` | Claude integration against the local mock in `tests/mock` (set-up in the script): key handling, connection test, verdicts acted upon during a scan, and what is sent to the API (no secrets, no server paths) |
| `hardening-http.php` | Hardening as an attacker meets it, over real HTTP requests: usernames stay hidden (REST user list, `?author=` scans, users sitemap, oEmbed), XML-RPC is refused, the WordPress version is hidden, security headers are sent, application passwords are off. Needs working rewrite rules (setup step 3) |
| `large-file.php` | A core file too big to read in full (WordPress 7 ships one of 13 MB) is still verified against the official checksum: a change in its middle is found and the original restored. Run with `WPAV_TEST_USER=0` |
| `cache.php` | WPAV's cache against the database server's limit on one statement (`max_allowed_packet`, 1 MB in XAMPP): entries that fit are read back intact, files are stored as compressed bytes, a lower limit from the `wpav_cache_max_packet` filter is honoured, and an entry too big for the server is kept for the request only, with no database error, no dropped connection and no outdated row left behind |
| `dashboard-card.php` | The WPAV card on the WordPress Dashboard (administrators only, correct counts, no PHP warnings) and the copyright notice on the WPAV screens, in the e-mails, on the Plugins screen and in the readme. Run with `WPAV_TEST_ADMIN=1` |
| `update-core.php` | Updates the site to the newest WordPress release with the normal core updater while WPAV is active, then lists what WPAV logged and found meanwhile (it should find nothing). Run with `WPAV_TEST_USER=1 WPAV_TEST_ADMIN=1` |
| `uninstall.php keep`, then `uninstall.php delete` | Deactivation removes the scheduled events and the uploads rule (the site owner's own `.htaccess` lines stay); deleting the plugin keeps all data unless "Delete all WPAV data" is on, and then removes tables, settings, the saved API key, account notes and the quarantine. Run last with `WPAV_TEST_USER=1 WPAV_TEST_ADMIN=1`, then `activate.php` to install WPAV again |

Environment variables: `WPAV_TEST_USER` picks the acting user (`0` = no user,
default `1`), `WPAV_TEST_ADMIN=1` makes the request look like a wp-admin
screen.

Security software on the test machine may lock some samples before WPAV sees
them; WPAV then reports the file as "could not be read".

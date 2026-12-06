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
| `uninstall.php keep`, then `uninstall.php delete` | Deactivation removes the scheduled events and the uploads rule (the site owner's own `.htaccess` lines stay); deleting the plugin keeps all data unless "Delete all WPAV data" is on, and then removes tables, settings, the saved API key, account notes and the quarantine. Run last with `WPAV_TEST_USER=1 WPAV_TEST_ADMIN=1`, then `activate.php` to install WPAV again |

Environment variables: `WPAV_TEST_USER` picks the acting user (`0` = no user,
default `1`), `WPAV_TEST_ADMIN=1` makes the request look like a wp-admin
screen.

Security software on the test machine may lock some samples before WPAV sees
them; WPAV then reports the file as "could not be read".

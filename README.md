# WPAV – WordPress AntiVirus with AI

A security plugin for WordPress that:

- checks core, plugin and theme files against the official WordPress.org originals,
- finds malware with signatures and PHP code analysis, and asks Claude (Anthropic API, using the site owner's own API key) for a second opinion on suspicious code,
- quarantines malicious files and restores modified official files automatically, with a safety net that rolls changes back if the site stops working,
- blocks and removes administrator accounts that nobody approved,
- emails the site owner about the health of the website.

Work in progress: the plugin is being built on the `wpav-plugin` branch.

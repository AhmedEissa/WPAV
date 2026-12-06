<?php
/**
 * Website health score (0-100) with the reasons behind it, for the
 * dashboard and the e-mail reports.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Health score.
 */
class WPAV_Health {

	const OPTION = 'wpav_health';

	/**
	 * End of security support per PHP branch (php.net/supported-versions).
	 */
	const PHP_EOL = array(
		'7.4' => '2022-11-28',
		'8.0' => '2023-11-26',
		'8.1' => '2025-12-31',
		'8.2' => '2026-12-31',
		'8.3' => '2027-12-31',
		'8.4' => '2028-12-31',
		'8.5' => '2029-12-31',
	);

	/**
	 * The score, cached for an hour.
	 *
	 * @param bool $refresh Recalculate now.
	 * @return array { score, grade, label, factors[], time }
	 */
	public static function score( $refresh = false ) {
		$cached = get_option( self::OPTION );
		if ( ! $refresh && is_array( $cached ) && isset( $cached['time'] ) && time() - (int) $cached['time'] < HOUR_IN_SECONDS ) {
			return $cached;
		}
		$factors = self::factors();
		$score   = 100;
		foreach ( $factors as $f ) {
			$score += (int) $f['impact'];
		}
		$open = WPAV_Findings::open_counts();
		if ( $open['critical'] ) {
			$score = min( $score, 40 ); // A live critical threat always means "at risk".
		}
		$score = max( 0, min( 100, $score ) );
		if ( $score >= 90 ) {
			$grade = 'excellent';
			$label = __( 'Excellent', 'wpav' );
		} elseif ( $score >= 75 ) {
			$grade = 'good';
			$label = __( 'Good', 'wpav' );
		} elseif ( $score >= 50 ) {
			$grade = 'fair';
			$label = __( 'Needs attention', 'wpav' );
		} else {
			$grade = 'poor';
			$label = __( 'At risk', 'wpav' );
		}
		usort(
			$factors,
			static function ( $a, $b ) {
				return (int) $a['impact'] - (int) $b['impact'];
			}
		);
		$result = array(
			'score'   => $score,
			'grade'   => $grade,
			'label'   => $label,
			'factors' => $factors,
			'time'    => time(),
		);
		update_option( self::OPTION, $result, false );
		return $result;
	}

	/**
	 * Everything that lowers the score.
	 *
	 * @return array[] { key, label, impact (negative), advice, link }
	 */
	private static function factors() {
		$out = array();
		$add = static function ( $key, $impact, $label, $advice = '', $link = '' ) use ( &$out ) {
			$out[] = array(
				'key'    => $key,
				'impact' => - abs( (int) $impact ),
				'label'  => $label,
				'advice' => $advice,
				'link'   => $link,
			);
		};

		// Open findings.
		$open    = WPAV_Findings::open_counts();
		$weights = array(
			'critical' => array( 25, 50 ),
			'high'     => array( 12, 36 ),
			'medium'   => array( 4, 16 ),
			'low'      => array( 1, 5 ),
		);
		foreach ( $weights as $sev => $w ) {
			if ( $open[ $sev ] ) {
				$add(
					'open_' . $sev,
					min( $w[1], $w[0] * $open[ $sev ] ),
					/* translators: 1: count, 2: severity */
					sprintf( _n( '%1$d open %2$s issue', '%1$d open %2$s issues', $open[ $sev ], 'wpav' ), $open[ $sev ], strtolower( WPAV_Notifier::severity_label( $sev ) ) ),
					_n( 'Review it under WPAV → Findings.', 'Review them under WPAV → Findings.', $open[ $sev ], 'wpav' ),
					WPAV_Utils::admin_url( 'findings', array( 'severity' => $sev ) )
				);
			}
		}

		// Scanning.
		$last = get_option( WPAV_Scanner::LAST );
		if ( ! is_array( $last ) ) {
			$add( 'no_scan', 15, __( 'No full scan has finished yet', 'wpav' ), __( 'Run a full scan from the WPAV dashboard.', 'wpav' ), WPAV_Utils::admin_url() );
		} else {
			$age = time() - (int) $last['finished'];
			if ( $age > 8 * DAY_IN_SECONDS ) {
				$add( 'old_scan', 15, __( 'The last full scan is more than a week old', 'wpav' ), __( 'Scheduled scans may not be running. Ask your host for a real cron job, or run a scan now.', 'wpav' ), WPAV_Utils::admin_url() );
			} elseif ( $age > 3 * DAY_IN_SECONDS && 'manual' !== WPAV_Settings::get( 'scan_frequency' ) ) {
				$add( 'old_scan', 8, __( 'The last full scan is more than three days old', 'wpav' ), __( 'Scheduled scans may not be running. Ask your host for a real cron job, or run a scan now.', 'wpav' ), WPAV_Utils::admin_url() );
			}
			if ( empty( $last['core_ok'] ) ) {
				$add( 'no_checksums', 4, __( 'WordPress core files could not be compared with the originals', 'wpav' ), __( 'The site could not download the official checksums from WordPress.org. Ask your host whether outgoing connections are blocked.', 'wpav' ) );
			}
		}
		if ( 'monitor' === WPAV_Settings::get( 'remediation_mode' ) ) {
			$add( 'monitor', 4, __( 'Threats are reported but not fixed automatically', 'wpav' ), __( 'Switch "Automatic fixes" to Recommended in Settings → Scanning.', 'wpav' ), WPAV_Utils::admin_url( 'settings', array( 'tab' => 'scanning' ) ) );
		}

		// Updates.
		$updates = WPAV_Notifier::updates();
		if ( $updates['core'] ) {
			/* translators: %s: version */
			$add( 'update_core', 8, sprintf( __( 'WordPress %s is available', 'wpav' ), $updates['core'] ), __( 'Update WordPress under Dashboard → Updates.', 'wpav' ), admin_url( 'update-core.php' ) );
		}
		if ( $updates['plugins'] ) {
			$n = count( $updates['plugins'] );
			/* translators: %d: count */
			$add( 'update_plugins', min( 12, 3 * $n ), sprintf( _n( '%d plugin needs an update', '%d plugins need updates', $n, 'wpav' ), $n ), __( 'Outdated plugins are the most common way into WordPress sites.', 'wpav' ), admin_url( 'update-core.php' ) );
		}
		if ( $updates['themes'] ) {
			$n = count( $updates['themes'] );
			/* translators: %d: count */
			$add( 'update_themes', min( 6, 2 * $n ), sprintf( _n( '%d theme needs an update', '%d themes need updates', $n, 'wpav' ), $n ), '', admin_url( 'update-core.php' ) );
		}

		// Unused plugins are still attackable.
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$inactive = array_diff( array_keys( get_plugins() ), (array) get_option( 'active_plugins', array() ) );
		if ( is_multisite() ) {
			$inactive = array_diff( $inactive, array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) );
		}
		if ( $inactive ) {
			$n = count( $inactive );
			/* translators: %d: count */
			$add( 'inactive_plugins', min( 4, $n ), sprintf( _n( '%d plugin is installed but not active', '%d plugins are installed but not active', $n, 'wpav' ), $n ), __( 'Delete plugins you do not use: their files can still be attacked.', 'wpav' ), admin_url( 'plugins.php?plugin_status=inactive' ) );
		}

		// Accounts.
		$list = WPAV_User_Guard::list_status();
		if ( 'ok' !== $list ) {
			$add( 'approved_list', 10, __( 'The list of approved administrators is not confirmed', 'wpav' ), __( 'Confirm which administrator accounts are yours under WPAV → Users.', 'wpav' ), WPAV_Utils::admin_url( 'users' ) );
		}
		$review = WPAV_User_Guard::review_ids();
		if ( $review ) {
			$add( 'review', 5, __( 'Administrator accounts are waiting for your review', 'wpav' ), __( 'Approve or remove them under WPAV → Users.', 'wpav' ), WPAV_Utils::admin_url( 'users' ) );
		}

		// Protection switched off.
		if ( ! WPAV_Settings::get( 'login_protection' ) ) {
			$add( 'login', 6, __( 'Login protection is off', 'wpav' ), __( 'Turn it on in Settings → Login security to stop password guessing.', 'wpav' ), WPAV_Utils::admin_url( 'settings', array( 'tab' => 'login' ) ) );
		}
		if ( ! WPAV_Settings::get( 'harden_option_guard' ) ) {
			$add( 'option_guard', 4, __( 'Important WordPress settings are not protected', 'wpav' ), '', WPAV_Utils::admin_url( 'settings', array( 'tab' => 'hardening' ) ) );
		}
		if ( ! WPAV_Hardening::file_editor_disabled() ) {
			$add( 'file_editor', 3, __( 'The built-in theme and plugin file editor is enabled', 'wpav' ), __( 'Anyone who gets into an administrator account can use it to plant malware.', 'wpav' ), WPAV_Utils::admin_url( 'settings', array( 'tab' => 'hardening' ) ) );
		}
		if ( ! WPAV_Hardening::uploads_protected() ) {
			$add( 'uploads_php', 4, __( 'PHP files can run in the uploads folder', 'wpav' ), __( 'Turn on "Block PHP in uploads" (on nginx servers, ask your host to add the rule from the WPAV readme).', 'wpav' ), WPAV_Utils::admin_url( 'settings', array( 'tab' => 'hardening' ) ) );
		}
		if ( ! WPAV_Settings::get( 'harden_xmlrpc' ) ) {
			$add( 'xmlrpc', 2, __( 'XML-RPC is enabled', 'wpav' ), __( 'Attackers use it for password guessing. Turn it off unless an app needs it.', 'wpav' ), WPAV_Utils::admin_url( 'settings', array( 'tab' => 'hardening' ) ) );
		}

		// Server.
		if ( 0 !== strpos( home_url(), 'https://' ) ) {
			$add( 'https', 5, __( 'The site does not use HTTPS', 'wpav' ), __( 'Passwords are sent unencrypted. Ask your host for a free SSL certificate.', 'wpav' ) );
		}
		$branch = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
		if ( isset( self::PHP_EOL[ $branch ] ) && gmdate( 'Y-m-d' ) > self::PHP_EOL[ $branch ] ) {
			/* translators: %s: PHP version */
			$add( 'php', 4, sprintf( __( 'PHP %s no longer gets security fixes', 'wpav' ), $branch ), __( 'Ask your host to switch the site to a supported PHP version.', 'wpav' ) );
		}
		if ( defined( 'WP_DEBUG' ) && WP_DEBUG && ( ! defined( 'WP_DEBUG_DISPLAY' ) || WP_DEBUG_DISPLAY ) && 'production' === wp_get_environment_type() ) {
			$add( 'debug', 3, __( 'Error messages are shown to visitors', 'wpav' ), __( 'Set WP_DEBUG to false (or WP_DEBUG_DISPLAY to false) in wp-config.php.', 'wpav' ) );
		}

		// Claude.
		$ai = WPAV_AI::status();
		if ( in_array( $ai['state'], array( 'no_key', 'unreadable', 'error' ), true ) ) {
			$add( 'ai', 2, 'no_key' === $ai['state'] ? __( 'Claude AI analysis is not set up yet', 'wpav' ) : __( 'Claude AI analysis is not working', 'wpav' ), $ai['message'], WPAV_Utils::admin_url( 'settings', array( 'tab' => 'ai' ) ) );
		}
		return $out;
	}
}

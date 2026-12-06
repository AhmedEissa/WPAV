<?php
/**
 * Settings storage, defaults and sanitisation.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Settings.
 */
class WPAV_Settings {

	const OPTION = 'wpav_settings';

	/**
	 * Request cache.
	 *
	 * @var array|null
	 */
	private static $cache = null;

	/**
	 * Default values.
	 *
	 * @return array
	 */
	public static function defaults() {
		return array(
			// Scanning and automatic remediation.
			'remediation_mode'          => 'auto',
			'auto_restore_core'         => 1,
			'auto_restore_plugins'      => 1,
			'quarantine_retention_days' => 30,
			'scan_frequency'            => 'daily',
			'scan_hour'                 => 3,
			'scan_extra_dirs'           => 1,
			'max_file_size_mb'          => 5,
			'excluded_paths'            => implode(
				"\n",
				array(
					'wp-content/cache',
					'wp-content/updraft',
					'wp-content/ai1wm-backups',
					'wp-content/backups-dup-pro',
					'wp-content/backups-dup-lite',
					'wp-content/wpvividbackups',
					'wp-content/upgrade-temp-backup',
					'wp-content/uploads/backwpup*',
					'wp-content/wflogs',
					'wp-content/et-cache',
					'*/node_modules',
					'*/.git',
				)
			),
			// Unauthorized privileged accounts.
			'user_action'               => 'delete',
			// Claude AI.
			'ai_enabled'                => 1,
			'ai_model'                  => 'claude-opus-5-5',
			'ai_effort'                 => 'high',
			'ai_max_files_per_scan'     => 25,
			'ai_max_file_kb'            => 120,
			'ai_monthly_budget'         => 20,
			'ai_min_confidence'         => 75,
			'ai_report_summary'         => 1,
			// Notifications.
			'notify_emails'             => '',
			'alert_threats'             => 1,
			'alert_users'               => 1,
			'alert_admin_login'         => 1,
			'alert_lockouts'            => 0,
			'report_frequency'          => 'weekly',
			'report_day'                => 1,
			'report_hour'               => 8,
			// Hardening.
			'harden_xmlrpc'             => 1,
			'harden_file_editor'        => 1,
			'harden_user_enum'          => 1,
			'harden_wp_version'         => 1,
			'harden_uploads_php'        => 1,
			'harden_headers'            => 1,
			'harden_app_passwords'      => 1,
			'harden_option_guard'       => 1,
			'harden_login_errors'       => 1,
			'harden_strong_passwords'   => 1,
			// Login security.
			'login_protection'          => 1,
			'login_max_attempts'        => 5,
			'login_window_min'          => 15,
			'login_lockout_min'         => 30,
			'login_ip_header'           => 'REMOTE_ADDR',
			'login_allowlist'           => '',
			// Advanced.
			'delete_data_on_uninstall'  => 0,
		);
	}

	/**
	 * Field schema used for sanitisation: type and constraints.
	 *
	 * @return array
	 */
	private static function schema() {
		return array(
			'remediation_mode'          => array( 'enum', array( 'monitor', 'auto', 'aggressive' ) ),
			'auto_restore_core'         => array( 'bool' ),
			'auto_restore_plugins'      => array( 'bool' ),
			'quarantine_retention_days' => array( 'int', 0, 365 ),
			'scan_frequency'            => array( 'enum', array( 'hourly', 'twicedaily', 'daily', 'weekly', 'manual' ) ),
			'scan_hour'                 => array( 'int', 0, 23 ),
			'scan_extra_dirs'           => array( 'bool' ),
			'max_file_size_mb'          => array( 'int', 1, 64 ),
			'excluded_paths'            => array( 'lines' ),
			'user_action'               => array( 'enum', array( 'notify', 'block', 'delete' ) ),
			'ai_enabled'                => array( 'bool' ),
			'ai_model'                  => array( 'model' ),
			'ai_effort'                 => array( 'enum', array( 'low', 'medium', 'high', 'xhigh', 'max' ) ),
			'ai_max_files_per_scan'     => array( 'int', 0, 500 ),
			'ai_max_file_kb'            => array( 'int', 8, 800 ),
			'ai_monthly_budget'         => array( 'float', 0, 100000 ),
			'ai_min_confidence'         => array( 'int', 50, 100 ),
			'ai_report_summary'         => array( 'bool' ),
			'notify_emails'             => array( 'emails' ),
			'alert_threats'             => array( 'bool' ),
			'alert_users'               => array( 'bool' ),
			'alert_admin_login'         => array( 'bool' ),
			'alert_lockouts'            => array( 'bool' ),
			'report_frequency'          => array( 'enum', array( 'off', 'daily', 'weekly' ) ),
			'report_day'                => array( 'int', 0, 6 ),
			'report_hour'               => array( 'int', 0, 23 ),
			'harden_xmlrpc'             => array( 'bool' ),
			'harden_file_editor'        => array( 'bool' ),
			'harden_user_enum'          => array( 'bool' ),
			'harden_wp_version'         => array( 'bool' ),
			'harden_uploads_php'        => array( 'bool' ),
			'harden_headers'            => array( 'bool' ),
			'harden_app_passwords'      => array( 'bool' ),
			'harden_option_guard'       => array( 'bool' ),
			'harden_login_errors'       => array( 'bool' ),
			'harden_strong_passwords'   => array( 'bool' ),
			'login_protection'          => array( 'bool' ),
			'login_max_attempts'        => array( 'int', 2, 50 ),
			'login_window_min'          => array( 'int', 1, 1440 ),
			'login_lockout_min'         => array( 'int', 1, 10080 ),
			'login_ip_header'           => array( 'enum', array( 'REMOTE_ADDR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'HTTP_TRUE_CLIENT_IP' ) ),
			'login_allowlist'           => array( 'lines' ),
			'delete_data_on_uninstall'  => array( 'bool' ),
		);
	}

	/**
	 * All settings merged with defaults.
	 *
	 * @return array
	 */
	public static function all() {
		if ( null === self::$cache ) {
			$saved       = get_option( self::OPTION, array() );
			self::$cache = wp_parse_args( is_array( $saved ) ? $saved : array(), self::defaults() );
		}
		return self::$cache;
	}

	/**
	 * One setting.
	 *
	 * @param string $key Key.
	 * @return mixed
	 */
	public static function get( $key ) {
		$all = self::all();
		return isset( $all[ $key ] ) ? $all[ $key ] : null;
	}

	/**
	 * Saves (a subset of) settings after sanitising them.
	 *
	 * @param array $values Raw values.
	 * @return array Saved settings.
	 */
	public static function update( array $values ) {
		$old = self::all();
		$new = array_merge( $old, self::sanitize( $values ) );
		update_option( self::OPTION, $new, true );
		self::$cache = null;

		// Side effects of some settings.
		if ( $old['scan_frequency'] !== $new['scan_frequency'] || (int) $old['scan_hour'] !== (int) $new['scan_hour'] ) {
			WPAV_Cron::reschedule_scan();
		}
		if ( (int) $old['harden_uploads_php'] !== (int) $new['harden_uploads_php'] ) {
			if ( $new['harden_uploads_php'] ) {
				WPAV_Hardening::apply_file_rules();
			} else {
				WPAV_Hardening::remove_file_rules();
			}
		}
		return $new;
	}

	/**
	 * Drops the request cache (after external changes).
	 */
	public static function flush() {
		self::$cache = null;
	}

	/**
	 * Sanitises raw input against the schema. Unknown keys are dropped.
	 *
	 * @param array $in Raw input.
	 * @return array
	 */
	public static function sanitize( array $in ) {
		$out    = array();
		$schema = self::schema();
		foreach ( $in as $key => $value ) {
			if ( ! isset( $schema[ $key ] ) ) {
				continue;
			}
			$rule = $schema[ $key ];
			switch ( $rule[0] ) {
				case 'bool':
					$out[ $key ] = empty( $value ) ? 0 : 1;
					break;
				case 'int':
					$out[ $key ] = max( $rule[1], min( $rule[2], (int) $value ) );
					break;
				case 'float':
					$out[ $key ] = max( $rule[1], min( $rule[2], round( (float) $value, 2 ) ) );
					break;
				case 'enum':
					$value       = is_string( $value ) ? $value : '';
					$out[ $key ] = in_array( $value, $rule[1], true ) ? $value : self::defaults()[ $key ];
					break;
				case 'lines':
					$lines = preg_split( '/[\r\n]+/', (string) $value );
					$lines = array_filter( array_map( 'sanitize_text_field', array_map( 'trim', $lines ) ) );
					$out[ $key ] = implode( "\n", array_unique( $lines ) );
					break;
				case 'emails':
					$emails = array();
					foreach ( preg_split( '/[\s,;]+/', (string) $value ) as $email ) {
						$email = sanitize_email( $email );
						if ( $email && is_email( $email ) ) {
							$emails[] = $email;
						}
					}
					$out[ $key ] = implode( ', ', array_unique( $emails ) );
					break;
				case 'model':
					$value       = trim( (string) $value );
					$out[ $key ] = preg_match( '/^[a-z0-9][a-z0-9.\-_:]{2,80}$/i', $value ) ? $value : self::defaults()[ $key ];
					break;
			}
		}
		return $out;
	}

	/**
	 * Notification recipients (falls back to the site admin email).
	 *
	 * @return string[]
	 */
	public static function notify_emails() {
		$raw    = (string) self::get( 'notify_emails' );
		$emails = array();
		foreach ( preg_split( '/[\s,;]+/', $raw ) as $email ) {
			if ( is_email( $email ) ) {
				$emails[] = $email;
			}
		}
		if ( ! $emails ) {
			$emails[] = get_option( 'admin_email' );
		}
		return array_unique( $emails );
	}

	/**
	 * Excluded path patterns (relative to the WordPress root).
	 *
	 * @return string[]
	 */
	public static function excluded_paths() {
		$lines = preg_split( '/[\r\n]+/', (string) self::get( 'excluded_paths' ) );
		$out   = array();
		foreach ( $lines as $line ) {
			$line = trim( str_replace( '\\', '/', $line ), " \t/" );
			if ( '' !== $line ) {
				$out[] = $line;
			}
		}
		return $out;
	}
}

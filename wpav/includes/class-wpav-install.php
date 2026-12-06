<?php
/**
 * Activation, deactivation and database schema.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Installer.
 */
class WPAV_Install {

	/**
	 * Activation hook.
	 */
	public static function activate() {
		self::create_tables();
		self::ensure_options();
		update_option( 'wpav_db_version', WPAV_DB_VERSION, false );

		WPAV_Quarantine::ensure_dir();
		WPAV_User_Guard::baseline_on_activation();
		WPAV_Option_Guard::store_baseline();
		WPAV_Hardening::apply_file_rules();
		WPAV_Cron::schedule_all();

		// First full scan shortly after activation (runs in the background).
		if ( ! wp_next_scheduled( 'wpav_cron_scan', array( 'initial' ) ) ) {
			wp_schedule_single_event( time() + 120, 'wpav_cron_scan', array( 'initial' ) );
		}

		WPAV_Logger::log( 'plugin_activated', __( 'WPAV was activated.', 'wpav' ), 'info' );
		set_transient( 'wpav_activated_notice', 1, DAY_IN_SECONDS );
	}

	/**
	 * Deactivation hook.
	 */
	public static function deactivate() {
		WPAV_Hardening::remove_file_rules();
		WPAV_Logger::log( 'plugin_deactivated', __( 'WPAV was deactivated.', 'wpav' ), 'high', WPAV_Utils::request_context() );
		WPAV_Notifier::alert_deactivated();
		delete_option( WPAV_Scanner::LOCK );
		// Last, and once more at the very end of this request: nothing scheduled
		// meanwhile (an e-mail digest, say) may stay behind for an inactive plugin.
		WPAV_Cron::clear_all();
		add_action( 'shutdown', array( 'WPAV_Cron', 'clear_all' ), PHP_INT_MAX );
	}

	/**
	 * Creates/updates tables when the schema version changes.
	 */
	public static function maybe_upgrade() {
		if ( (int) get_option( 'wpav_db_version', 0 ) < WPAV_DB_VERSION ) {
			self::create_tables();
			self::ensure_options();
			update_option( 'wpav_db_version', WPAV_DB_VERSION, false );
		}
	}

	/**
	 * Default options that must exist.
	 */
	private static function ensure_options() {
		add_option( WPAV_Settings::OPTION, WPAV_Settings::defaults() );
		if ( ! get_option( 'wpav_qkey' ) ) {
			add_option( 'wpav_qkey', base64_encode( random_bytes( 32 ) ), '', 'no' );
		}
		if ( ! get_option( 'wpav_bg_token' ) ) {
			add_option( 'wpav_bg_token', wp_generate_password( 40, false, false ), '', 'no' );
		}
		if ( ! get_option( 'wpav_installed_at' ) ) {
			add_option( 'wpav_installed_at', time(), '', 'no' );
		}
	}

	/**
	 * Creates or updates the plugin tables with dbDelta.
	 */
	public static function create_tables() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$charset = $wpdb->get_charset_collate();
		$p       = $wpdb->prefix;

		$sql = array();

		$sql[] = "CREATE TABLE {$p}wpav_findings (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  fingerprint char(32) NOT NULL,
  scan_id bigint(20) unsigned NOT NULL DEFAULT 0,
  type varchar(40) NOT NULL,
  severity varchar(10) NOT NULL DEFAULT 'medium',
  path varchar(1024) NOT NULL DEFAULT '',
  path_hash char(32) NOT NULL DEFAULT '',
  file_hash varchar(64) NOT NULL DEFAULT '',
  title varchar(255) NOT NULL DEFAULT '',
  details longtext NULL,
  ai_status varchar(20) NOT NULL DEFAULT 'none',
  ai_verdict varchar(20) NOT NULL DEFAULT '',
  ai_confidence tinyint(3) unsigned NOT NULL DEFAULT 0,
  ai_result longtext NULL,
  ai_attempts tinyint(3) unsigned NOT NULL DEFAULT 0,
  status varchar(20) NOT NULL DEFAULT 'open',
  action_taken varchar(40) NOT NULL DEFAULT '',
  first_seen datetime NOT NULL DEFAULT '0000-00-00 00:00:00',
  last_seen datetime NOT NULL DEFAULT '0000-00-00 00:00:00',
  updated_at datetime NOT NULL DEFAULT '0000-00-00 00:00:00',
  PRIMARY KEY  (id),
  UNIQUE KEY fingerprint (fingerprint),
  KEY status (status),
  KEY severity (severity),
  KEY type (type),
  KEY path_hash (path_hash),
  KEY file_hash (file_hash),
  KEY ai_status (ai_status)
) $charset;";

		$sql[] = "CREATE TABLE {$p}wpav_log (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  created_at datetime NOT NULL DEFAULT '0000-00-00 00:00:00',
  event varchar(50) NOT NULL DEFAULT '',
  severity varchar(10) NOT NULL DEFAULT 'info',
  message text NULL,
  context longtext NULL,
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  ip varchar(45) NOT NULL DEFAULT '',
  PRIMARY KEY  (id),
  KEY created_at (created_at),
  KEY event (event),
  KEY severity (severity)
) $charset;";

		$sql[] = "CREATE TABLE {$p}wpav_quarantine (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  kind varchar(10) NOT NULL DEFAULT 'file',
  original_path varchar(1024) NOT NULL DEFAULT '',
  stored_file varchar(190) NOT NULL DEFAULT '',
  sha256 char(64) NOT NULL DEFAULT '',
  size bigint(20) unsigned NOT NULL DEFAULT 0,
  perms varchar(10) NOT NULL DEFAULT '',
  finding_id bigint(20) unsigned NOT NULL DEFAULT 0,
  reason text NULL,
  data longtext NULL,
  status varchar(20) NOT NULL DEFAULT 'quarantined',
  created_by bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at datetime NOT NULL DEFAULT '0000-00-00 00:00:00',
  updated_at datetime NOT NULL DEFAULT '0000-00-00 00:00:00',
  PRIMARY KEY  (id),
  KEY status (status),
  KEY finding_id (finding_id),
  KEY kind (kind)
) $charset;";

		$sql[] = "CREATE TABLE {$p}wpav_files (
  path_hash char(32) NOT NULL,
  dir_hash char(32) NOT NULL,
  path varchar(1024) NOT NULL DEFAULT '',
  sha256 char(64) NOT NULL DEFAULT '',
  size bigint(20) unsigned NOT NULL DEFAULT 0,
  mtime int(10) unsigned NOT NULL DEFAULT 0,
  scan_id bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (path_hash),
  KEY dir_hash (dir_hash),
  KEY scan_id (scan_id)
) $charset;";

		$sql[] = "CREATE TABLE {$p}wpav_cache (
  cache_key varchar(100) NOT NULL,
  cache_value longtext NULL,
  expires int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (cache_key),
  KEY expires (expires)
) $charset;";

		foreach ( $sql as $statement ) {
			dbDelta( $statement );
		}
	}

	/**
	 * Names of the plugin tables (used by uninstall and the self-test).
	 *
	 * @return string[]
	 */
	public static function tables() {
		global $wpdb;
		return array(
			$wpdb->prefix . 'wpav_findings',
			$wpdb->prefix . 'wpav_log',
			$wpdb->prefix . 'wpav_quarantine',
			$wpdb->prefix . 'wpav_files',
			$wpdb->prefix . 'wpav_cache',
		);
	}
}

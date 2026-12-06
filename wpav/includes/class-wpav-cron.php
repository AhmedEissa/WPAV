<?php
/**
 * Scheduled work: full scans, the hourly watch of the places where malware
 * usually appears, quick responses to blocked attacks, reports and cleanup.
 *
 * WordPress runs scheduled tasks when the site gets visitors. For reliable
 * timing the host can call wp-cron.php from a real cron job (see readme).
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Cron.
 */
class WPAV_Cron {

	/**
	 * All hooks of the plugin.
	 */
	const HOOKS = array( 'wpav_cron_scan', 'wpav_scan_continue', 'wpav_hourly', 'wpav_daily', 'wpav_respond', 'wpav_mail_digest', 'wpav_uploads_test' );

	/**
	 * Registers the handlers.
	 */
	public static function init() {
		add_action( 'wpav_cron_scan', array( __CLASS__, 'run_scan' ) );
		add_action( 'wpav_scan_continue', array( __CLASS__, 'work' ) );
		add_action( 'wpav_hourly', array( __CLASS__, 'hourly' ) );
		add_action( 'wpav_daily', array( __CLASS__, 'daily' ) );
		add_action( 'wpav_respond', array( __CLASS__, 'respond' ) );
		add_action( 'wpav_mail_digest', array( 'WPAV_Notifier', 'send_digest' ) );
		add_action( 'wpav_uploads_test', array( 'WPAV_Hardening', 'test_rules' ) );
		add_action( 'wp_loaded', array( __CLASS__, 'self_heal' ) );
	}

	/**
	 * Recreates missing events (malware sometimes deletes them).
	 */
	public static function self_heal() {
		if ( wp_installing() || ! get_option( 'wpav_installed_at' ) ) {
			return;
		}
		if ( ! wp_next_scheduled( 'wpav_hourly' ) || ! wp_next_scheduled( 'wpav_daily' ) ) {
			self::schedule_all();
			return;
		}
		if ( 'manual' !== WPAV_Settings::get( 'scan_frequency' ) && ! wp_next_scheduled( 'wpav_cron_scan', array( 'cron' ) ) ) {
			self::reschedule_scan();
		}
	}

	/**
	 * Schedules all recurring events.
	 */
	public static function schedule_all() {
		if ( ! wp_next_scheduled( 'wpav_hourly' ) ) {
			wp_schedule_event( time() + 10 * MINUTE_IN_SECONDS, 'hourly', 'wpav_hourly' );
		}
		if ( ! wp_next_scheduled( 'wpav_daily' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'wpav_daily' );
		}
		self::reschedule_scan();
	}

	/**
	 * Removes all events.
	 */
	public static function clear_all() {
		foreach ( self::HOOKS as $hook ) {
			wp_unschedule_hook( $hook );
		}
	}

	/**
	 * (Re)schedules the recurring full scan from the settings.
	 */
	public static function reschedule_scan() {
		wp_clear_scheduled_hook( 'wpav_cron_scan', array( 'cron' ) );
		$freq = WPAV_Settings::get( 'scan_frequency' );
		if ( 'manual' === $freq ) {
			return;
		}
		$first = time() + 5 * MINUTE_IN_SECONDS;
		if ( in_array( $freq, array( 'daily', 'weekly' ), true ) ) {
			$first = self::next_local_hour( (int) WPAV_Settings::get( 'scan_hour' ) );
		}
		wp_schedule_event( $first, $freq, 'wpav_cron_scan', array( 'cron' ) );
	}

	/**
	 * Next time (Unix) the site clock shows the given hour.
	 *
	 * @param int $hour Hour 0-23.
	 * @return int
	 */
	public static function next_local_hour( $hour ) {
		$tz   = wp_timezone();
		$now  = new DateTimeImmutable( 'now', $tz );
		$next = $now->setTime( max( 0, min( 23, $hour ) ), 0 );
		if ( $next <= $now ) {
			$next = $next->modify( '+1 day' );
		}
		return $next->getTimestamp();
	}

	/* ------------------------------------------------------------------
	 * Scans
	 * ------------------------------------------------------------------ */

	/**
	 * Starts a full scan in the background (or keeps the running one going).
	 *
	 * @param string $trigger cron|initial|watch.
	 */
	public static function run_scan( $trigger = 'cron' ) {
		if ( WPAV_Scanner::is_running() ) {
			self::work();
			return;
		}
		$state = WPAV_Scanner::start( sanitize_key( (string) $trigger ) );
		if ( is_wp_error( $state ) ) {
			return;
		}
		self::work();
	}

	/**
	 * Runs one step of the current scan and arranges the next one.
	 */
	public static function work() {
		$state = WPAV_Scanner::step( self::step_seconds() );
		if ( $state && empty( $state['done'] ) ) {
			WPAV_Scanner::continue_in_background();
		}
	}

	/**
	 * Seconds per background step (stays well below common PHP limits).
	 *
	 * @return int
	 */
	public static function step_seconds() {
		$limit = (int) ini_get( 'max_execution_time' );
		$secs  = $limit > 0 ? min( 25, max( 5, $limit - 10 ) ) : 25;
		return (int) apply_filters( 'wpav_background_step_seconds', $secs );
	}

	/* ------------------------------------------------------------------
	 * Hourly and daily
	 * ------------------------------------------------------------------ */

	/**
	 * Hourly: account and settings checks, the watch, reports.
	 */
	public static function hourly() {
		$jobs = array(
			array( 'WPAV_User_Guard', 'audit' ),
			array( 'WPAV_Option_Guard', 'audit' ),
			array( __CLASS__, 'watch' ),
			array( 'WPAV_Notifier', 'maybe_send_report' ),
		);
		foreach ( $jobs as $job ) {
			try {
				call_user_func( $job );
			} catch ( Throwable $e ) {
				WPAV_Logger::log( 'cron_error', sprintf( '%s::%s: %s', $job[0], $job[1], $e->getMessage() ), 'medium' );
			}
		}
		// Queued Claude analyses left over (e.g. after a timeout).
		if ( WPAV_AI::is_ready() && WPAV_Findings::ai_queue_size() && ! WPAV_Scanner::is_running() && ! wp_next_scheduled( 'wpav_respond' ) ) {
			wp_schedule_single_event( time() + 30, 'wpav_respond' );
		}
	}

	/**
	 * Daily: housekeeping.
	 */
	public static function daily() {
		WPAV_Quarantine::purge_expired();
		WPAV_Logger::prune( 90 );
		WPAV_Cache::purge_expired();
		WPAV_Health::score( true );
		// A scan that stopped (server restart, fatal error) is finished off.
		$state = WPAV_Scanner::state();
		if ( $state && empty( $state['done'] ) && time() - (int) $state['touched'] > 2 * HOUR_IN_SECONDS ) {
			WPAV_Scanner::cancel();
			WPAV_Logger::log( 'scan_stalled', __( 'A scan that stopped responding was cancelled.', 'wpav' ), 'low' );
		}
	}

	/**
	 * The watch: PHP files in the places malware usually uses (uploads, core
	 * folders, the WordPress root, wp-content, must-use plugins) are compared
	 * with the last scan. A new or changed file starts a full scan right away.
	 *
	 * @return bool Whether a scan was started.
	 */
	public static function watch() {
		global $wpdb;
		if ( ! get_option( WPAV_Scanner::FIM_READY ) || WPAV_Scanner::is_running() ) {
			return false;
		}
		$last = get_option( WPAV_Scanner::LAST );
		if ( is_array( $last ) && time() - (int) $last['finished'] < 30 * MINUTE_IN_SECONDS ) {
			return false;
		}
		$files = self::hot_files();
		if ( ! $files ) {
			return false;
		}
		$table   = $wpdb->prefix . 'wpav_files';
		$changed = array();
		foreach ( array_chunk( $files, 300, true ) as $chunk ) {
			$hashes = array_map( 'md5', array_keys( $chunk ) );
			$in     = "'" . implode( "','", $hashes ) . "'";
			$rows   = $wpdb->get_results( "SELECT path_hash, size, mtime FROM {$table} WHERE path_hash IN ({$in})", OBJECT_K ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			foreach ( $chunk as $rel => $stat ) {
				$row = isset( $rows[ md5( $rel ) ] ) ? $rows[ md5( $rel ) ] : null;
				if ( ! $row || (int) $row->size !== $stat[0] || (int) $row->mtime !== $stat[1] ) {
					$changed[] = $rel;
				}
			}
		}
		if ( ! $changed ) {
			return false;
		}
		// The same files twice in a row (e.g. a folder the scan cannot read): do not rescan every hour.
		$sig = md5( implode( '|', $changed ) );
		if ( get_transient( 'wpav_watch_sig' ) === $sig ) {
			return false;
		}
		set_transient( 'wpav_watch_sig', $sig, 12 * HOUR_IN_SECONDS );
		WPAV_Logger::log(
			'watch_triggered',
			/* translators: %d: count */
			sprintf( _n( '%d new or changed PHP file found in a sensitive folder; starting a full scan.', '%d new or changed PHP files found in sensitive folders; starting a full scan.', count( $changed ), 'wpav' ), count( $changed ) ),
			'medium',
			array( 'files' => array_slice( $changed, 0, 20 ) )
		);
		self::run_scan( 'watch' );
		return true;
	}

	/**
	 * PHP files in the watched places: relative path => array( size, mtime ).
	 *
	 * @return array
	 */
	public static function hot_files() {
		$root  = WPAV_Utils::abspath();
		$found = array();
		$skip  = WPAV_Settings::excluded_paths();
		$add   = static function ( $abs ) use ( &$found, $skip ) {
			if ( ! WPAV_Scanner::is_php_ext( pathinfo( $abs, PATHINFO_EXTENSION ) ) || is_link( $abs ) ) {
				return;
			}
			$rel = WPAV_Utils::rel_path( $abs );
			if ( WPAV_Scanner::is_excluded( $rel, $skip ) ) {
				return;
			}
			$found[ $rel ] = array( (int) @filesize( $abs ), (int) @filemtime( $abs ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		};
		// Top level of the root and of wp-content.
		foreach ( array( $root, wp_normalize_path( WP_CONTENT_DIR ) . '/' ) as $dir ) {
			foreach ( (array) @scandir( $dir ) as $entry ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				if ( '.' !== $entry && '..' !== $entry && is_file( $dir . $entry ) ) {
					$add( $dir . $entry );
				}
			}
		}
		// Whole folders.
		$up   = wp_get_upload_dir();
		$dirs = array(
			$root . 'wp-admin',
			$root . WPINC,
			wp_normalize_path( WPMU_PLUGIN_DIR ),
			empty( $up['basedir'] ) ? '' : wp_normalize_path( $up['basedir'] ),
		);
		$budget = 60000; // Directory entries per run (large media libraries).
		foreach ( array_filter( $dirs ) as $dir ) {
			if ( ! is_dir( $dir ) || $budget <= 0 ) {
				continue;
			}
			try {
				$it = new RecursiveIteratorIterator(
					new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ),
					RecursiveIteratorIterator::LEAVES_ONLY,
					RecursiveIteratorIterator::CATCH_GET_CHILD
				);
				foreach ( $it as $file ) {
					if ( --$budget <= 0 ) {
						break;
					}
					if ( $file->isFile() ) {
						$add( wp_normalize_path( $file->getPathname() ) );
					}
				}
			} catch ( Throwable $e ) {
				continue;
			}
		}
		return $found;
	}

	/* ------------------------------------------------------------------
	 * Quick response
	 * ------------------------------------------------------------------ */

	/**
	 * Runs shortly after a guard blocked an attack: Claude analyses the files
	 * that were involved and the automatic fixes are applied, without waiting
	 * for the next full scan.
	 */
	public static function respond() {
		if ( WPAV_Scanner::is_running() ) {
			return; // The scan analyses and fixes them.
		}
		$deadline = microtime( true ) + max( 20, self::step_seconds() + 15 );
		$analysed = 0;
		while ( WPAV_AI::is_ready() && $analysed < 5 && microtime( true ) < $deadline - 15 ) {
			$id = WPAV_Findings::next_ai_queued();
			if ( ! $id ) {
				break;
			}
			$result = WPAV_AI::analyze_finding( $id );
			$analysed++;
			if ( is_wp_error( $result ) && in_array( $result->get_error_code(), array( 'wpav_ai_budget', 'wpav_ai_auth', 'wpav_ai_disabled' ), true ) ) {
				break;
			}
		}
		$state = array(
			'counts'   => array( 'actions' => 0 ),
			'mismatch' => 0,
			'cmp'      => array(),
		);
		$done  = WPAV_Remediation::run_auto( $state, microtime( true ) + 20 );
		$rem   = isset( $state['remediation'] ) ? $state['remediation'] : array();
		$acts  = isset( $rem['actions'] ) ? $rem['actions'] : array();
		$undo  = isset( $rem['reverted'] ) ? array_map( 'intval', $rem['reverted'] ) : array();
		$lines = array();
		foreach ( $acts as $a ) {
			if ( ! in_array( (int) $a['id'], $undo, true ) ) {
				$lines[] = WPAV_Notifier::action_label( $a['action'] ) . ': ' . $a['path'];
			}
		}
		if ( $lines ) {
			WPAV_Notifier::alert(
				'threats',
				__( 'Malicious files removed after a blocked attack', 'wpav' ),
				__( 'WPAV blocked an attack on your website and traced it back to the files below. They were dealt with automatically.', 'wpav' ),
				array(
					__( 'Actions', 'wpav' ) => implode( "\n", array_slice( $lines, 0, 20 ) ),
				),
				array(
					'severity' => 'high',
					'advice'   => array(
						__( 'Change the passwords of all administrator accounts and of the hosting control panel and FTP.', 'wpav' ),
						__( 'Make sure WordPress, plugins and themes are up to date: attackers get in through outdated software.', 'wpav' ),
					),
					'button'   => array( __( 'Review the findings', 'wpav' ), WPAV_Utils::admin_url( 'findings' ) ),
				)
			);
		}
		// Still work to do: come back in a minute.
		if ( ! $done || ( WPAV_AI::is_ready() && WPAV_Findings::ai_queue_size() ) ) {
			wp_schedule_single_event( time() + 60, 'wpav_respond' );
		}
	}
}

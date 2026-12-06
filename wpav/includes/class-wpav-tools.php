<?php
/**
 * Tools for after a hack and for checking WPAV itself: sign everybody out,
 * revoke application passwords, change the WordPress security keys, reset
 * the file baseline, test detection, self-test, CSV export.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Tools.
 */
class WPAV_Tools {

	/**
	 * The secret keys in wp-config.php.
	 */
	const SALT_NAMES = array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' );

	/**
	 * Name of the detection test file.
	 */
	const TEST_FILE = 'wpav-detection-test.php';

	/* ------------------------------------------------------------------
	 * Sessions and application passwords
	 * ------------------------------------------------------------------ */

	/**
	 * Signs out every user everywhere, except the current browser session.
	 *
	 * @return array { ok, message }
	 */
	public static function logout_everyone() {
		$current = get_current_user_id();
		$token   = wp_get_session_token();
		$ids     = get_users(
			array(
				'meta_key' => 'session_tokens', // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
				'fields'   => 'ID',
				'number'   => -1,
			)
		);
		$count   = 0;
		foreach ( $ids as $uid ) {
			$sessions = WP_Session_Tokens::get_instance( (int) $uid );
			if ( (int) $uid === $current && $token ) {
				$sessions->destroy_others( $token );
			} else {
				$sessions->destroy_all();
			}
			$count++;
		}
		/* translators: %d: users */
		$message = sprintf( _n( 'Signed out %d account on all devices (your own session stays open).', 'Signed out %d accounts on all devices (your own session stays open).', $count, 'wpav' ), $count );
		WPAV_Logger::log( 'tool_logout_all', $message, 'medium' );
		return array(
			'ok'      => true,
			'message' => $message,
		);
	}

	/**
	 * Deletes all application passwords of all users.
	 *
	 * @return array { ok, message }
	 */
	public static function revoke_app_passwords() {
		if ( ! class_exists( 'WP_Application_Passwords' ) ) {
			return array(
				'ok'      => false,
				'message' => __( 'This WordPress version has no application passwords.', 'wpav' ),
			);
		}
		$ids   = get_users(
			array(
				'meta_key' => WP_Application_Passwords::USERMETA_KEY_APPLICATION_PASSWORDS, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
				'fields'   => 'ID',
				'number'   => -1,
			)
		);
		$total = 0;
		foreach ( $ids as $uid ) {
			$n = WP_Application_Passwords::delete_all_application_passwords( (int) $uid );
			$total += is_wp_error( $n ) ? 0 : (int) $n;
		}
		/* translators: %d: count */
		$message = sprintf( _n( 'Deleted %d application password.', 'Deleted %d application passwords.', $total, 'wpav' ), $total );
		WPAV_Logger::log( 'tool_app_passwords', $message, 'medium' );
		return array(
			'ok'      => true,
			'message' => $message,
		);
	}

	/* ------------------------------------------------------------------
	 * Security keys
	 * ------------------------------------------------------------------ */

	/**
	 * Path of wp-config.php.
	 *
	 * @return string
	 */
	public static function config_path() {
		if ( file_exists( ABSPATH . 'wp-config.php' ) ) {
			return wp_normalize_path( ABSPATH . 'wp-config.php' );
		}
		$up = wp_normalize_path( dirname( ABSPATH ) ) . '/wp-config.php';
		return file_exists( $up ) && ! file_exists( dirname( ABSPATH ) . '/wp-settings.php' ) ? $up : '';
	}

	/**
	 * Whether the keys can be changed automatically.
	 *
	 * @return array { ok, message }
	 */
	public static function can_rotate_salts() {
		$path = self::config_path();
		if ( ! $path ) {
			return array(
				'ok'      => false,
				'message' => __( 'wp-config.php was not found.', 'wpav' ),
			);
		}
		if ( ! wp_is_writable( $path ) ) {
			return array(
				'ok'      => false,
				'message' => __( 'wp-config.php is not writable. Change the keys by hand: replace the eight lines starting with define( \'AUTH_KEY\' … with new ones from https://api.wordpress.org/secret-key/1.1/salt/', 'wpav' ),
			);
		}
		$found = self::find_salts( (string) file_get_contents( $path ) ); // phpcs:ignore
		if ( count( $found ) !== count( self::SALT_NAMES ) ) {
			return array(
				'ok'      => false,
				'message' => __( 'The security keys are not defined in the usual way in wp-config.php, so WPAV will not change them. Ask your host or developer.', 'wpav' ),
			);
		}
		return array(
			'ok'      => true,
			'message' => '',
		);
	}

	/**
	 * Locates the define() lines of the keys.
	 *
	 * @param string $config File content.
	 * @return array name => array( full match, offset )
	 */
	private static function find_salts( $config ) {
		$found = array();
		foreach ( self::SALT_NAMES as $name ) {
			$re = '/define\s*\(\s*([\'"])' . $name . '\1\s*,\s*([\'"])((?:\\\\.|(?!\2).)*)\2\s*\)\s*;/s';
			if ( 1 === preg_match_all( $re, $config, $m, PREG_OFFSET_CAPTURE ) ) {
				$found[ $name ] = $m[0][0];
			}
		}
		return $found;
	}

	/**
	 * A random key without characters that need escaping in PHP strings.
	 *
	 * @return string
	 */
	private static function random_key() {
		$chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#%^&*()-_[]{}<>~+=,.;:/?|';
		$out   = '';
		$max   = strlen( $chars ) - 1;
		for ( $i = 0; $i < 64; $i++ ) {
			$out .= $chars[ random_int( 0, $max ) ];
		}
		return $out;
	}

	/**
	 * Replaces the eight secret keys in wp-config.php. Everybody (also
	 * attackers holding a stolen login cookie) is signed out. A backup of
	 * wp-config.php goes into the quarantine; if the site stops working the
	 * old file is put back immediately. Data WPAV encrypted or signed with the
	 * old keys is converted first.
	 *
	 * @return array { ok, message, logout }
	 */
	public static function rotate_salts() {
		$check = self::can_rotate_salts();
		if ( ! $check['ok'] ) {
			return $check;
		}
		$path   = self::config_path();
		$before = (string) file_get_contents( $path ); // phpcs:ignore
		$found  = self::find_salts( $before );
		$new    = array();
		foreach ( self::SALT_NAMES as $name ) {
			$new[ $name ] = self::random_key();
		}
		// Replace from the end so offsets stay valid.
		uasort(
			$found,
			static function ( $a, $b ) {
				return $b[1] - $a[1];
			}
		);
		$after = $before;
		foreach ( $found as $name => $match ) {
			$line  = "define( '" . $name . "', '" . $new[ $name ] . "' );";
			$after = substr_replace( $after, $line, $match[1], strlen( $match[0] ) );
		}

		$qid = WPAV_Quarantine::quarantine_file(
			$path,
			array(
				'mode'   => 'backup',
				'reason' => __( 'Backup before WPAV changed the security keys', 'wpav' ),
			)
		);
		if ( is_wp_error( $qid ) ) {
			return array(
				'ok'      => false,
				/* translators: %s: error */
				'message' => sprintf( __( 'No backup of wp-config.php could be made, so nothing was changed: %s', 'wpav' ), $qid->get_error_message() ),
			);
		}
		if ( false === file_put_contents( $path, $after, LOCK_EX ) ) { // phpcs:ignore
			return array(
				'ok'      => false,
				'message' => __( 'wp-config.php could not be written.', 'wpav' ),
			);
		}
		if ( function_exists( 'opcache_invalidate' ) ) {
			@opcache_invalidate( $path, true ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		}
		if ( false === WPAV_Remediation::site_healthy() ) {
			file_put_contents( $path, $before, LOCK_EX ); // phpcs:ignore
			if ( function_exists( 'opcache_invalidate' ) ) {
				@opcache_invalidate( $path, true ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			}
			WPAV_Logger::log( 'tool_salts_failed', __( 'Changing the security keys broke the site; wp-config.php was put back.', 'wpav' ), 'high' );
			return array(
				'ok'      => false,
				'message' => __( 'The site stopped responding after the change, so the original wp-config.php was put back. Nothing else was changed.', 'wpav' ),
			);
		}
		// Convert what depends on the old keys (this request still runs with them).
		WPAV_AI::reencrypt_key( hash( 'sha256', 'wpav|' . $new['SECURE_AUTH_KEY'] . $new['SECURE_AUTH_SALT'], true ) );
		WPAV_User_Guard::resign( $new['AUTH_KEY'] . $new['AUTH_SALT'] );

		WPAV_Logger::log( 'tool_salts', __( 'The WordPress security keys were changed. All users were signed out.', 'wpav' ), 'medium', array( 'backup' => $qid ) );
		return array(
			'ok'      => true,
			'logout'  => true,
			'message' => __( 'New security keys are in place. Everybody has been signed out, including you: please sign in again. A backup of the old wp-config.php is in the quarantine.', 'wpav' ),
		);
	}

	/* ------------------------------------------------------------------
	 * Baseline and detection test
	 * ------------------------------------------------------------------ */

	/**
	 * Forgets the file baseline (after a big, planned change such as a
	 * redesign) and stores the current settings as the new normal.
	 *
	 * @return array { ok, message }
	 */
	public static function reset_baseline() {
		global $wpdb;
		$wpdb->query( "TRUNCATE TABLE {$wpdb->prefix}wpav_files" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		delete_option( WPAV_Scanner::FIM_READY );
		WPAV_Option_Guard::store_baseline();
		WPAV_Logger::log( 'tool_baseline', __( 'The file baseline was reset; the next scan records the current files as the new normal.', 'wpav' ), 'low' );
		return array(
			'ok'      => true,
			'message' => __( 'Done. The next full scan records the current files as the new normal; changes are reported again from the scan after that.', 'wpav' ),
		);
	}

	/**
	 * Path of the detection test file.
	 *
	 * @return string
	 */
	private static function test_path() {
		$up = wp_get_upload_dir();
		return empty( $up['basedir'] ) ? '' : wp_normalize_path( $up['basedir'] ) . '/' . self::TEST_FILE;
	}

	/**
	 * Writes a harmless file that WPAV must detect and quarantine.
	 *
	 * @return array { ok, message }
	 */
	public static function create_test_file() {
		$path = self::test_path();
		if ( ! $path || false === @file_put_contents( $path, WPAV_Signatures::test_file_content() ) ) { // phpcs:ignore
			return array(
				'ok'      => false,
				'message' => __( 'The test file could not be written to the uploads folder.', 'wpav' ),
			);
		}
		WPAV_Logger::log( 'tool_test_file', __( 'A harmless detection test file was created in the uploads folder.', 'wpav' ), 'info' );
		return array(
			'ok'      => true,
			/* translators: %s: path */
			'message' => sprintf( __( 'Created %s. Run a full scan: WPAV should report it as critical and (with automatic fixes on) move it into the quarantine.', 'wpav' ), WPAV_Utils::rel_path( $path ) ),
		);
	}

	/**
	 * Removes the test file if it is still there.
	 *
	 * @return array { ok, message }
	 */
	public static function delete_test_file() {
		$path = self::test_path();
		if ( $path && is_file( $path ) ) {
			@unlink( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
			WPAV_Scanner::fim_refresh( $path );
		}
		return array(
			'ok'      => true,
			'message' => __( 'The test file is gone.', 'wpav' ),
		);
	}

	/* ------------------------------------------------------------------
	 * Self-test
	 * ------------------------------------------------------------------ */

	/**
	 * Checks that everything WPAV needs works on this server.
	 *
	 * @return array[] { label, status: ok|warn|fail, message }
	 */
	public static function self_test() {
		global $wpdb;
		$out = array();
		$add = static function ( $label, $status, $message ) use ( &$out ) {
			$out[] = array(
				'label'   => $label,
				'status'  => $status,
				'message' => $message,
			);
		};

		// PHP.
		$missing = array();
		foreach ( array( 'openssl', 'tokenizer', 'json', 'hash', 'zip', 'zlib' ) as $ext ) {
			if ( ! extension_loaded( $ext ) ) {
				$missing[] = $ext;
			}
		}
		$add(
			__( 'PHP extensions', 'wpav' ),
			$missing ? ( array_intersect( $missing, array( 'openssl', 'tokenizer', 'json', 'hash' ) ) ? 'fail' : 'warn' ) : 'ok',
			/* translators: 1: PHP version, 2: missing extensions */
			$missing ? sprintf( __( 'PHP %1$s. Missing: %2$s.', 'wpav' ), PHP_VERSION, implode( ', ', $missing ) ) : sprintf( __( 'PHP %s with everything WPAV uses.', 'wpav' ), PHP_VERSION )
		);

		// Tables.
		$missing = array();
		foreach ( WPAV_Install::tables() as $table ) {
			if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) ) !== $table ) {
				$missing[] = $table;
			}
		}
		$add( __( 'Database tables', 'wpav' ), $missing ? 'fail' : 'ok', $missing ? implode( ', ', $missing ) : __( 'All present.', 'wpav' ) );

		// Quarantine.
		$qdir = WPAV_Quarantine::ensure_dir() ? WPAV_Quarantine::dir() : '';
		$add( __( 'Quarantine folder', 'wpav' ), $qdir && wp_is_writable( $qdir ) ? 'ok' : 'fail', $qdir ? WPAV_Utils::rel_path( $qdir ) : __( 'Cannot be created: wp-content/uploads is not writable.', 'wpav' ) );

		// Outgoing connections.
		$resp = wp_remote_head( 'https://api.wordpress.org/core/checksums/1.0/', array( 'timeout' => 10 ) );
		$add(
			__( 'Connection to WordPress.org', 'wpav' ),
			is_wp_error( $resp ) ? 'fail' : 'ok',
			is_wp_error( $resp ) ? $resp->get_error_message() : __( 'Official checksums can be downloaded.', 'wpav' )
		);
		if ( WPAV_AI::has_key() ) {
			$ai = WPAV_AI::test_connection();
			$add( __( 'Claude API', 'wpav' ), $ai['ok'] ? 'ok' : 'fail', $ai['message'] );
		} else {
			$add( __( 'Claude API', 'wpav' ), 'warn', WPAV_AI::status()['message'] );
		}

		// Loopback (background scans and the automatic-fix safety net).
		$healthy = WPAV_Remediation::site_healthy();
		$add(
			__( 'Loopback requests', 'wpav' ),
			true === $healthy ? 'ok' : 'warn',
			true === $healthy ? __( 'The site can reach itself (needed for background scans and the safety check after automatic fixes).', 'wpav' ) : __( 'The site cannot reach itself. Background scans still run through WP-Cron, but automatic fixes cannot be double-checked.', 'wpav' )
		);

		// Cron.
		$next = wp_next_scheduled( 'wpav_hourly' );
		if ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ) {
			$add( __( 'Scheduled tasks', 'wpav' ), $next && $next > time() - HOUR_IN_SECONDS ? 'ok' : 'warn', __( 'WP-Cron is disabled in wp-config.php: make sure the host runs wp-cron.php from a real cron job.', 'wpav' ) );
		} elseif ( ! $next ) {
			$add( __( 'Scheduled tasks', 'wpav' ), 'fail', __( 'WPAV tasks are not scheduled. Deactivate and activate WPAV.', 'wpav' ) );
		} elseif ( $next < time() - 2 * HOUR_IN_SECONDS ) {
			$add( __( 'Scheduled tasks', 'wpav' ), 'warn', __( 'Scheduled tasks are running late (few visitors?). Ask your host to call wp-cron.php every 15 minutes.', 'wpav' ) );
		} else {
			$add( __( 'Scheduled tasks', 'wpav' ), 'ok', __( 'Running.', 'wpav' ) );
		}

		// Uploads rule.
		if ( WPAV_Settings::get( 'harden_uploads_php' ) ) {
			$check = WPAV_Hardening::test_rules();
			$add( __( 'PHP blocked in uploads', 'wpav' ), true === $check['ok'] ? 'ok' : 'warn', $check['message'] );
		}

		// Integrity of WPAV itself.
		$manifest = WPAV_DIR . 'data/manifest.json';
		$add( __( 'WPAV file manifest', 'wpav' ), is_readable( $manifest ) ? 'ok' : 'warn', is_readable( $manifest ) ? __( 'WPAV can verify its own files.', 'wpav' ) : __( 'manifest.json is missing: WPAV cannot verify its own files.', 'wpav' ) );

		// Resources.
		$limit = (int) ini_get( 'max_execution_time' );
		$add(
			__( 'PHP limits', 'wpav' ),
			wp_convert_hr_to_bytes( ini_get( 'memory_limit' ) ) >= 64 * MB_IN_BYTES || '-1' === ini_get( 'memory_limit' ) ? 'ok' : 'warn',
			/* translators: 1: memory limit, 2: time limit */
			sprintf( __( 'Memory %1$s, time limit %2$s.', 'wpav' ), ini_get( 'memory_limit' ), $limit ? $limit . ' s' : __( 'none', 'wpav' ) )
		);

		WPAV_Logger::log( 'tool_self_test', __( 'Self-test run.', 'wpav' ), 'info' );
		return $out;
	}

	/* ------------------------------------------------------------------
	 * Export
	 * ------------------------------------------------------------------ */

	/**
	 * Streams findings or the activity log as CSV.
	 *
	 * @param string $what findings|log.
	 */
	public static function export_csv( $what ) {
		$what = 'log' === $what ? 'log' : 'findings';
		nocache_headers();
		header( 'Content-Type: text/csv; charset=UTF-8' );
		header( 'Content-Disposition: attachment; filename="wpav-' . $what . '-' . gmdate( 'Y-m-d' ) . '.csv"' );
		$out = fopen( 'php://output', 'w' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		fwrite( $out, "\xEF\xBB\xBF" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- UTF-8 BOM for Excel.
		if ( 'log' === $what ) {
			fputcsv( $out, array( 'time_utc', 'severity', 'event', 'message', 'user_id', 'ip' ) );
			$page = 1;
			do {
				$rows = WPAV_Logger::query(
					array(
						'per_page' => 500,
						'page'     => $page,
					)
				);
				foreach ( $rows['items'] as $r ) {
					fputcsv( $out, self::csv_safe( array( $r['created_at'], $r['severity'], $r['event'], $r['message'], $r['user_id'], $r['ip'] ) ) );
				}
				$page++;
			} while ( count( $rows['items'] ) === 500 && $page < 200 );
		} else {
			fputcsv( $out, array( 'id', 'severity', 'type', 'status', 'action', 'path', 'title', 'claude_verdict', 'claude_confidence', 'first_seen_utc', 'last_seen_utc' ) );
			$page = 1;
			do {
				$rows = WPAV_Findings::query(
					array(
						'status'   => 'all',
						'per_page' => 500,
						'page'     => $page,
					)
				);
				foreach ( $rows['items'] as $r ) {
					fputcsv( $out, self::csv_safe( array( $r['id'], $r['severity'], $r['type'], $r['status'], $r['action_taken'], $r['path'], $r['title'], $r['ai_verdict'], $r['ai_confidence'], $r['first_seen'], $r['last_seen'] ) ) );
				}
				$page++;
			} while ( count( $rows['items'] ) === 500 && $page < 200 );
		}
		fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		exit;
	}

	/**
	 * Stops spreadsheet formula injection (cells starting with = + - @).
	 *
	 * @param array $row Row.
	 * @return array
	 */
	private static function csv_safe( array $row ) {
		foreach ( $row as $k => $v ) {
			$v = (string) $v;
			if ( '' !== $v && in_array( $v[0], array( '=', '+', '-', '@', "\t", "\r" ), true ) ) {
				$v = "'" . $v;
			}
			$row[ $k ] = $v;
		}
		return $row;
	}
}

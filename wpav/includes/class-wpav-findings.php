<?php
/**
 * Findings store (threats and issues found by scans and guards).
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Findings.
 */
class WPAV_Findings {

	/**
	 * Finding types created by full scans; open ones not seen in the latest
	 * full scan are resolved automatically ("no longer present").
	 */
	const SCAN_TYPES = array(
		'core_modified', 'core_unknown', 'core_missing', 'plugin_modified', 'plugin_unknown',
		'theme_modified', 'theme_unknown', 'malware', 'php_in_uploads', 'hidden_php', 'suspicious_file',
		'htaccess', 'mu_plugin', 'dropin', 'new_file', 'changed_file', 'new_component', 'self_modified',
		'user_unapproved', 'user_hidden', 'app_password', 'admin_username', 'db_injection', 'option_risk',
		'plugin_hidden', 'plugin_closed', 'plugin_abandoned', 'malware_option', 'core_mass_modified',
	);

	/**
	 * Types that refer to a file on disk (actions such as quarantine apply).
	 */
	const FILE_TYPES = array(
		'core_modified', 'core_unknown', 'plugin_modified', 'plugin_unknown', 'theme_modified', 'theme_unknown',
		'malware', 'php_in_uploads', 'hidden_php', 'suspicious_file', 'htaccess', 'mu_plugin', 'dropin',
		'new_file', 'changed_file', 'self_modified', 'backdoor_origin',
	);

	/**
	 * Table name.
	 *
	 * @return string
	 */
	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'wpav_findings';
	}

	/**
	 * Human label of a type.
	 *
	 * @param string $type Type.
	 * @return string
	 */
	public static function type_label( $type ) {
		$labels = array(
			'core_modified'      => __( 'Modified core file', 'wpav' ),
			'core_mass_modified' => __( 'Core files mismatch', 'wpav' ),
			'core_unknown'       => __( 'Unknown file in core folder', 'wpav' ),
			'core_missing'       => __( 'Missing core files', 'wpav' ),
			'plugin_modified'    => __( 'Modified plugin file', 'wpav' ),
			'plugin_unknown'     => __( 'Unknown file in plugin', 'wpav' ),
			'theme_modified'     => __( 'Modified theme file', 'wpav' ),
			'theme_unknown'      => __( 'Unknown file in theme', 'wpav' ),
			'malware'            => __( 'Malicious code', 'wpav' ),
			'php_in_uploads'     => __( 'PHP file in uploads', 'wpav' ),
			'hidden_php'         => __( 'PHP hidden in non-PHP file', 'wpav' ),
			'suspicious_file'    => __( 'Suspicious file', 'wpav' ),
			'htaccess'           => __( 'Malicious server config', 'wpav' ),
			'mu_plugin'          => __( 'Must-use plugin', 'wpav' ),
			'dropin'             => __( 'Drop-in', 'wpav' ),
			'new_file'           => __( 'New file', 'wpav' ),
			'changed_file'       => __( 'Changed file', 'wpav' ),
			'new_component'      => __( 'New plugin/theme', 'wpav' ),
			'self_modified'      => __( 'WPAV file tampered', 'wpav' ),
			'backdoor_origin'    => __( 'Backdoor suspect', 'wpav' ),
			'user_unapproved'    => __( 'Unapproved privileged user', 'wpav' ),
			'user_violation'     => __( 'Unauthorized account', 'wpav' ),
			'user_hidden'        => __( 'Hidden administrator', 'wpav' ),
			'user_tamper'        => __( 'Account tampering', 'wpav' ),
			'app_password'       => __( 'Application password', 'wpav' ),
			'admin_username'     => __( '"admin" username', 'wpav' ),
			'db_injection'       => __( 'Injected script in database', 'wpav' ),
			'option_risk'        => __( 'Risky setting', 'wpav' ),
			'option_tamper'      => __( 'Setting tampering blocked', 'wpav' ),
			'plugin_hidden'      => __( 'Hidden plugin', 'wpav' ),
			'plugin_closed'      => __( 'Plugin closed on WordPress.org', 'wpav' ),
			'plugin_abandoned'   => __( 'Abandoned plugin', 'wpav' ),
			'malware_option'     => __( 'Known malware option', 'wpav' ),
		);
		return isset( $labels[ $type ] ) ? $labels[ $type ] : $type;
	}

	/**
	 * Inserts a finding or refreshes the existing one with the same fingerprint
	 * (type + path + file hash). Detects re-infections.
	 *
	 * @param array $f { type, severity, path, file_hash, title, details, scan_id, ai_status }.
	 * @return array { id, state: new|existing|reopened|reappeared|reinfected }
	 */
	public static function upsert( array $f ) {
		global $wpdb;
		$f     = wp_parse_args(
			$f,
			array(
				'type'      => '',
				'severity'  => 'medium',
				'path'      => '',
				'file_hash' => '',
				'title'     => '',
				'details'   => array(),
				'scan_id'   => 0,
				'ai_status' => 'none',
			)
		);
		$table = self::table();
		$fp    = md5( $f['type'] . '|' . $f['path'] . '|' . $f['file_hash'] );
		$now   = current_time( 'mysql', true );

		$existing = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE fingerprint = %s", $fp ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		if ( $existing ) {
			$state  = 'existing';
			$update = array(
				'last_seen'  => $now,
				'updated_at' => $now,
				'scan_id'    => $f['scan_id'] ? (int) $f['scan_id'] : (int) $existing['scan_id'],
			);
			$details = WPAV_Utils::unjson( $existing['details'] );
			$details = array_merge( $details, (array) $f['details'] );
			if ( 'resolved' === $existing['status'] && 'gone' === $existing['action_taken'] ) {
				$state                  = 'reopened';
				$update['status']       = 'open';
				$update['action_taken'] = '';
			} elseif ( in_array( $existing['status'], array( 'quarantined', 'deleted', 'restored', 'cleaned' ), true ) ) {
				// The exact same file is back after we removed or replaced it.
				$state                  = 'reappeared';
				$update['status']       = 'open';
				$update['action_taken'] = '';
				$details['reappeared']  = $existing['status'];
				$update['severity']     = WPAV_Utils::max_severity( 'high', $f['severity'] );
			}
			if ( 'done' !== $existing['ai_status'] && 'reappeared' !== $state ) {
				$update['severity'] = $f['severity'];
			}
			$update['details'] = WPAV_Utils::json( $details );
			$wpdb->update( $table, $update, array( 'id' => (int) $existing['id'] ) );
			return array(
				'id'    => (int) $existing['id'],
				'state' => $state,
			);
		}

		$state = 'new';
		if ( $f['path'] ) {
			$prev = $wpdb->get_var( $wpdb->prepare( "SELECT status FROM {$table} WHERE path_hash = %s AND status IN ('quarantined','restored','deleted','cleaned') ORDER BY id DESC LIMIT 1", md5( $f['path'] ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			if ( $prev ) {
				$state                      = 'reinfected';
				$f['details']['reinfected'] = $prev;
				$f['severity']              = WPAV_Utils::max_severity( 'high', $f['severity'] );
			}
		}
		$wpdb->insert(
			$table,
			array(
				'fingerprint' => $fp,
				'scan_id'     => (int) $f['scan_id'],
				'type'        => $f['type'],
				'severity'    => $f['severity'],
				'path'        => $f['path'],
				'path_hash'   => $f['path'] ? md5( $f['path'] ) : '',
				'file_hash'   => (string) $f['file_hash'],
				'title'       => wp_strip_all_tags( $f['title'] ),
				'details'     => WPAV_Utils::json( $f['details'] ),
				'ai_status'   => $f['ai_status'],
				'status'      => 'open',
				'first_seen'  => $now,
				'last_seen'   => $now,
				'updated_at'  => $now,
			)
		);
		return array(
			'id'    => (int) $wpdb->insert_id,
			'state' => $state,
		);
	}

	/**
	 * One finding.
	 *
	 * @param int $id ID.
	 * @return array|null
	 */
	public static function get( $id ) {
		global $wpdb;
		$table = self::table();
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", $id ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		return $row ? $row : null;
	}

	/**
	 * Updates columns of a finding.
	 *
	 * @param int   $id   ID.
	 * @param array $data Columns.
	 */
	public static function update( $id, array $data ) {
		global $wpdb;
		if ( isset( $data['details'] ) && is_array( $data['details'] ) ) {
			$data['details'] = WPAV_Utils::json( $data['details'] );
		}
		if ( isset( $data['ai_result'] ) && is_array( $data['ai_result'] ) ) {
			$data['ai_result'] = WPAV_Utils::json( $data['ai_result'] );
		}
		$data['updated_at'] = current_time( 'mysql', true );
		$wpdb->update( self::table(), $data, array( 'id' => (int) $id ) );
	}

	/**
	 * Merges keys into a finding's details.
	 *
	 * @param int   $id   ID.
	 * @param array $add  Keys to merge.
	 */
	public static function add_details( $id, array $add ) {
		$f = self::get( $id );
		if ( ! $f ) {
			return;
		}
		self::update( $id, array( 'details' => array_merge( WPAV_Utils::unjson( $f['details'] ), $add ) ) );
	}

	/**
	 * Lists findings.
	 *
	 * @param array $args { status, severity, type, search, per_page, page, orderby }.
	 * @return array { items, total }
	 */
	public static function query( array $args = array() ) {
		global $wpdb;
		$args  = wp_parse_args(
			$args,
			array(
				'status'   => 'open',
				'severity' => '',
				'type'     => '',
				'search'   => '',
				'per_page' => 50,
				'page'     => 1,
			)
		);
		$where = array( '1=1' );
		$vals  = array();
		if ( $args['status'] && 'all' !== $args['status'] ) {
			$where[] = 'status = %s';
			$vals[]  = $args['status'];
		}
		if ( $args['severity'] ) {
			$where[] = 'severity = %s';
			$vals[]  = $args['severity'];
		}
		if ( $args['type'] ) {
			$where[] = 'type = %s';
			$vals[]  = $args['type'];
		}
		if ( preg_match( '/^#(\d+)$/', (string) $args['search'], $m ) ) {
			$where[] = 'id = %d'; // "#123" finds one issue (links from the quarantine).
			$vals[]  = (int) $m[1];
		} elseif ( $args['search'] ) {
			$like    = '%' . $wpdb->esc_like( $args['search'] ) . '%';
			$where[] = '(path LIKE %s OR title LIKE %s)';
			$vals[]  = $like;
			$vals[]  = $like;
		}
		$table    = self::table();
		$sql_w    = implode( ' AND ', $where );
		$per_page = max( 1, (int) $args['per_page'] );
		$offset   = max( 0, ( (int) $args['page'] - 1 ) * $per_page );
		$order    = "FIELD(severity,'critical','high','medium','low','info'), last_seen DESC, id DESC";

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$count_sql = "SELECT COUNT(*) FROM {$table} WHERE {$sql_w}";
		$total     = (int) ( $vals ? $wpdb->get_var( $wpdb->prepare( $count_sql, $vals ) ) : $wpdb->get_var( $count_sql ) );
		$items     = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE {$sql_w} ORDER BY {$order} LIMIT %d OFFSET %d", array_merge( $vals, array( $per_page, $offset ) ) ), ARRAY_A );
		// phpcs:enable

		return array(
			'items' => $items ? $items : array(),
			'total' => $total,
		);
	}

	/**
	 * Open findings counted by severity.
	 *
	 * @return array severity => count, plus 'total'.
	 */
	public static function open_counts() {
		global $wpdb;
		$table  = self::table();
		$rows   = $wpdb->get_results( "SELECT severity, COUNT(*) AS n FROM {$table} WHERE status = 'open' GROUP BY severity", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$counts = array_fill_keys( WPAV_Utils::SEVERITIES, 0 );
		foreach ( (array) $rows as $row ) {
			$counts[ $row['severity'] ] = (int) $row['n'];
		}
		$counts['total'] = array_sum( $counts );
		return $counts;
	}

	/**
	 * Counts findings by status.
	 *
	 * @return array status => count.
	 */
	public static function status_counts() {
		global $wpdb;
		$table = self::table();
		$rows  = $wpdb->get_results( "SELECT status, COUNT(*) AS n FROM {$table} GROUP BY status", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$out   = array();
		foreach ( (array) $rows as $row ) {
			$out[ $row['status'] ] = (int) $row['n'];
		}
		return $out;
	}

	/**
	 * Resolves open scan findings that the given full scan no longer found.
	 *
	 * @param int $scan_id Scan ID.
	 * @return int Rows resolved.
	 */
	public static function resolve_stale( $scan_id ) {
		global $wpdb;
		$table = self::table();
		$types = "'" . implode( "','", array_map( 'esc_sql', self::SCAN_TYPES ) ) . "'";
		return (int) $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET status = 'resolved', action_taken = 'gone', updated_at = %s WHERE status = 'open' AND scan_id < %d AND scan_id > 0 AND type IN ({$types})", current_time( 'mysql', true ), $scan_id ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}

	/**
	 * Next finding waiting for AI analysis (most severe first).
	 *
	 * @return int|null
	 */
	public static function next_ai_queued() {
		global $wpdb;
		$table = self::table();
		$id    = $wpdb->get_var( "SELECT id FROM {$table} WHERE ai_status = 'queued' AND status = 'open' ORDER BY FIELD(severity,'critical','high','medium','low','info'), id ASC LIMIT 1" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		return $id ? (int) $id : null;
	}

	/**
	 * Number of findings waiting for AI analysis.
	 *
	 * @return int
	 */
	public static function ai_queue_size() {
		global $wpdb;
		$table = self::table();
		return (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table} WHERE ai_status = 'queued' AND status = 'open'" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}

	/**
	 * A previous AI result for identical file content (avoids paying twice).
	 *
	 * @param string $sha256     File hash.
	 * @param int    $exclude_id Finding to exclude.
	 * @return array|null Row with ai_verdict, ai_confidence, ai_result.
	 */
	public static function ai_result_for_hash( $sha256, $exclude_id = 0 ) {
		global $wpdb;
		if ( ! $sha256 ) {
			return null;
		}
		$table = self::table();
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT ai_verdict, ai_confidence, ai_result FROM {$table} WHERE file_hash = %s AND ai_status = 'done' AND id <> %d ORDER BY id DESC LIMIT 1", $sha256, $exclude_id ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		return $row ? $row : null;
	}

	/**
	 * Marks still-queued AI analyses as skipped (per-scan limit reached).
	 *
	 * @param int $scan_id Scan ID.
	 */
	public static function skip_queued_for_scan( $scan_id ) {
		global $wpdb;
		$table = self::table();
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET ai_status = 'skipped' WHERE ai_status = 'queued' AND scan_id = %d", $scan_id ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}

	/**
	 * Findings waiting for an automatic decision.
	 *
	 * @param int $limit Max rows.
	 * @return array[]
	 */
	public static function pending_remediation( $limit = 100 ) {
		global $wpdb;
		$table = self::table();
		$types = "'" . implode( "','", array_map( 'esc_sql', self::FILE_TYPES ) ) . "'";
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE status = 'open' AND action_taken = '' AND ai_status <> 'queued' AND type IN ({$types}) ORDER BY FIELD(severity,'critical','high','medium','low','info'), id ASC LIMIT %d", $limit ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}

	/**
	 * Recently created/reopened findings (for reports).
	 *
	 * @param string $since UTC datetime.
	 * @param int    $limit Max rows.
	 * @return array[]
	 */
	public static function since( $since, $limit = 50 ) {
		global $wpdb;
		$table = self::table();
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE updated_at >= %s ORDER BY FIELD(severity,'critical','high','medium','low','info'), id DESC LIMIT %d", $since, $limit ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}
}

<?php
/**
 * Activity log.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Logger.
 */
class WPAV_Logger {

	/**
	 * Table name.
	 *
	 * @return string
	 */
	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'wpav_log';
	}

	/**
	 * Adds an entry.
	 *
	 * @param string $event    Event key (e.g. scan_finished).
	 * @param string $message  Human readable message.
	 * @param string $severity info|low|medium|high|critical.
	 * @param array  $context  Extra data.
	 * @return int Entry ID.
	 */
	public static function log( $event, $message, $severity = 'info', array $context = array() ) {
		global $wpdb;
		$user_id = 0;
		if ( function_exists( 'wp_get_current_user' ) && did_action( 'plugins_loaded' ) ) {
			$user_id = get_current_user_id();
		}
		$suppress = $wpdb->suppress_errors( true );
		$wpdb->insert(
			self::table(),
			array(
				'created_at' => current_time( 'mysql', true ),
				'event'      => substr( sanitize_key( $event ), 0, 50 ),
				'severity'   => in_array( $severity, WPAV_Utils::SEVERITIES, true ) ? $severity : 'info',
				'message'    => wp_strip_all_tags( $message ),
				'context'    => $context ? WPAV_Utils::json( $context ) : '',
				'user_id'    => $user_id,
				'ip'         => WPAV_Utils::client_ip(),
			),
			array( '%s', '%s', '%s', '%s', '%s', '%d', '%s' )
		);
		$wpdb->suppress_errors( $suppress );
		return (int) $wpdb->insert_id;
	}

	/**
	 * Queries the log.
	 *
	 * @param array $args { severity, event, search, since (UTC datetime), per_page, page }.
	 * @return array { items, total }
	 */
	public static function query( array $args = array() ) {
		global $wpdb;
		$args  = wp_parse_args(
			$args,
			array(
				'severity' => '',
				'event'    => '',
				'search'   => '',
				'since'    => '',
				'per_page' => 50,
				'page'     => 1,
			)
		);
		$where = array( '1=1' );
		$vals  = array();
		if ( $args['severity'] ) {
			$where[] = 'severity = %s';
			$vals[]  = $args['severity'];
		}
		if ( $args['event'] ) {
			$where[] = 'event = %s';
			$vals[]  = $args['event'];
		}
		if ( $args['search'] ) {
			$where[] = '(message LIKE %s OR ip LIKE %s)';
			$like    = '%' . $wpdb->esc_like( $args['search'] ) . '%';
			$vals[]  = $like;
			$vals[]  = $like;
		}
		if ( $args['since'] ) {
			$where[] = 'created_at >= %s';
			$vals[]  = $args['since'];
		}
		$table    = self::table();
		$sql_w    = implode( ' AND ', $where );
		$per_page = max( 1, (int) $args['per_page'] );
		$offset   = max( 0, ( (int) $args['page'] - 1 ) * $per_page );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$count_sql = "SELECT COUNT(*) FROM {$table} WHERE {$sql_w}";
		$total     = (int) ( $vals ? $wpdb->get_var( $wpdb->prepare( $count_sql, $vals ) ) : $wpdb->get_var( $count_sql ) );
		$list_sql  = "SELECT * FROM {$table} WHERE {$sql_w} ORDER BY id DESC LIMIT %d OFFSET %d";
		$items     = $wpdb->get_results( $wpdb->prepare( $list_sql, array_merge( $vals, array( $per_page, $offset ) ) ), ARRAY_A );
		// phpcs:enable

		return array(
			'items' => $items ? $items : array(),
			'total' => $total,
		);
	}

	/**
	 * Distinct event keys (for the filter dropdown).
	 *
	 * @return string[]
	 */
	public static function events() {
		global $wpdb;
		$table = self::table();
		return (array) $wpdb->get_col( "SELECT DISTINCT event FROM {$table} ORDER BY event ASC" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}

	/**
	 * Counts events since a UTC datetime.
	 *
	 * @param string $event Event key.
	 * @param string $since UTC datetime.
	 * @return int
	 */
	public static function count_since( $event, $since ) {
		global $wpdb;
		$table = self::table();
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE event = %s AND created_at >= %s", $event, $since ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}

	/**
	 * Deletes entries older than N days.
	 *
	 * @param int $days Days.
	 */
	public static function prune( $days = 90 ) {
		global $wpdb;
		$table = self::table();
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE created_at < %s", gmdate( 'Y-m-d H:i:s', time() - (int) $days * DAY_IN_SECONDS ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}

	/**
	 * Empties the log.
	 */
	public static function clear() {
		global $wpdb;
		$table = self::table();
		$wpdb->query( "TRUNCATE TABLE {$table}" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}
}

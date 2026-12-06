<?php
/**
 * Small persistent cache (checksum manifests, original files) in its own table,
 * so large data never bloats wp_options.
 *
 * Each entry is written in one statement, and the database server refuses any
 * statement above its max_allowed_packet (1 MB in XAMPP, 4 MB by default in
 * MySQL 5.7) and then drops the connection. An entry that would not fit is
 * therefore kept for the current request only.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Cache.
 */
class WPAV_Cache {

	/**
	 * Bytes kept free for the rest of the statement (table, key, other columns).
	 */
	const QUERY_ROOM = 1024;

	/**
	 * In-request memo.
	 *
	 * @var array
	 */
	private static $memo = array();

	/**
	 * The server's max_allowed_packet (null until asked, 0 when unknown).
	 *
	 * @var int|null
	 */
	private static $max_packet = null;

	/**
	 * Table name.
	 *
	 * @return string
	 */
	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'wpav_cache';
	}

	/**
	 * Reads a value stored with set(). Returns null when missing or expired.
	 *
	 * @param string $key Key.
	 * @return mixed|null
	 */
	public static function get( $key ) {
		if ( array_key_exists( $key, self::$memo ) ) {
			return self::$memo[ $key ];
		}
		$row = self::read( $key );
		$raw = null === $row ? false : base64_decode( $row, true );
		if ( false === $raw ) {
			return null; // Missing, expired, or stored with set_raw().
		}
		if ( function_exists( 'gzuncompress' ) ) {
			$unzipped = @gzuncompress( $raw ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( false !== $unzipped ) {
				$raw = $unzipped;
			}
		}
		$value = json_decode( $raw, true );
		self::remember( $key, $value );
		return $value;
	}

	/**
	 * Stores a value (JSON-serialisable).
	 *
	 * @param string $key   Key.
	 * @param mixed  $value Value.
	 * @param int    $ttl   Seconds (0 = forever).
	 * @return bool Whether it was stored (false: kept for this request only).
	 */
	public static function set( $key, $value, $ttl = 0 ) {
		$data = wp_json_encode( $value );
		if ( false === $data ) {
			return false;
		}
		if ( function_exists( 'gzcompress' ) ) {
			$data = gzcompress( $data, 6 );
		}
		return self::write( $key, base64_encode( $data ), $value, $ttl );
	}

	/**
	 * Reads bytes stored with set_raw(). Returns null when missing or expired.
	 *
	 * @param string $key Key.
	 * @return string|null
	 */
	public static function get_raw( $key ) {
		if ( array_key_exists( $key, self::$memo ) ) {
			return is_string( self::$memo[ $key ] ) ? self::$memo[ $key ] : null;
		}
		$row   = (string) self::read( $key );
		$bytes = false;
		if ( 0 === strpos( $row, 'rawz:' ) && function_exists( 'gzuncompress' ) ) {
			$bytes = base64_decode( substr( $row, 5 ), true );
			$bytes = false === $bytes ? false : @gzuncompress( $bytes ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		} elseif ( 0 === strpos( $row, 'raw:' ) ) {
			$bytes = base64_decode( substr( $row, 4 ), true );
		}
		if ( false === $bytes ) {
			return null; // Missing, expired, damaged, or stored with set().
		}
		self::remember( $key, $bytes );
		return $bytes;
	}

	/**
	 * Stores a string of bytes, such as a file, compressed as it is. set() would
	 * have to wrap binary data in base64 inside JSON, which takes more room and
	 * much more memory.
	 *
	 * @param string $key   Key.
	 * @param string $bytes Bytes.
	 * @param int    $ttl   Seconds (0 = forever).
	 * @return bool Whether it was stored (false: kept for this request only).
	 */
	public static function set_raw( $key, $bytes, $ttl = 0 ) {
		$bytes = (string) $bytes;
		$row   = function_exists( 'gzcompress' ) ? 'rawz:' . base64_encode( gzcompress( $bytes, 6 ) ) : 'raw:' . base64_encode( $bytes );
		return self::write( $key, $row, $bytes, $ttl );
	}

	/**
	 * Deletes a key.
	 *
	 * @param string $key Key.
	 */
	public static function delete( $key ) {
		global $wpdb;
		unset( self::$memo[ $key ] );
		$wpdb->delete( self::table(), array( 'cache_key' => $key ), array( '%s' ) );
	}

	/**
	 * Removes expired rows.
	 */
	public static function purge_expired() {
		global $wpdb;
		$table = self::table();
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE expires > 0 AND expires < %d", time() ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}

	/**
	 * The largest statement the database server accepts, in bytes (0 = unknown).
	 *
	 * @return int
	 */
	public static function max_packet() {
		global $wpdb;
		if ( null === self::$max_packet ) {
			$suppress         = $wpdb->suppress_errors( true );
			self::$max_packet = max( 0, (int) $wpdb->get_var( 'SELECT @@max_allowed_packet' ) );
			$wpdb->suppress_errors( $suppress );
		}
		/**
		 * Filters the largest statement WPAV sends to store a cache entry (used by tests).
		 *
		 * @param int $bytes The database server's max_allowed_packet; 0 when unknown (no limit).
		 */
		return max( 0, (int) apply_filters( 'wpav_cache_max_packet', self::$max_packet ) );
	}

	/**
	 * Reads a stored row. Null when missing or expired.
	 *
	 * @param string $key Key.
	 * @return string|null
	 */
	private static function read( $key ) {
		global $wpdb;
		$table    = self::table();
		$suppress = $wpdb->suppress_errors( true );
		$row      = $wpdb->get_row( $wpdb->prepare( "SELECT cache_value, expires FROM {$table} WHERE cache_key = %s", $key ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->suppress_errors( $suppress );
		if ( ! $row || ( (int) $row->expires && (int) $row->expires < time() ) ) {
			return null;
		}
		return (string) $row->cache_value;
	}

	/**
	 * Writes a row, unless the statement would be too big for the server, which
	 * would refuse it and drop the connection. The value is then kept for this
	 * request only, and an older row under the key is removed so that it is not
	 * served later.
	 *
	 * @param string $key   Key.
	 * @param string $row   Encoded value.
	 * @param mixed  $value Value, for the in-request memo.
	 * @param int    $ttl   Seconds (0 = forever).
	 * @return bool Whether it was stored.
	 */
	private static function write( $key, $row, $value, $ttl ) {
		global $wpdb;
		$limit  = self::max_packet();
		$stored = false;
		if ( $limit && strlen( $row ) + strlen( $key ) + self::QUERY_ROOM > $limit ) {
			self::delete( $key );
		} else {
			$suppress = $wpdb->suppress_errors( true );
			$stored   = false !== $wpdb->replace(
				self::table(),
				array(
					'cache_key'   => $key,
					'cache_value' => $row,
					'expires'     => $ttl ? time() + (int) $ttl : 0,
				),
				array( '%s', '%s', '%d' )
			);
			$wpdb->suppress_errors( $suppress );
		}
		self::remember( $key, $value );
		return $stored;
	}

	/**
	 * Keeps the in-request memo small (manifests can be large).
	 *
	 * @param string $key   Key.
	 * @param mixed  $value Value.
	 */
	private static function remember( $key, $value ) {
		if ( count( self::$memo ) > 6 ) {
			array_shift( self::$memo );
		}
		self::$memo[ $key ] = $value;
	}
}

<?php
/**
 * Small persistent cache (checksum manifests, original files) in its own table,
 * so large data never bloats wp_options.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Cache.
 */
class WPAV_Cache {

	/**
	 * In-request memo.
	 *
	 * @var array
	 */
	private static $memo = array();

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
	 * Reads a value. Returns null when missing or expired.
	 *
	 * @param string $key Key.
	 * @return mixed|null
	 */
	public static function get( $key ) {
		global $wpdb;
		if ( array_key_exists( $key, self::$memo ) ) {
			return self::$memo[ $key ];
		}
		$table    = self::table();
		$suppress = $wpdb->suppress_errors( true );
		$row      = $wpdb->get_row( $wpdb->prepare( "SELECT cache_value, expires FROM {$table} WHERE cache_key = %s", $key ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->suppress_errors( $suppress );
		if ( ! $row || ( (int) $row->expires && (int) $row->expires < time() ) ) {
			return null;
		}
		$raw = base64_decode( (string) $row->cache_value, true );
		if ( false === $raw ) {
			return null;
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
	 */
	public static function set( $key, $value, $ttl = 0 ) {
		global $wpdb;
		$data = wp_json_encode( $value );
		if ( false === $data ) {
			return;
		}
		if ( function_exists( 'gzcompress' ) ) {
			$data = gzcompress( $data, 6 );
		}
		$suppress = $wpdb->suppress_errors( true );
		$wpdb->replace(
			self::table(),
			array(
				'cache_key'   => $key,
				'cache_value' => base64_encode( $data ),
				'expires'     => $ttl ? time() + (int) $ttl : 0,
			),
			array( '%s', '%s', '%d' )
		);
		$wpdb->suppress_errors( $suppress );
		self::remember( $key, $value );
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

<?php
/**
 * WPAV's cache against the database server's limit on one statement
 * (max_allowed_packet: 1 MB in XAMPP, 4 MB by default in MySQL 5.7). An entry
 * too big for the server is kept for the request only: no database error, no
 * dropped connection and no outdated row left behind. Entries that fit are
 * read back intact, and files are stored as compressed bytes.
 *
 *   php cache.php
 */

require __DIR__ . '/bootstrap.php';

global $wpdb;

/**
 * Empties WPAV's in-request memo, so that the next read comes from the database.
 */
function wpav_c_forget() {
	$memo = new ReflectionProperty( 'WPAV_Cache', 'memo' );
	if ( PHP_VERSION_ID < 80100 ) {
		$memo->setAccessible( true );
	}
	$memo->setValue( null, array() );
}

/**
 * Size of the stored row for a key (-1 when there is none).
 *
 * @param string $key Key.
 * @return int
 */
function wpav_c_stored( $key ) {
	global $wpdb;
	$len = $wpdb->get_var( $wpdb->prepare( 'SELECT LENGTH(cache_value) FROM ' . WPAV_Cache::table() . ' WHERE cache_key = %s', $key ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
	return null === $len ? -1 : (int) $len;
}

$server = (int) $wpdb->get_var( 'SELECT @@max_allowed_packet' );
$keys   = array( 'wpav_test_json', 'wpav_test_bytes', 'wpav_test_text_json', 'wpav_test_text_raw', 'wpav_test_filter', 'wpav_test_near', 'wpav_test_big' );
printf( "The database server accepts statements up to %s.\n", size_format( $server, 1 ) );

echo "\n== 1. Entries that fit are stored and read back\n";
wpav_check( 'WPAV knows the server limit', WPAV_Cache::max_packet() === $server, size_format( WPAV_Cache::max_packet(), 1 ) );

$value = array(
	'files' => array( 'wp-load.php' => md5( 'x' ) ),
	'n'     => 3,
);
wpav_check( 'set() stores a value', true === WPAV_Cache::set( 'wpav_test_json', $value, HOUR_IN_SECONDS ) && wpav_c_stored( 'wpav_test_json' ) > 0 );
wpav_c_forget();
wpav_check( 'get() reads it back from the database', WPAV_Cache::get( 'wpav_test_json' ) === $value );

$bytes = random_bytes( 100000 ) . "\0\r\n" . str_repeat( '<?php echo 1; ?>', 5000 );
wpav_check( 'set_raw() stores bytes', true === WPAV_Cache::set_raw( 'wpav_test_bytes', $bytes, HOUR_IN_SECONDS ) );
wpav_c_forget();
wpav_check( 'get_raw() returns exactly the same bytes', WPAV_Cache::get_raw( 'wpav_test_bytes' ) === $bytes );
wpav_c_forget();
wpav_check( 'get() ignores an entry stored as bytes', null === WPAV_Cache::get( 'wpav_test_bytes' ) );
wpav_c_forget();
wpav_check( 'get_raw() ignores an entry stored as JSON', null === WPAV_Cache::get_raw( 'wpav_test_json' ) );

// A core file, stored the way WPAV kept originals before and the way it keeps them now.
$text = (string) file_get_contents( ABSPATH . WPINC . '/class-wp-query.php' );
WPAV_Cache::set( 'wpav_test_text_json', array( 'b64' => base64_encode( $text ) ), HOUR_IN_SECONDS );
WPAV_Cache::set_raw( 'wpav_test_text_raw', $text, HOUR_IN_SECONDS );
$old = wpav_c_stored( 'wpav_test_text_json' );
$new = wpav_c_stored( 'wpav_test_text_raw' );
wpav_check( 'a file stored as bytes takes less room than as base64 in JSON', $new > 0 && $new < $old, sprintf( '%s file: %s instead of %s', size_format( strlen( $text ), 1 ), size_format( $new, 1 ), size_format( $old, 1 ) ) );

echo "\n== 2. A lower limit from the wpav_cache_max_packet filter is honoured\n";
$lower = static function () {
	return 64 * KB_IN_BYTES;
};
add_filter( 'wpav_cache_max_packet', $lower );
$noise = random_bytes( 60 * KB_IN_BYTES ); // About 80 KB once compressed and encoded.
wpav_check( 'set_raw() declines bytes that would not fit', false === WPAV_Cache::set_raw( 'wpav_test_filter', $noise ) && -1 === wpav_c_stored( 'wpav_test_filter' ) );
wpav_check( 'set() declines a value that would not fit', false === WPAV_Cache::set( 'wpav_test_filter', array( 'b64' => base64_encode( $noise ) ) ) && -1 === wpav_c_stored( 'wpav_test_filter' ) );
wpav_check( 'what fits is still stored', true === WPAV_Cache::set_raw( 'wpav_test_filter', random_bytes( 40 * KB_IN_BYTES ) ) && wpav_c_stored( 'wpav_test_filter' ) > 0 );
remove_filter( 'wpav_cache_max_packet', $lower );

echo "\n== 3. Against the server's own limit\n";
if ( $server < 64 * KB_IN_BYTES || $server > 16 * MB_IN_BYTES ) {
	echo '[SKIP] a limit of ' . size_format( $server, 1 ) . " (this part needs 64 KB to 16 MB)\n";
} else {
	// Random bytes do not compress; base64 makes them 4/3 as long.
	$near = random_bytes( (int) ( ( $server - 8 * KB_IN_BYTES ) * 3 / 4 ) );
	$ok   = WPAV_Cache::set_raw( 'wpav_test_near', $near, HOUR_IN_SECONDS );
	wpav_check( 'a file just under the limit is stored', true === $ok && '' === $wpdb->last_error, size_format( wpav_c_stored( 'wpav_test_near' ), 1 ) . ' stored' . ( '' !== $wpdb->last_error ? ', ' . $wpdb->last_error : '' ) );

	WPAV_Cache::set( 'wpav_test_big', array( 'older' => true ), HOUR_IN_SECONDS );
	$conn = (int) $wpdb->get_var( 'SELECT CONNECTION_ID()' );
	$big  = random_bytes( $server ); // About 1.33 times the limit once encoded.
	$ok   = WPAV_Cache::set_raw( 'wpav_test_big', $big, HOUR_IN_SECONDS );
	$err  = $wpdb->last_error;
	wpav_check( 'a file over the limit is declined', false === $ok );
	wpav_check( 'without a database error', '' === $err, $err );
	wpav_check( 'and without the server dropping the connection', (int) $wpdb->get_var( 'SELECT CONNECTION_ID()' ) === $conn );
	wpav_check( 'the older entry under that key is removed', -1 === wpav_c_stored( 'wpav_test_big' ) );
	wpav_check( 'the file is still at hand for the rest of the request', WPAV_Cache::get_raw( 'wpav_test_big' ) === $big );

	// Control: the server itself refuses a statement that big (why the checks above matter).
	$suppress = $wpdb->suppress_errors( true );
	$wpdb->query( "SELECT LENGTH('" . str_repeat( 'x', $server ) . "')" ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
	$refused = $wpdb->last_error;
	$wpdb->suppress_errors( $suppress );
	wpav_check( 'control: the server refuses such a statement itself', '' !== $refused, $refused );
}

// Clean-up (the first query reconnects after the control above).
foreach ( $keys as $key ) {
	WPAV_Cache::delete( $key );
}
$left = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}wpav_cache WHERE cache_key LIKE 'wpav\\_test\\_%'" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
echo "\ncleanup: " . ( 0 === $left ? 'test entries removed' : $left . ' test entries left' ) . "\n";

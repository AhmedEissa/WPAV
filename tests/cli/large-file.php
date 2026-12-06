<?php
/**
 * A core file too big to read in full (WordPress 7 ships one of 13 MB) must
 * still be verified against the official checksum: a change in the middle of
 * it is found and, with automatic fixes on, the original is restored.
 *
 *   WPAV_TEST_USER=0 php large-file.php
 */

require __DIR__ . '/bootstrap.php';

global $wpdb;

// The largest file in wp-includes.
$big  = '';
$size = 0;
foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( ABSPATH . WPINC, FilesystemIterator::SKIP_DOTS ) ) as $file ) {
	if ( $file->isFile() && $file->getSize() > $size ) {
		$size = $file->getSize();
		$big  = wp_normalize_path( $file->getPathname() );
	}
}
$rel = ltrim( substr( $big, strlen( wp_normalize_path( ABSPATH ) ) ), '/' );

// On older WordPress versions no core file is that big: lower the limit for the test.
$limit_before = (int) WPAV_Settings::get( 'max_file_size_mb' );
if ( $size <= $limit_before * MB_IN_BYTES && $size > MB_IN_BYTES ) {
	WPAV_Settings::update( array( 'max_file_size_mb' => 1 ) );
}
$limit = (int) WPAV_Settings::get( 'max_file_size_mb' );
printf( "file: %s (%s); WPAV reads files up to %d MB in full\n", $rel, size_format( $size, 1 ), $limit );
if ( $size <= $limit * MB_IN_BYTES ) {
	echo "No core file is bigger than 1 MB here; nothing to test.\n";
	exit( 0 );
}

/**
 * Newest finding for a path.
 *
 * @param string $rel Path.
 * @return array|null
 */
function wpav_l_finding( $rel ) {
	global $wpdb;
	return $wpdb->get_row( $wpdb->prepare( "SELECT id, type, severity, status, action_taken, title FROM {$wpdb->prefix}wpav_findings WHERE path = %s ORDER BY id DESC LIMIT 1", $rel ), ARRAY_A );
}

$original = file_get_contents( $big );
$md5      = md5( $original );

echo "\n== 1. Unchanged file: verified as the official original\n";
$last = wpav_run_scan( 'manual' );
$f    = wpav_l_finding( $rel );
wpav_check( 'no open finding for it', ! $f || 'open' !== $f['status'], $f ? $f['status'] . ' ' . $f['type'] : 'none' );
// Before the fix such files were only read in part and never hashed.
$stored = (string) $wpdb->get_var( $wpdb->prepare( "SELECT sha256 FROM {$wpdb->prefix}wpav_files WHERE path_hash = %s", md5( $rel ) ) );
wpav_check( 'hashed in full and checked against the official checksum', hash_equals( hash( 'sha256', $original ), $stored ), '' === $stored ? 'not hashed' : 'hash stored' );

echo "\n== 2. Changed in the middle, where a head-and-tail check cannot see it\n";
$mid = (int) ( strlen( $original ) / 2 );
file_put_contents( $big, substr( $original, 0, $mid ) . '/*WPAV-TEST*/' . substr( $original, $mid ) );
$last = wpav_run_scan( 'manual' );
$f    = wpav_l_finding( $rel );
wpav_check( 'change found', $f && 'core_modified' === $f['type'], $f ? '#' . $f['id'] . ' ' . $f['type'] . ', ' . $f['severity'] . ', ' . $f['status'] . ' ' . $f['action_taken'] : 'no finding' );
clearstatcache();
wpav_check( 'official original restored', md5_file( $big ) === $md5, md5_file( $big ) === $md5 ? 'checksum matches again' : 'still modified' );

// Clean-up.
clearstatcache();
if ( md5_file( $big ) !== $md5 ) {
	file_put_contents( $big, $original );
	echo "cleanup: original put back by hand\n";
}
if ( $limit !== $limit_before ) {
	WPAV_Settings::update( array( 'max_file_size_mb' => $limit_before ) );
}

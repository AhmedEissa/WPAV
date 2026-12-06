<?php
/**
 * Loads the local test site for CLI test scripts.
 *
 * WPAV_TEST_USER (env) selects the acting user: an ID, or 0 for "no user"
 * (default 1 = the approved administrator).
 */

$_SERVER['HTTP_HOST']       = 'localhost';
$_SERVER['SERVER_NAME']     = 'localhost';
$_SERVER['SERVER_PORT']     = '80';
$_SERVER['REQUEST_URI']     = '/wpav-test/wp-admin/admin.php';
$_SERVER['SCRIPT_NAME']     = '/wpav-test/wp-admin/admin.php';
$_SERVER['PHP_SELF']        = '/wpav-test/wp-admin/admin.php';
$_SERVER['REMOTE_ADDR']     = '127.0.0.1';
$_SERVER['REQUEST_METHOD']  = 'GET';
$_SERVER['HTTP_USER_AGENT'] = 'WPAV CLI test';

// WPAV_TEST_ADMIN=1 makes the request look like a wp-admin screen (trusted actor).
if ( getenv( 'WPAV_TEST_ADMIN' ) ) {
	define( 'WP_ADMIN', true );
}

require 'C:/xampp/htdocs/wpav-test/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/plugin.php';
require_once ABSPATH . 'wp-admin/includes/user.php';

$wpav_test_user = getenv( 'WPAV_TEST_USER' );
wp_set_current_user( false === $wpav_test_user || '' === $wpav_test_user ? 1 : (int) $wpav_test_user );

/**
 * Prints a check result and remembers failures.
 *
 * @param string $label Label.
 * @param bool   $ok    Passed.
 * @param string $info  Extra info.
 */
function wpav_check( $label, $ok, $info = '' ) {
	global $wpav_failures;
	$wpav_failures = (int) $wpav_failures + ( $ok ? 0 : 1 );
	echo ( $ok ? '[PASS] ' : '[FAIL] ' ) . $label . ( '' !== $info ? ' - ' . $info : '' ) . "\n";
}

/**
 * Runs a full scan to the end (CLI drives the steps).
 *
 * @param string $trigger Trigger.
 * @return array|false Last scan summary.
 */
function wpav_run_scan( $trigger = 'manual' ) {
	$start = WPAV_Scanner::start( $trigger );
	if ( is_wp_error( $start ) ) {
		echo 'scan start: ' . $start->get_error_message() . "\n";
	}
	$t     = microtime( true );
	$steps = 0;
	while ( WPAV_Scanner::is_running() && $steps < 2000 ) {
		WPAV_Scanner::step( 20 );
		$steps++;
	}
	echo sprintf( "scan finished in %.1fs, %d steps\n", microtime( true ) - $t, $steps );
	return get_option( WPAV_Scanner::LAST );
}

/**
 * Bodies of the e-mails captured since a time whose subject contains a text
 * (needs tests/mock/wpav-test-mail.php on the test site).
 *
 * @param int    $since   Unix time.
 * @param string $subject Part of the subject.
 * @return string[]|null Null when e-mails are not captured.
 */
function wpav_mails( $since, $subject ) {
	if ( ! function_exists( 'wpav_test_mail_dir' ) ) {
		return null;
	}
	$out = array();
	foreach ( (array) glob( wpav_test_mail_dir() . '/*.json' ) as $f ) {
		$m = json_decode( (string) file_get_contents( $f ), true );
		if ( filemtime( $f ) >= $since && is_array( $m ) && false !== strpos( (string) $m['subject'], $subject ) ) {
			$out[] = (string) file_get_contents( substr( $f, 0, -5 ) . '.html' );
		}
	}
	return $out;
}

register_shutdown_function(
	static function () {
		global $wpav_failures;
		if ( $wpav_failures ) {
			echo "\n" . (int) $wpav_failures . " check(s) failed\n";
		}
	}
);

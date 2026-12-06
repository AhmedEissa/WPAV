<?php
/**
 * Administrator-account protection tests.
 *
 *   WPAV_TEST_USER=0 php users.php untrusted   (code with no approved admin behind it)
 *   WPAV_TEST_USER=1 WPAV_TEST_ADMIN=1 php users.php trusted
 */

require __DIR__ . '/bootstrap.php';

global $wpdb;

$mode = isset( $argv[1] ) ? $argv[1] : 'untrusted';
echo "mode: $mode, current user: " . get_current_user_id() . ', trusted actor: ' . ( WPAV_Utils::is_trusted_actor() ? 'yes' : 'no' ) . ', user_action: ' . WPAV_Settings::get( 'user_action' ) . "\n\n";

/**
 * Whether a user still exists and has administrator rights.
 *
 * @param int $uid User ID.
 * @return string
 */
function wpav_t_state( $uid ) {
	clean_user_cache( $uid );
	$u = get_userdata( $uid );
	if ( ! $u ) {
		return 'deleted';
	}
	return implode( ',', $u->roles ) . ( WPAV_User_Guard::is_approved( $uid ) ? ' (approved)' : ' (not approved)' );
}

/**
 * Quarantine record for a deleted account.
 *
 * @param string $login Login.
 * @return int
 */
function wpav_t_qrec( $login ) {
	global $wpdb;
	return (int) $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$wpdb->prefix}wpav_quarantine WHERE kind = 'user' AND original_path = %s ORDER BY id DESC LIMIT 1", $login ) );
}

/**
 * Bodies of the e-mails captured since a time whose subject contains a text
 * (needs tests/mock/wpav-test-mail.php on the test site).
 *
 * @param int    $since   Unix time.
 * @param string $subject Part of the subject.
 * @return string[]|null Null when e-mails are not captured.
 */
function wpav_t_mails( $since, $subject ) {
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

/**
 * Checks that the "account deleted" e-mail still lists the account's details
 * (they must be collected before the account is deleted).
 *
 * @param int    $since Unix time.
 * @param string $email The account's e-mail address (only shown in the details).
 */
function wpav_t_mail_check( $since, $email ) {
	$mails = wpav_t_mails( $since, 'Unauthorized account deleted' );
	if ( null === $mails ) {
		echo "  (e-mail check skipped: tests/mock/wpav-test-mail.php is not installed)\n";
		return;
	}
	$named = array_filter(
		$mails,
		function ( $html ) use ( $email ) {
			return false !== strpos( $html, $email );
		}
	);
	wpav_t_check( 'deletion e-mail lists the account details', count( $named ) > 0, count( $mails ) . ' deletion e-mail(s), ' . count( $named ) . ' with ' . $email );
}

if ( 'untrusted' === $mode ) {
	// Earlier runs in the same hour may have used up the hourly e-mail allowance.
	delete_option( WPAV_Notifier::RATE );
	$since = time();

	echo "== 1. Untrusted code creates an administrator\n";
	$uid = wp_insert_user(
		array(
			'user_login' => 'wp-support-1',
			'user_pass'  => wp_generate_password( 24 ),
			'user_email' => 'support1@example.test',
			'role'       => 'administrator',
		)
	);
	echo 'created: ' . ( is_wp_error( $uid ) ? $uid->get_error_message() : "#$uid, " . wpav_t_state( $uid ) ) . "\n";
	WPAV_User_Guard::process_pending();
	$state = wpav_t_state( $uid );
	wpav_t_check( 'rogue administrator removed', 'deleted' === $state, $state );
	wpav_t_check( 'copy kept in quarantine', wpav_t_qrec( 'wp-support-1' ) > 0, 'quarantine #' . wpav_t_qrec( 'wp-support-1' ) );
	wpav_t_mail_check( $since, 'support1@example.test' );

	echo "\n== 2. Untrusted code promotes an existing subscriber\n";
	WPAV_User_Guard::$internal = true; // An ordinary, older subscriber account.
	$sub = wp_insert_user(
		array(
			'user_login' => 'reader-2',
			'user_pass'  => wp_generate_password( 24 ),
			'user_email' => 'reader2@example.test',
			'role'       => 'subscriber',
		)
	);
	WPAV_User_Guard::$internal = false;
	echo 'subscriber: #' . $sub . ', ' . wpav_t_state( $sub ) . "\n";
	$u = new WP_User( $sub );
	$u->set_role( 'administrator' );
	WPAV_User_Guard::process_pending();
	$state = wpav_t_state( $sub );
	wpav_t_check( 'promotion blocked (account not an administrator)', 'deleted' === $state || false === strpos( $state, 'administrator' ), $state );

	echo "\n== 3. Administrator inserted directly into the database (bypasses WordPress)\n";
	$wpdb->insert(
		$wpdb->users,
		array(
			'user_login'      => 'wpadmin-sql',
			'user_pass'       => wp_hash_password( wp_generate_password( 24 ) ),
			'user_nicename'   => 'wpadmin-sql',
			'user_email'      => 'sql@example.test',
			'user_registered' => gmdate( 'Y-m-d H:i:s' ),
			'display_name'    => 'wpadmin-sql',
		)
	);
	$sql_uid = (int) $wpdb->insert_id;
	$wpdb->insert( $wpdb->usermeta, array( 'user_id' => $sql_uid, 'meta_key' => $wpdb->prefix . 'capabilities', 'meta_value' => serialize( array( 'administrator' => true ) ) ) );
	$wpdb->insert( $wpdb->usermeta, array( 'user_id' => $sql_uid, 'meta_key' => $wpdb->prefix . 'user_level', 'meta_value' => '10' ) );
	clean_user_cache( $sql_uid );
	echo "inserted: #$sql_uid, " . wpav_t_state( $sql_uid ) . "\n";
	WPAV_User_Guard::audit();
	WPAV_User_Guard::process_pending();
	$state = wpav_t_state( $sql_uid );
	wpav_t_check( 'hidden administrator removed by the audit', 'deleted' === $state, $state );
	wpav_t_check( 'copy kept in quarantine', wpav_t_qrec( 'wpadmin-sql' ) > 0, 'quarantine #' . wpav_t_qrec( 'wpadmin-sql' ) );
	wpav_t_mail_check( $since, 'sql@example.test' );
	// The audit must not report the account it just deleted as "hidden".
	$hidden = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}wpav_findings WHERE type = 'user_hidden' AND file_hash = %s", 'hidden-' . $sql_uid ) );
	wpav_t_check( 'no false "hidden administrator" finding', 0 === $hidden, $hidden . ' finding(s)' );
	$alerts = wpav_t_mails( $since, 'Hidden administrator' );
	if ( null !== $alerts ) {
		wpav_t_check( 'no false "hidden administrator" e-mail', 0 === count( $alerts ), count( $alerts ) . ' e-mail(s)' );
	}

	echo "\n== 4. The approved administrator is untouched\n";
	wpav_t_check( 'admin #1 still approved', 'administrator (approved)' === wpav_t_state( 1 ), wpav_t_state( 1 ) );

	// Clean-up of the harmless subscriber.
	if ( get_userdata( $sub ) ) {
		WPAV_User_Guard::$internal = true;
		wp_delete_user( $sub );
		WPAV_User_Guard::$internal = false;
	}
} else {
	echo "== 5. An approved administrator creates an administrator in wp-admin\n";
	$uid = wp_insert_user(
		array(
			'user_login' => 'new-colleague',
			'user_pass'  => wp_generate_password( 24 ),
			'user_email' => 'colleague@example.test',
			'role'       => 'administrator',
		)
	);
	WPAV_User_Guard::process_pending();
	$state = wpav_t_state( $uid );
	wpav_t_check( 'new administrator kept and approved', 'administrator (approved)' === $state, $state );
	wp_delete_user( $uid );
	WPAV_User_Guard::process_pending();
	wpav_t_check( 'deleted again by the approved admin', 'deleted' === wpav_t_state( $uid ), wpav_t_state( $uid ) );
}

echo "\n== Log\n";
foreach ( $wpdb->get_results( "SELECT event, severity, message FROM {$wpdb->prefix}wpav_log ORDER BY id DESC LIMIT 8", ARRAY_A ) as $r ) {
	echo '  ' . str_pad( $r['severity'], 8 ) . str_pad( $r['event'], 22 ) . $r['message'] . "\n";
}

/**
 * Same as wpav_check (kept short for the lines above).
 *
 * @param string $l  Label.
 * @param bool   $ok Passed.
 * @param string $i  Info.
 */
function wpav_t_check( $l, $ok, $i = '' ) {
	wpav_check( $l, $ok, $i );
}

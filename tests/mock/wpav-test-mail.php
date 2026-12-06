<?php
/**
 * Plugin Name: WPAV test - capture e-mails
 * Description: Local test sites only. Every e-mail is written to a folder instead of being sent.
 *
 * Copy this file to wp-content/mu-plugins/ of the local test site and add to
 * its wp-config.php:
 *
 *   define( 'WPAV_TEST_MAIL_DIR', 'C:/path/to/WPAV/tests/mail' );
 *
 * Each e-mail becomes NAME.json (to, subject, headers) and NAME.html (body).
 * The test scripts read them from there.
 */

if ( ! defined( 'WPAV_TEST_MAIL_DIR' ) ) {
	return;
}

/**
 * Folder the captured e-mails are written to.
 *
 * @return string
 */
function wpav_test_mail_dir() {
	return rtrim( WPAV_TEST_MAIL_DIR, '/\\' );
}

add_filter(
	'pre_wp_mail',
	function ( $null, $atts ) {
		$dir = wpav_test_mail_dir();
		if ( ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
		}
		$name = gmdate( 'Ymd-His' ) . '-' . substr( md5( uniqid( '', true ) ), 0, 6 );
		$meta = array(
			'to'      => $atts['to'],
			'subject' => $atts['subject'],
			'headers' => $atts['headers'],
		);
		file_put_contents( $dir . '/' . $name . '.json', wp_json_encode( $meta, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE ) );
		file_put_contents( $dir . '/' . $name . '.html', $atts['message'] );
		return true;
	},
	10,
	2
);

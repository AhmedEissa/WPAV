<?php
/**
 * Installs the local WordPress test site (run with XAMPP's php.exe).
 * Credentials come from tests/local-site.env (git-ignored).
 *
 * Usage: php install-site.php
 */

$env = array();
foreach ( (array) @file( dirname( __DIR__ ) . '/local-site.env', FILE_IGNORE_NEW_LINES ) as $line ) {
	if ( '' !== trim( $line ) && '#' !== $line[0] && false !== strpos( $line, '=' ) ) {
		list( $k, $v )   = explode( '=', $line, 2 );
		$env[ trim( $k ) ] = $v;
	}
}
if ( ! $env ) {
	fwrite( STDERR, "tests/local-site.env missing\n" );
	exit( 1 );
}

$_SERVER['HTTP_HOST']   = 'localhost';
$_SERVER['SERVER_NAME'] = 'localhost';
$_SERVER['SERVER_PORT'] = '80';
$_SERVER['REQUEST_URI'] = '/wpav-test/wp-admin/install.php';
$_SERVER['SCRIPT_NAME'] = '/wpav-test/wp-admin/install.php';
$_SERVER['PHP_SELF']    = '/wpav-test/wp-admin/install.php';

define( 'WP_INSTALLING', true );
require $env['SITE_DIR'] . '/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/upgrade.php';

if ( is_blog_installed() ) {
	echo "Already installed.\n";
	exit( 0 );
}

$result = wp_install( 'WPAV Test Site', $env['WP_ADMIN_USER'], $env['WP_ADMIN_EMAIL'], false, '', wp_slash( $env['WP_ADMIN_PASSWORD'] ) );
update_option( 'siteurl', $env['SITE_URL'] );
update_option( 'home', $env['SITE_URL'] );
echo 'Installed. Admin user ID: ' . (int) $result['user_id'] . "\n";

// Pretty permalinks need WordPress's rewrite rules in .htaccess. Apache serves
// the site, but WordPress cannot tell on the command line and would write no
// .htaccess: every REST request (/wp-json/) would then end in Apache's own 404
// page, which breaks parts of wp-admin and the HTTP tests.
global $wp_rewrite, $is_apache;
$wp_rewrite->set_permalink_structure( '/%postname%/' );
$is_apache = true;
require_once ABSPATH . 'wp-admin/includes/misc.php';
echo save_mod_rewrite_rules() ? "Rewrite rules written to .htaccess.\n" : "No .htaccess written: save Settings > Permalinks once.\n";

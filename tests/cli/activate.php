<?php
/**
 * Activates WPAV on the test site and checks the activation results.
 */

require __DIR__ . '/bootstrap.php';

$res = activate_plugin( 'wpav/wpav.php' );
wpav_check( 'activate_plugin', ! is_wp_error( $res ), is_wp_error( $res ) ? $res->get_error_message() : '' );

global $wpdb;
foreach ( WPAV_Install::tables() as $t ) {
	wpav_check( "table $t", (bool) $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $t ) ) );
}
wpav_check( 'approved list ok', 'ok' === WPAV_User_Guard::list_status(), WPAV_User_Guard::list_status() );
wpav_check( 'admin 1 approved', WPAV_User_Guard::is_approved( 1 ) );
wpav_check( 'enforcing', WPAV_User_Guard::enforcing() );
foreach ( array( 'wpav_hourly', 'wpav_daily', 'wpav_cron_scan' ) as $hook ) {
	wpav_check( "cron $hook", (bool) wp_next_scheduled( $hook ) || (bool) wp_next_scheduled( $hook, array( 'initial' ) ) || (bool) wp_next_scheduled( $hook, array( 'cron' ) ) );
}
wpav_check( 'quarantine dir', is_dir( WPAV_Quarantine::dir() ), WPAV_Utils::rel_path( WPAV_Quarantine::dir() ) );
$up = wp_get_upload_dir();
wpav_check( 'uploads .htaccess rule', false !== strpos( (string) @file_get_contents( $up['basedir'] . '/.htaccess' ), 'BEGIN WPAV' ) );
wpav_check( 'activation notice', (bool) get_transient( 'wpav_activated_notice' ) );
echo 'settings: remediation=' . WPAV_Settings::get( 'remediation_mode' ) . ', user_action=' . WPAV_Settings::get( 'user_action' ) . "\n";

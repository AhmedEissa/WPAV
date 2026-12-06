<?php
/**
 * Updates the local test site to the newest WordPress release with the
 * normal core updater (the code behind Dashboard → Updates), as the approved
 * administrator, then shows what WPAV logged and found meanwhile.
 *
 *   WPAV_TEST_USER=1 WPAV_TEST_ADMIN=1 php update-core.php
 */

require __DIR__ . '/bootstrap.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';

global $wpdb, $wp_version;

$before   = $wp_version;
$log_from = (int) $wpdb->get_var( "SELECT MAX(id) FROM {$wpdb->prefix}wpav_log" );
$fnd_from = (int) $wpdb->get_var( "SELECT MAX(id) FROM {$wpdb->prefix}wpav_findings" );

wp_version_check( array(), true );
$offer = null;
foreach ( (array) get_core_updates() as $u ) {
	if ( isset( $u->response ) && 'upgrade' === $u->response ) {
		$offer = $u;
		break;
	}
}
if ( ! $offer ) {
	echo "No update offered: WordPress $before is the newest release.\n";
	exit( 0 );
}

echo "== Updating WordPress $before to {$offer->current}\n";
$skin     = new Automatic_Upgrader_Skin();
$upgrader = new Core_Upgrader( $skin );
$result   = $upgrader->upgrade( $offer );
foreach ( (array) $skin->get_upgrade_messages() as $m ) {
	echo '  ' . trim( wp_strip_all_tags( is_string( $m ) ? $m : wp_json_encode( $m ) ) ) . "\n";
}
wpav_check( 'core update finished', $result && ! is_wp_error( $result ), is_wp_error( $result ) ? $result->get_error_message() : (string) $result );

/**
 * Version numbers of the WordPress files now on disk.
 *
 * @return array
 */
function wpav_u_disk_versions() {
	include ABSPATH . WPINC . '/version.php';
	return array( $wp_version, (int) $wp_db_version ); // phpcs:ignore
}
list( $files_version, $files_db ) = wpav_u_disk_versions();
wp_cache_flush();
$db_now = (int) $wpdb->get_var( "SELECT option_value FROM {$wpdb->options} WHERE option_name = 'db_version'" );
echo "\nfiles: WordPress $files_version (database schema $files_db), database: schema $db_now\n";
wpav_check( 'files updated', version_compare( $files_version, $before, '>' ), $files_version );
wpav_check( 'database updated by WordPress', $db_now === $files_db, $db_now === $files_db ? 'yes' : 'still on ' . $db_now . ' (WordPress will ask in wp-admin)' );

echo "\n== WPAV log during the update\n";
foreach ( $wpdb->get_results( $wpdb->prepare( "SELECT severity, event, message FROM {$wpdb->prefix}wpav_log WHERE id > %d ORDER BY id", $log_from ), ARRAY_A ) as $r ) {
	echo '  ' . str_pad( $r['severity'], 9 ) . str_pad( $r['event'], 22 ) . $r['message'] . "\n";
}
echo "\n== New WPAV findings during the update\n";
$new = $wpdb->get_results( $wpdb->prepare( "SELECT id, severity, type, status, path, title FROM {$wpdb->prefix}wpav_findings WHERE id > %d ORDER BY id", $fnd_from ), ARRAY_A );
foreach ( $new as $r ) {
	echo '  #' . $r['id'] . ' ' . str_pad( $r['severity'], 9 ) . str_pad( $r['type'], 18 ) . str_pad( $r['status'], 10 ) . $r['path'] . ' | ' . $r['title'] . "\n";
}
wpav_check( 'no WPAV findings caused by the update', ! $new, count( $new ) . ' new' );

<?php
/**
 * Runs when the plugin is deleted in wp-admin.
 *
 * Data is removed only if "Delete all WPAV data when the plugin is deleted"
 * is turned on (Settings → Advanced). Otherwise everything stays, so a
 * reinstalled copy continues with the same findings, quarantine and the list
 * of approved administrators.
 *
 * Accounts WPAV locked stay locked (without rights): they were stopped for a
 * reason and are not given administrator rights back by an uninstall.
 *
 * @package WPAV
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

/**
 * Deletes one site's WPAV data.
 *
 * @return bool Whether data was deleted.
 */
function wpav_uninstall_site() {
	global $wpdb;

	$settings = get_option( 'wpav_settings', array() );
	if ( ! is_array( $settings ) || empty( $settings['delete_data_on_uninstall'] ) ) {
		return false;
	}

	// Quarantine folder (random name inside uploads).
	$qdir = (string) get_option( 'wpav_qdir', '' );
	if ( preg_match( '/^wpav-quarantine-[a-z0-9]{12}$/', $qdir ) ) {
		$uploads = wp_upload_dir( null, false );
		$path    = untrailingslashit( wp_normalize_path( $uploads['basedir'] ) ) . '/' . $qdir;
		if ( is_dir( $path ) ) {
			$items = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $path, FilesystemIterator::SKIP_DOTS ),
				RecursiveIteratorIterator::CHILD_FIRST
			);
			foreach ( $items as $item ) {
				if ( $item->isDir() && ! $item->isLink() ) {
					@rmdir( $item->getPathname() ); // phpcs:ignore
				} else {
					@unlink( $item->getPathname() ); // phpcs:ignore
				}
			}
			@rmdir( $path ); // phpcs:ignore
		}
	}

	// Rules WPAV added to uploads/.htaccess (normally already removed on deactivation).
	// The whole block goes, markers included; the file too if nothing else is in it.
	$uploads = wp_upload_dir( null, false );
	$htfile  = untrailingslashit( wp_normalize_path( $uploads['basedir'] ) ) . '/.htaccess';
	$content = is_file( $htfile ) ? (string) @file_get_contents( $htfile ) : ''; // phpcs:ignore
	if ( false !== strpos( $content, '# BEGIN WPAV' ) ) {
		$rest = (string) preg_replace( '/^# BEGIN WPAV[ \t]*\r?$.*?^# END WPAV[ \t]*\r?$\R?/ms', '', $content );
		if ( '' === trim( $rest ) ) {
			@unlink( $htfile ); // phpcs:ignore
		} else {
			@file_put_contents( $htfile, $rest, LOCK_EX ); // phpcs:ignore
		}
	}

	// Tables.
	foreach ( array( 'wpav_findings', 'wpav_log', 'wpav_quarantine', 'wpav_files', 'wpav_cache' ) as $table ) {
		$wpdb->query( 'DROP TABLE IF EXISTS `' . esc_sql( $wpdb->prefix . $table ) . '`' ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.SchemaChange
	}

	// Options and transients (the saved API key is an option too).
	$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->prepare(
			"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s",
			$wpdb->esc_like( 'wpav_' ) . '%',
			$wpdb->esc_like( '_transient_wpav' ) . '%',
			$wpdb->esc_like( '_transient_timeout_wpav' ) . '%'
		)
	);

	// Scheduled events.
	foreach ( array( 'wpav_cron_scan', 'wpav_scan_continue', 'wpav_hourly', 'wpav_daily', 'wpav_respond', 'wpav_mail_digest', 'wpav_uploads_test' ) as $hook ) {
		wp_unschedule_hook( $hook );
	}
	wp_cache_flush();
	return true;
}

$wpav_deleted = false;
if ( is_multisite() ) {
	foreach ( get_sites(
		array(
			'fields' => 'ids',
			'number' => 1000,
		)
	) as $wpav_site ) {
		switch_to_blog( $wpav_site );
		$wpav_done = wpav_uninstall_site();
		if ( $wpav_done && is_main_site() ) {
			$wpav_deleted = true; // User meta is shared by the network: follow the main site's choice.
		}
		restore_current_blog();
	}
} else {
	$wpav_deleted = wpav_uninstall_site();
}

if ( $wpav_deleted ) {
	global $wpdb; // WordPress includes this file from inside a function.
	// Account notes: origin, last sign-in, known addresses, lock records.
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->usermeta} WHERE meta_key LIKE %s", $wpdb->esc_like( 'wpav_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
}

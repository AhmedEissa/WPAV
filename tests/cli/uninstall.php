<?php
/**
 * Deactivation and deletion of the plugin. Run it last, as the approved
 * administrator, in two steps (WordPress runs uninstall.php once per request):
 *
 *   WPAV_TEST_USER=1 WPAV_TEST_ADMIN=1 php uninstall.php keep     deactivate, delete with "Delete all WPAV data" off
 *   WPAV_TEST_USER=1 WPAV_TEST_ADMIN=1 php uninstall.php delete   delete with it on
 *
 * Then run activate.php to install WPAV again.
 */

require __DIR__ . '/bootstrap.php';

global $wpdb;

$phase   = isset( $argv[1] ) ? $argv[1] : 'keep';
$plugin  = 'wpav/wpav.php';
$tables  = array( 'wpav_findings', 'wpav_log', 'wpav_quarantine', 'wpav_files', 'wpav_cache' );
$uploads = wp_get_upload_dir();
$htfile  = $uploads['basedir'] . '/.htaccess';
$qname   = (string) get_option( 'wpav_qdir', '' );
$qdir    = $qname ? $uploads['basedir'] . '/' . $qname : '';

/**
 * Number of WPAV tables that exist.
 *
 * @param string[] $tables Table names without prefix.
 * @return int
 */
function wpav_u_tables( array $tables ) {
	global $wpdb;
	$n = 0;
	foreach ( $tables as $t ) {
		$n += $wpdb->prefix . $t === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->prefix . $t ) ) ? 1 : 0;
	}
	return $n;
}

/**
 * Rows in a table whose key starts with "wpav_" (options or user meta).
 *
 * @param string $table  Table.
 * @param string $column Key column.
 * @return int
 */
function wpav_u_rows( $table, $column ) {
	global $wpdb;
	return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE {$column} LIKE %s", $wpdb->esc_like( 'wpav_' ) . '%' ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
}

/**
 * Scheduled WPAV events.
 *
 * @return int
 */
function wpav_u_events() {
	$n = 0;
	foreach ( (array) _get_cron_array() as $hooks ) {
		foreach ( array_keys( (array) $hooks ) as $hook ) {
			$n += 0 === strpos( $hook, 'wpav_' ) ? 1 : 0;
		}
	}
	return $n;
}

/**
 * Whether uploads/.htaccess still holds WPAV's rule.
 *
 * @param string $file File.
 * @return bool
 */
function wpav_u_rule( $file ) {
	return is_file( $file ) && false !== strpos( (string) file_get_contents( $file ), '# BEGIN WPAV' );
}

/**
 * Prints the current state.
 *
 * @param string   $label  Heading.
 * @param string[] $tables Tables.
 * @param string   $qdir   Quarantine folder.
 * @param string   $ht     uploads/.htaccess.
 */
function wpav_u_state( $label, array $tables, $qdir, $ht ) {
	global $wpdb;
	printf(
		"%s: tables %d/%d, options %d, account notes %d, scheduled events %d, uploads rule %s, quarantine folder %s\n",
		$label,
		wpav_u_tables( $tables ),
		count( $tables ),
		wpav_u_rows( $wpdb->options, 'option_name' ),
		wpav_u_rows( $wpdb->usermeta, 'meta_key' ),
		wpav_u_events(),
		wpav_u_rule( $ht ) ? 'yes' : 'no',
		$qdir && is_dir( $qdir ) ? 'yes' : 'no'
	);
}

/**
 * Switches "Delete all WPAV data when the plugin is deleted" on or off.
 *
 * @param bool $on On.
 */
function wpav_u_setting( $on ) {
	$s = get_option( 'wpav_settings', array() );
	$s = is_array( $s ) ? $s : array();
	$s['delete_data_on_uninstall'] = $on ? 1 : 0;
	update_option( 'wpav_settings', $s );
}

/**
 * Checks that WPAV's block is gone from uploads/.htaccess and the site
 * owner's own line is still there, then removes the test line again.
 *
 * @param string $file File.
 * @param string $own  The owner's line.
 */
function wpav_u_rule_gone( $file, $own ) {
	$left = is_file( $file ) ? (string) file_get_contents( $file ) : '';
	wpav_check( 'uploads rule removed completely', false === strpos( $left, 'WPAV' ), trim( $left ) );
	wpav_check( "site owner's own line kept", false !== strpos( $left, $own ) );
	if ( '' === trim( str_replace( $own, '', $left ) ) ) {
		unlink( $file );
	}
}

// A line of the site owner's own in the same file must survive the removal.
$own = "# The site owner's own line";

wpav_u_state( 'before', $tables, $qdir, $htfile );

if ( 'keep' === $phase ) {
	echo "\n== 1. Deactivate\n";
	wpav_check( 'plugin was active', is_plugin_active( $plugin ) );
	wpav_check( 'uploads rule in place', wpav_u_rule( $htfile ) && WPAV_Hardening::uploads_protected() );
	file_put_contents( $htfile, (string) file_get_contents( $htfile ) . "\n" . $own . "\n" );
	// The hourly e-mail allowance is used up, as during an attack: the alert must still go out.
	update_option( WPAV_Notifier::RATE, array( 'start' => time(), 'count' => 999 ), false );
	delete_transient( 'wpav_nt_' . md5( 'deactivated' ) );
	$since = time();
	deactivate_plugins( $plugin );
	wpav_check( 'plugin inactive', ! is_plugin_active( $plugin ) );
	wpav_check( 'scheduled events removed', 0 === wpav_u_events(), wpav_u_events() . ' left' );
	$mails = wpav_mails( $since, 'WPAV was deactivated' );
	if ( null !== $mails ) {
		wpav_check( 'deactivation e-mail sent although the hourly allowance was used up', count( $mails ) > 0, count( $mails ) . ' e-mail(s)' );
	}
	delete_option( WPAV_Notifier::RATE );
	wpav_check( 'uploads no longer reported as protected', ! WPAV_Hardening::uploads_protected() );
	wpav_u_rule_gone( $htfile, $own );
	wpav_check( 'findings, settings and quarantine kept', count( $tables ) === wpav_u_tables( $tables ) && wpav_u_rows( $wpdb->options, 'option_name' ) > 0 && is_dir( $qdir ) );

	echo "\n== 2. Delete the plugin with \"Delete all WPAV data\" off\n";
	wpav_u_setting( false );
	uninstall_plugin( $plugin );
	wpav_u_state( 'after', $tables, $qdir, $htfile );
	wpav_check( 'tables kept', count( $tables ) === wpav_u_tables( $tables ) );
	wpav_check( 'settings kept', wpav_u_rows( $wpdb->options, 'option_name' ) > 0 );
	wpav_check( 'quarantine kept', is_dir( $qdir ) );
} else {
	echo "\n== 3. Delete the plugin with \"Delete all WPAV data\" on\n";
	wpav_check( 'plugin is inactive (run the keep step first)', ! is_plugin_active( $plugin ) );
	wpav_u_setting( true );
	// A block left behind (the rule is normally removed on deactivation) goes too.
	file_put_contents( $htfile, (string) @file_get_contents( $htfile ) . "# BEGIN WPAV\n# rule placeholder\n# END WPAV\n" . $own . "\n" );
	uninstall_plugin( $plugin );
	wp_cache_flush();
	wpav_u_state( 'after', $tables, $qdir, $htfile );
	wpav_check( 'tables removed', 0 === wpav_u_tables( $tables ), wpav_u_tables( $tables ) . ' left' );
	wpav_check( 'settings and saved API key removed', 0 === wpav_u_rows( $wpdb->options, 'option_name' ), wpav_u_rows( $wpdb->options, 'option_name' ) . ' left' );
	wpav_check( 'account notes removed', 0 === wpav_u_rows( $wpdb->usermeta, 'meta_key' ), wpav_u_rows( $wpdb->usermeta, 'meta_key' ) . ' left' );
	wpav_check( 'scheduled events removed', 0 === wpav_u_events() );
	wpav_check( 'quarantine folder removed', ! $qdir || ! is_dir( $qdir ) );
	wpav_u_rule_gone( $htfile, $own );
	wpav_check( 'plugin files left for WordPress to delete', is_file( WP_PLUGIN_DIR . '/' . $plugin ) );
}

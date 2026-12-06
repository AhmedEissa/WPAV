<?php
/**
 * Plants inert malware samples, runs a full scan and checks that WPAV
 * quarantined or restored every one of them. The planted code can never run
 * (it sits inside `if ( false )`), and everything is cleaned up afterwards.
 */

require __DIR__ . '/bootstrap.php';

global $wpdb;

echo 'settings: remediation=' . WPAV_Settings::get( 'remediation_mode' )
	. ', restore_core=' . (int) WPAV_Settings::get( 'auto_restore_core' )
	. ', restore_plugins=' . (int) WPAV_Settings::get( 'auto_restore_plugins' ) . "\n";

$up  = wp_get_upload_dir();
$dir = $up['basedir'] . '/2026/12';
wp_mkdir_p( $dir );

$inert = "\nif ( false ) {\n\teval( base64_decode( 'ZWNobyAxOw==' ) );\n}\n";

$plants = array(
	'webshell in uploads' => array(
		'path'    => $dir . '/wp-cache-helper.php',
		'content' => "<?php\nif ( false ) {\n\t@eval( base64_decode( \$_POST['c'] ) );\n}\n",
		'expect'  => 'quarantine',
	),
	'PHP hidden in .ico'  => array(
		'path'    => $up['basedir'] . '/favicon_7a1c.ico',
		'content' => "<?php if ( false ) { \$_GET['f']( \$_POST['x'] ); }\n",
		'expect'  => 'quarantine',
	),
	'malicious .htaccess' => array(
		'path'    => $dir . '/.htaccess',
		'content' => "AddType application/x-httpd-php .jpg\n",
		'expect'  => 'quarantine',
	),
	'unknown core file'   => array(
		'path'    => ABSPATH . 'wp-admin/includes/class-wp-cache-loader.php',
		'content' => "<?php\n// Planted by the WPAV test suite.\n",
		'expect'  => 'quarantine',
	),
	'modified core file'  => array(
		'path'   => ABSPATH . WPINC . '/rss-functions.php',
		'append' => $inert,
		'expect' => 'restore',
	),
	'modified plugin'     => array(
		'path'   => WP_PLUGIN_DIR . '/akismet/class.akismet-widget.php',
		'append' => $inert,
		'expect' => 'restore',
	),
	'modified theme'      => array(
		'path'   => get_theme_root() . '/twentytwentyfive/functions.php',
		'append' => $inert,
		'expect' => 'restore',
	),
);

// Plant.
$originals = array();
foreach ( $plants as $label => $p ) {
	if ( isset( $p['append'] ) ) {
		$orig                = file_get_contents( $p['path'] );
		$originals[ $label ] = $orig;
		$code                = rtrim( $orig );
		$add                 = '?>' === substr( $code, -2 ) ? "\n<?php" . $p['append'] : $p['append'];
		file_put_contents( $p['path'], $orig . $add );
	} else {
		file_put_contents( $p['path'], $p['content'] );
	}
}
$test = WPAV_Tools::create_test_file();
echo 'test file: ' . $test['message'] . "\n";

echo "\n== Full scan with planted samples\n";
$last = wpav_run_scan( 'manual' );
echo 'counts: ' . wp_json_encode( $last['counts'] ) . "\n";
echo 'open: ' . wp_json_encode( $last['open'] ) . "\n";
if ( ! empty( $last['remediation'] ) ) {
	echo 'remediation: ' . wp_json_encode( $last['remediation'] ) . "\n";
}

$plants['WPAV test file'] = array(
	'path'   => wp_normalize_path( $up['basedir'] ) . '/' . WPAV_Tools::TEST_FILE,
	'expect' => 'quarantine',
);

echo "\n== Results\n";
foreach ( $plants as $label => $p ) {
	$rel  = WPAV_Utils::rel_path( $p['path'] );
	$rows = $wpdb->get_results( $wpdb->prepare( "SELECT id, type, severity, status, action_taken, title FROM {$wpdb->prefix}wpav_findings WHERE path = %s ORDER BY id", $rel ), ARRAY_A );
	foreach ( $rows as $r ) {
		echo sprintf( "  #%d %-8s %-16s %-9s %-12s %s\n", $r['id'], $r['severity'], $r['type'], $r['status'], $r['action_taken'], $r['title'] );
	}
	if ( 'quarantine' === $p['expect'] ) {
		$q = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}wpav_quarantine WHERE original_path = %s AND status = 'quarantined'", $rel ) );
		wpav_check( "$label: detected", (bool) $rows, $rel );
		wpav_check( "$label: quarantined", ! file_exists( $p['path'] ) && $q > 0, file_exists( $p['path'] ) ? 'file still there' : "quarantine records: $q" );
	} else {
		$now = (string) @file_get_contents( $p['path'] );
		wpav_check( "$label: detected", (bool) $rows, $rel );
		wpav_check( "$label: original restored", $now === $originals[ $label ], strlen( $now ) . ' bytes now, ' . strlen( $originals[ $label ] ) . ' expected' );
	}
}

echo "\n== Rescan (everything should be fixed now)\n";
$last = wpav_run_scan( 'manual' );
echo 'open: ' . wp_json_encode( $last['open'] ) . "\n";
wpav_check( 'no new findings', 0 === (int) $last['counts']['new'], 'new: ' . (int) $last['counts']['new'] );

// Clean-up of anything WPAV did not handle.
foreach ( $plants as $label => $p ) {
	if ( isset( $originals[ $label ] ) ) {
		if ( file_get_contents( $p['path'] ) !== $originals[ $label ] ) {
			file_put_contents( $p['path'], $originals[ $label ] );
			echo "cleanup: restored $label by hand\n";
		}
	} elseif ( file_exists( $p['path'] ) ) {
		unlink( $p['path'] );
		echo "cleanup: removed $label by hand\n";
	}
}
@rmdir( $dir );
@rmdir( dirname( $dir ) );

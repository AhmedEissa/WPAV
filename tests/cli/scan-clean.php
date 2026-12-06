<?php
/**
 * Self-test, uploads protection test and a full scan of the clean site.
 */

require __DIR__ . '/bootstrap.php';

echo "== Self-test\n";
foreach ( WPAV_Tools::self_test() as $r ) {
	echo str_pad( strtoupper( $r['status'] ), 5 ) . ' ' . $r['label'] . ': ' . $r['message'] . "\n";
}

echo "\n== Uploads protection\n";
$t = WPAV_Hardening::test_rules();
wpav_check( 'PHP blocked in uploads', true === $t['ok'], $t['message'] );

echo "\n== Full scan (clean site)\n";
$last = wpav_run_scan( 'manual' );
echo 'counts: ' . wp_json_encode( $last['counts'] ) . "\n";
echo 'open: ' . wp_json_encode( $last['open'] ) . "\n";
echo 'notes: ' . wp_json_encode( $last['notes'] ) . "\n";
wpav_check( 'core verified', ! empty( $last['core_ok'] ) );

$open = WPAV_Findings::query( array( 'status' => 'all', 'per_page' => 100 ) );
echo "\nFindings (" . $open['total'] . "):\n";
foreach ( $open['items'] as $f ) {
	echo sprintf( "  #%d %-9s %-16s %-11s %s | %s\n", $f['id'], $f['severity'], $f['type'], $f['status'], $f['path'], $f['title'] );
}
$h = WPAV_Health::score( true );
echo "\nHealth: " . $h['score'] . ' (' . $h['grade'] . ")\n";
foreach ( $h['factors'] as $fac ) {
	echo '  ' . $fac['impact'] . ' ' . $fac['label'] . "\n";
}

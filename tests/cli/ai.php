<?php
/**
 * Claude integration tests against the local mock (tests/mock):
 * key handling, connection test, verdicts acted upon during a scan
 * (quarantine, line removal, refusal, clean), and what is sent to the API
 * (no secrets, no server paths, correct request shape).
 *
 * Needs C:/xampp/htdocs/wpav-mock/claude.php and the wpav-test-ai-mock.php
 * must-use plugin. Uses a generated fake key that only the mock accepts.
 */

require __DIR__ . '/bootstrap.php';

global $wpdb;

$mock_log = 'C:/xampp/htdocs/wpav-mock/log';
foreach ( (array) glob( $mock_log . '/*.json' ) as $old ) {
	unlink( $old );
}

echo "== Key handling\n";
$bad = WPAV_AI::save_key( 'hello' );
wpav_check( 'malformed key refused', is_wp_error( $bad ), is_wp_error( $bad ) ? $bad->get_error_message() : '' );

WPAV_AI::save_key( 'sk-ant-api03-wrongkey-' . wp_generate_password( 40, false, false ) );
$c = WPAV_AI::test_connection();
wpav_check( 'rejected key explained', ! $c['ok'] && false !== stripos( $c['message'], 'rejected' ), $c['message'] );

$key = 'sk-ant-api03-wpavtest-' . wp_generate_password( 40, false, false );
WPAV_AI::save_key( $key );
$stored = (string) get_option( WPAV_AI::KEY_OPTION );
wpav_check( 'key encrypted at rest', '' !== $stored && false === strpos( $stored, $key ) && false === strpos( $stored, 'wpavtest' ), substr( $stored, 0, 3 ) . '…' );
$masked = WPAV_AI::masked_key();
wpav_check( 'key shown masked', false === strpos( $masked, substr( $key, 22, 20 ) ), $masked );

$c = WPAV_AI::test_connection();
wpav_check( 'connection test', $c['ok'], $c['message'] );
$a = WPAV_AI::test_analysis();
wpav_check( 'analysis test', $a['ok'] && false !== strpos( $a['message'], 'clean' ), $a['message'] );

echo "\n== Plant samples\n";
$up   = wp_get_upload_dir();
$dir  = $up['basedir'] . '/2026/12';
wp_mkdir_p( $dir );
$leak = 'sk-ant-api03-LEAKCHECK' . wp_generate_password( 40, false, false );
$samples = array(
	'malicious' => array(
		'path'    => $dir . '/helper.php',
		'content' => "<?php\n// MOCK-MALICIOUS\ndefine( 'DB_PASSWORD', 'Sup3r-Secret-Value-123' );\n\$wpav_leak = '$leak';\nif ( false ) {\n\t\$x = 1;\n}\n",
	),
	'injected'  => array(
		'path'    => WPMU_PLUGIN_DIR . '/cache-helper.php',
		'content' => "<?php\n/**\n * Plugin Name: Cache Helper\n */\nadd_action( 'init', 'wpav_test_cache_helper' );\n\n/**\n * Warms a cache.\n */\nfunction wpav_test_cache_helper() {\n\t// MOCK-INJECTED-START\n\tif ( false ) {\n\t\t\$wpav_test_injected = 1;\n\t}\n\t// MOCK-INJECTED-END\n\treturn true;\n}\n",
	),
	'refused'   => array(
		'path'    => $dir . '/refuse.php',
		'content' => "<?php\n// MOCK-REFUSE\n\$x = 1;\n",
	),
	'clean'     => array(
		'path'    => WP_CONTENT_DIR . '/wp-maintenance-helper.php',
		'content' => "<?php\n// MOCK-CLEAN\nadd_action( 'init', '__return_true' );\n",
	),
);
foreach ( $samples as $s ) {
	file_put_contents( $s['path'], $s['content'] );
}

echo "\n== Full scan with Claude (mock)\n";
$last = wpav_run_scan( 'manual' );
echo 'counts: ai_done=' . (int) $last['counts']['ai_done'] . ', ai_cost=' . $last['counts']['ai_cost'] . ', actions=' . (int) $last['counts']['actions'] . "\n";
foreach ( (array) $last['remediation']['actions'] as $act ) {
	echo "  action: {$act['action']} ({$act['reason']}) {$act['path']}\n";
}

/**
 * Latest finding for a path.
 *
 * @param string $abs Path.
 * @return array|null
 */
function wpav_t_finding( $abs ) {
	global $wpdb;
	return $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}wpav_findings WHERE path = %s ORDER BY id DESC LIMIT 1", WPAV_Utils::rel_path( $abs ) ), ARRAY_A );
}

echo "\n== Verdicts\n";
foreach ( $samples as $label => $s ) {
	$f = wpav_t_finding( $s['path'] );
	echo sprintf( "  %-9s #%d %-14s ai=%-8s verdict=%-10s conf=%3d status=%-11s action=%s\n", $label, $f['id'], $f['type'], $f['ai_status'], $f['ai_verdict'], $f['ai_confidence'], $f['status'], $f['action_taken'] );
}
$f = wpav_t_finding( $samples['malicious']['path'] );
wpav_check( 'malicious: Claude verdict stored', 'done' === $f['ai_status'] && 'malicious' === $f['ai_verdict'] );
wpav_check( 'malicious: quarantined', ! file_exists( $samples['malicious']['path'] ) );

$f    = wpav_t_finding( $samples['injected']['path'] );
$code = (string) @file_get_contents( $samples['injected']['path'] );
wpav_check( 'injected: Claude asked to remove lines', 'remove_injected_code' === ( WPAV_Utils::unjson( $f['ai_result'] )['recommended_action'] ?? '' ) );
wpav_check( 'injected: lines removed, file kept', '' !== $code && false === strpos( $code, 'MOCK-INJECTED' ) && false !== strpos( $code, 'return true;' ), strlen( $code ) . ' bytes' );
exec( escapeshellarg( PHP_BINARY ) . ' -l ' . escapeshellarg( $samples['injected']['path'] ) . ' 2>&1', $lint, $rc );
wpav_check( 'injected: cleaned file is valid PHP', 0 === $rc, implode( ' ', $lint ) );

$f = wpav_t_finding( $samples['refused']['path'] );
wpav_check( 'refusal recorded', 'refused' === $f['ai_status'], $f['ai_status'] );

$f = wpav_t_finding( $samples['clean']['path'] );
wpav_check( 'clean: closed automatically', 'resolved' === $f['status'] && 'ai_clean' === $f['action_taken'], $f['status'] . '/' . $f['action_taken'] );

echo "\n== What was sent to the API\n";
$logs = glob( $mock_log . '/*.json' );
echo count( $logs ) . " requests logged\n";
$all      = '';
$framing  = ''; // What WPAV writes around the file content (File:, Location:, hints).
$shape_ok = true;
foreach ( $logs as $file ) {
	$raw      = (string) file_get_contents( $file );
	$all     .= $raw;
	$req      = json_decode( $raw, true );
	$body     = $req['body'];
	$framing .= preg_replace( '#<(file|diff)>.*?</\1>#s', '', (string) $body['messages'][0]['content'] );
	$shape_ok = $shape_ok
		&& 'claude-opus-5-5' === $body['model']
		&& 'json_schema' === ( $body['output_config']['format']['type'] ?? '' )
		&& ! empty( $body['output_config']['effort'] )
		&& 'default' === ( $body['fallbacks'] ?? '' )
		&& 'server-side-fallback-2026-07-01' === $req['anthropic_beta']
		&& 'ephemeral' === ( $body['system'][0]['cache_control']['type'] ?? '' )
		&& ! isset( $body['thinking'] );
}
wpav_check( 'request shape (model, structured output, effort, fallbacks, cached system prompt)', $shape_ok && count( $logs ) > 0 );
wpav_check( 'database password not sent', false === strpos( $all, 'Sup3r-Secret-Value-123' ) );
wpav_check( 'API key in a file not sent', false === strpos( $all, 'LEAKCHECK' ) );
wpav_check( 'own API key not in the body', false === strpos( $all, $key ) );
wpav_check( 'secrets replaced by a marker', false !== strpos( $all, '[redacted by WPAV]' ) );
wpav_check( 'no server paths sent', '' !== $framing && false === stripos( $framing, 'xampp' ) && false === stripos( $framing, untrailingslashit( wp_normalize_path( ABSPATH ) ) ) && false === stripos( $framing, untrailingslashit( ABSPATH ) ) );

echo "\n== Usage\n";
$u = WPAV_AI::usage();
echo wp_json_encode( $u ) . "\n";

echo "\n== Clean-up\n";
foreach ( $samples as $s ) {
	if ( file_exists( $s['path'] ) ) {
		unlink( $s['path'] );
	}
}
@rmdir( $dir );
echo "samples removed\n";

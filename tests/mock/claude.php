<?php
/**
 * Local mock of the Claude API for the WPAV test suite. Never deploy it.
 *
 * Copy this folder to C:/xampp/htdocs/wpav-mock and activate
 * wpav-test-ai-mock.php as a must-use plugin on the test site.
 *
 *   GET  claude.php/models/{model}  -> model info
 *   POST claude.php/messages        -> verdict chosen by markers in the file:
 *        MOCK-MALICIOUS  malicious, quarantine
 *        MOCK-INJECTED-START / -END  malicious, remove those lines
 *        MOCK-REFUSE     stop_reason "refusal"
 *        MOCK-CLEAN or the connection test snippet  clean
 *        a diff          malicious, restore the original
 *        anything else   suspicious, review
 *
 * Requests are logged (without the API key) to log/, which the web server
 * may not serve (log/.htaccess).
 */

if ( ! in_array( isset( $_SERVER['REMOTE_ADDR'] ) ? $_SERVER['REMOTE_ADDR'] : '', array( '127.0.0.1', '::1' ), true ) ) {
	http_response_code( 403 );
	exit;
}

header( 'Content-Type: application/json' );

/**
 * Sends a JSON response and stops.
 *
 * @param int   $code HTTP status.
 * @param array $data Body.
 */
function wpav_mock_out( $code, array $data ) {
	http_response_code( $code );
	echo json_encode( $data );
	exit;
}

/**
 * API error body.
 *
 * @param string $type    Error type.
 * @param string $message Message.
 * @return array
 */
function wpav_mock_error( $type, $message ) {
	return array(
		'type'  => 'error',
		'error' => array(
			'type'    => $type,
			'message' => $message,
		),
	);
}

$path = isset( $_SERVER['PATH_INFO'] ) ? $_SERVER['PATH_INFO'] : '';
$key  = isset( $_SERVER['HTTP_X_API_KEY'] ) ? $_SERVER['HTTP_X_API_KEY'] : '';
$ver  = isset( $_SERVER['HTTP_ANTHROPIC_VERSION'] ) ? $_SERVER['HTTP_ANTHROPIC_VERSION'] : '';
$beta = isset( $_SERVER['HTTP_ANTHROPIC_BETA'] ) ? $_SERVER['HTTP_ANTHROPIC_BETA'] : '';

if ( 0 !== strpos( $key, 'sk-ant-api03-wpavtest' ) ) {
	wpav_mock_out( 401, wpav_mock_error( 'authentication_error', 'invalid x-api-key' ) );
}
if ( '2026-10-21' !== $ver ) {
	wpav_mock_out( 400, wpav_mock_error( 'invalid_request_error', 'anthropic-version: unsupported value' ) );
}

$models = array(
	'claude-opus-5-5'   => 'Claude Opus 5.5',
	'claude-sonnet-5-5' => 'Claude Sonnet 5.5',
	'claude-fable-5-2'  => 'Claude Fable 5.2',
);

if ( preg_match( '#^/models/(.+)$#', $path, $m ) ) {
	$id = rawurldecode( $m[1] );
	if ( ! isset( $models[ $id ] ) ) {
		wpav_mock_out( 404, wpav_mock_error( 'not_found_error', 'model: ' . $id ) );
	}
	wpav_mock_out(
		200,
		array(
			'type'         => 'model',
			'id'           => $id,
			'display_name' => $models[ $id ],
		)
	);
}

if ( '/messages' !== $path || 'POST' !== $_SERVER['REQUEST_METHOD'] ) {
	wpav_mock_out( 404, wpav_mock_error( 'not_found_error', 'Not found' ) );
}

$raw = (string) file_get_contents( 'php://input' );
$req = json_decode( $raw, true );

$log = __DIR__ . '/log';
if ( ! is_dir( $log ) ) {
	mkdir( $log, 0755, true );
	file_put_contents( $log . '/.htaccess', "Require all denied\n" );
}
file_put_contents(
	$log . '/' . gmdate( 'Ymd-His' ) . '-' . substr( md5( $raw ), 0, 8 ) . '.json',
	json_encode(
		array(
			'anthropic_beta' => $beta,
			'body'           => $req,
		),
		JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
	)
);

if ( ! is_array( $req ) || empty( $req['model'] ) || empty( $req['messages'] ) || empty( $req['max_tokens'] ) ) {
	wpav_mock_out( 400, wpav_mock_error( 'invalid_request_error', 'model, messages and max_tokens are required' ) );
}
if ( ! isset( $models[ $req['model'] ] ) ) {
	wpav_mock_out( 404, wpav_mock_error( 'not_found_error', 'model: ' . $req['model'] ) );
}
if ( isset( $req['fallbacks'] ) && 'server-side-fallback-2026-07-01' !== $beta ) {
	wpav_mock_out( 400, wpav_mock_error( 'invalid_request_error', 'fallbacks: requires the anthropic-beta header server-side-fallback-2026-07-01' ) );
}

$text  = (string) $req['messages'][0]['content'];
$usage = array(
	'input_tokens'                => 1200,
	'output_tokens'               => 180,
	'cache_read_input_tokens'     => 2600,
	'cache_creation_input_tokens' => 0,
);
$reply = array(
	'id'          => 'msg_mock_' . substr( md5( $raw ), 0, 12 ),
	'type'        => 'message',
	'role'        => 'assistant',
	'model'       => $req['model'],
	'content'     => array(),
	'stop_reason' => 'end_turn',
	'usage'       => $usage,
);

if ( false !== strpos( $text, 'MOCK-REFUSE' ) ) {
	$reply['stop_reason']  = 'refusal';
	$reply['stop_details'] = array(
		'type'     => 'refusal',
		'category' => 'cyber',
	);
	wpav_mock_out( 200, $reply );
}

/**
 * Line number of the first listing line containing a marker.
 *
 * @param string $text   Prompt.
 * @param string $marker Marker.
 * @return int
 */
function wpav_mock_line( $text, $marker ) {
	foreach ( explode( "\n", $text ) as $line ) {
		if ( false !== strpos( $line, $marker ) && preg_match( '/^\s*(\d+)\|/', $line, $m ) ) {
			return (int) $m[1];
		}
	}
	return 0;
}

$answer = array(
	'verdict'            => 'suspicious',
	'confidence'         => 60,
	'threat_type'        => 'other',
	'summary'            => 'Mock: unusual code, a person should look at it.',
	'evidence'           => array(),
	'recommended_action' => 'review',
	'injected_lines'     => array(),
);
if ( false !== strpos( $text, 'MOCK-INJECTED-START' ) ) {
	$start  = wpav_mock_line( $text, 'MOCK-INJECTED-START' );
	$end    = wpav_mock_line( $text, 'MOCK-INJECTED-END' );
	$answer = array(
		'verdict'            => 'malicious',
		'confidence'         => 96,
		'threat_type'        => 'backdoor',
		'summary'            => 'Mock: a backdoor was inserted into an otherwise normal file. Removing the inserted lines keeps the file working.',
		'evidence'           => array(
			array(
				'line'        => $start,
				'explanation' => 'Inserted block that runs hidden code.',
			),
		),
		'recommended_action' => 'remove_injected_code',
		'injected_lines'     => array(
			array(
				'start' => $start,
				'end'   => $end,
			),
		),
	);
} elseif ( false !== strpos( $text, 'MOCK-MALICIOUS' ) ) {
	$answer = array(
		'verdict'            => 'malicious',
		'confidence'         => 95,
		'threat_type'        => 'webshell',
		'summary'            => 'Mock: this file is a web shell that lets an attacker run commands. It should be quarantined.',
		'evidence'           => array(
			array(
				'line'        => wpav_mock_line( $text, 'MOCK-MALICIOUS' ),
				'explanation' => 'Runs code sent by the visitor.',
			),
		),
		'recommended_action' => 'quarantine',
		'injected_lines'     => array(),
	);
} elseif ( false !== strpos( $text, 'MOCK-CLEAN' ) || false !== strpos( $text, 'Hello Test' ) ) {
	$answer = array(
		'verdict'            => 'clean',
		'confidence'         => 92,
		'threat_type'        => 'none',
		'summary'            => 'Mock: ordinary, harmless WordPress code.',
		'evidence'           => array(),
		'recommended_action' => 'keep',
		'injected_lines'     => array(),
	);
} elseif ( false !== strpos( $text, '<diff>' ) ) {
	$answer = array(
		'verdict'            => 'malicious',
		'confidence'         => 93,
		'threat_type'        => 'unwanted_modification',
		'summary'            => 'Mock: code was added to an official file. Restore the original.',
		'evidence'           => array(),
		'recommended_action' => 'restore_original',
		'injected_lines'     => array(),
	);
}

$reply['content'] = array(
	array(
		'type' => 'text',
		'text' => json_encode( $answer ),
	),
);
wpav_mock_out( 200, $reply );

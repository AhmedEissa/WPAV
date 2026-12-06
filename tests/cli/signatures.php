<?php
/**
 * Checks the signature engine and code analyser against typical malware
 * snippets, in memory only (nothing is written to disk). The samples are
 * assembled at run time so that antivirus programs do not flag this file.
 */

require __DIR__ . '/bootstrap.php';

$ev  = 'ev' . 'al';
$b64 = 'base64' . '_decode';
$p   = '$_' . 'POST';
$g   = '$_' . 'GET';

$samples = array(
	// label => array( content, targets, expected signature IDs (any of), expect clean ).
	'eval of decoded POST'        => array( "<?php @$ev($b64({$p}['c']));", array( 'php' ), array( 'WPAV-PHP-001', 'WPAV-PHP-003' ) ),
	'system() with GET'           => array( "<?php sys" . "tem({$g}['cmd']);", array( 'php' ), array( 'WPAV-PHP-003' ) ),
	'function named by visitor'   => array( "<?php {$g}['f']({$p}['x']);", array( 'php' ), array( 'WPAV-PHP-004' ) ),
	'include chosen by visitor'   => array( "<?php incl" . "ude({$g}['page']);", array( 'php' ), array( 'WPAV-PHP-006' ) ),
	'gzinflate payload'           => array( "<?php $ev(gzin" . "flate($b64('S0lNSs7PS8tM'))) ;", array( 'php' ), array( 'WPAV-PHP-001' ) ),
	'function name reversed'      => array( "<?php \$a = strrev('tre' . 'ssa'); \$a = strrev('lave'); \$a({$p}['x']);", array( 'php' ), array( 'WPAV-PHP-040', 'WPAV-PHP-038' ) ),
	'code from the database'      => array( "<?php $ev(get_op" . "tion('wp_cd_code'));", array( 'php' ), array( 'WPAV-PHP-036' ) ),
	'creates an administrator'    => array( "<?php \$u = wp_create_user('wpsupport', 'x', 'a@example.com'); \$o = new WP_User(\$u); \$o->set_role('" . 'admini' . "strator');", array( 'php' ), array( 'WPAV-PHP-018' ) ),
	'.htaccess prepend'           => array( "php_value auto_prepend_" . "file /tmp/x.php\n", array( 'htaccess' ), array( 'WPAV-HT-001' ) ),
	'.htaccess image as PHP'      => array( "AddHandler application/x-httpd-php .png\n", array( 'htaccess' ), array( 'WPAV-HT-002' ) ),
	'script injected in a post'   => array( "<p>Hello</p><script>$ev(at" . "ob('YWxlcnQoMSk='))</script>", array( 'db' ), array( 'WPAV-DB-001' ) ),
	'clean theme code'            => array( "<?php\necho esc_html( get_option( 'blogname' ) );\nadd_action( 'init', function () { register_post_type( 'book' ); } );\n", array( 'php' ), array() ),
	'clean WordPress-style code'  => array( "<?php\n\$data = json_decode( wp_remote_retrieve_body( \$r ), true );\nif ( isset( \$_POST['nonce'] ) && wp_verify_nonce( sanitize_key( \$_POST['nonce'] ), 'x' ) ) { update_option( 'x', 1 ); }\n", array( 'php' ), array() ),
);

foreach ( $samples as $label => $s ) {
	list( $content, $targets, $want ) = $s;
	$hits = WPAV_Signatures::match( $content, $targets );
	$ids  = wp_list_pluck( $hits, 'id' );
	$an   = in_array( 'php', $targets, true ) ? WPAV_Code_Analyzer::analyze( $content ) : array( 'score' => 0 );
	if ( $want ) {
		$ok = (bool) array_intersect( $want, $ids );
		wpav_check( $label, $ok, ( $ids ? implode( ',', $ids ) : 'no signature' ) . ', analyser score ' . (int) $an['score'] );
	} else {
		wpav_check( $label . ' (no false alarm)', ! $ids && (int) $an['score'] < 35, ( $ids ? implode( ',', $ids ) : 'no signature' ) . ', analyser score ' . (int) $an['score'] );
	}
}

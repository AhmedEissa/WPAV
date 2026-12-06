<?php
/**
 * WPAV's hardening as an attacker meets it: real HTTP requests to the local
 * site from a visitor who is not signed in. Usernames stay hidden, XML-RPC
 * is off, the WordPress version is not shown, security headers are sent and
 * application passwords are off. Each check runs only while its setting is on.
 *
 * The site needs working rewrite rules (the REST API under /wp-json/): with
 * pretty permalinks but no .htaccess every REST request ends in a 404 and
 * the checks would prove nothing.
 *
 *   php hardening-http.php
 */

require __DIR__ . '/bootstrap.php';

/**
 * A request as a visitor: no cookies, redirects not followed.
 *
 * @param string $url  URL.
 * @param string $body POST body (empty: GET).
 * @return array { code, body, headers }
 */
function wpav_h_request( $url, $body = '' ) {
	$args = array(
		'timeout'     => 20,
		'redirection' => 0,
		'sslverify'   => false,
	);
	if ( '' === $body ) {
		$res = wp_remote_get( $url, $args );
	} else {
		$res = wp_remote_post( $url, $args + array( 'body' => $body, 'headers' => array( 'Content-Type' => 'text/xml' ) ) );
	}
	if ( is_wp_error( $res ) ) {
		return array( 'code' => 0, 'body' => $res->get_error_message(), 'headers' => array() );
	}
	return array(
		'code'    => (int) wp_remote_retrieve_response_code( $res ),
		'body'    => (string) wp_remote_retrieve_body( $res ),
		'headers' => wp_remote_retrieve_headers( $res ),
	);
}

/**
 * One response header as text ('' when missing).
 *
 * @param array  $r    Response from wpav_h_request().
 * @param string $name Header.
 * @return string
 */
function wpav_h_header( array $r, $name ) {
	$v = isset( $r['headers'][ $name ] ) ? $r['headers'][ $name ] : '';
	return is_array( $v ) ? implode( ', ', $v ) : (string) $v;
}

/**
 * Prints a check that cannot run here.
 *
 * @param string $label Check.
 * @param string $why   Reason.
 */
function wpav_h_skip( $label, $why ) {
	echo '[SKIP] ' . $label . ' - ' . $why . "\n";
}

$home = home_url( '/' );
$rest = get_rest_url();

echo "== 0. The REST API answers visitors\n";
$r  = wpav_h_request( $rest . 'wp/v2/posts?_fields=id' );
$ok = 200 === $r['code'] && is_array( json_decode( $r['body'], true ) );
wpav_check( 'REST API reachable', $ok, 'HTTP ' . $r['code'] );
if ( ! $ok ) {
	echo "The REST API does not answer: save Settings > Permalinks once so WordPress writes its rewrite rules.\n";
	exit( 1 );
}

echo "\n== 1. Usernames stay hidden\n";
if ( WPAV_Settings::get( 'harden_user_enum' ) ) {
	$r = wpav_h_request( $rest . 'wp/v2/users' );
	$j = json_decode( $r['body'], true );
	wpav_check( 'REST user list refused', 404 === $r['code'] && isset( $j['code'] ) && 'rest_no_route' === $j['code'], 'HTTP ' . $r['code'] . ( isset( $j['code'] ) ? ' ' . $j['code'] : '' ) );
	$r = wpav_h_request( $rest . 'wp/v2/users/1' );
	wpav_check( 'REST single user refused', 404 === $r['code'], 'HTTP ' . $r['code'] );

	$r   = wpav_h_request( add_query_arg( 'author', 1, $home ) );
	$loc = wpav_h_header( $r, 'location' );
	wpav_check( '?author=1 sent to the home page, not the author page', in_array( $r['code'], array( 301, 302 ), true ) && untrailingslashit( $loc ) === untrailingslashit( $home ), 'HTTP ' . $r['code'] . ( $loc ? ' to ' . $loc : '' ) );

	// WordPress serves sitemaps only while search engines are welcome:
	// welcome them for these two requests (test sites usually do not).
	$public = (string) get_option( 'blog_public' );
	if ( '1' !== $public ) {
		update_option( 'blog_public', '1' );
	}
	$r     = wpav_h_request( home_url( '/wp-sitemap.xml' ) );
	$users = wpav_h_request( home_url( '/wp-sitemap-users-1.xml' ) );
	if ( '1' !== $public ) {
		update_option( 'blog_public', $public );
	}
	if ( 200 === $r['code'] ) {
		wpav_check( 'sitemap index lists no users', false === strpos( $r['body'], 'wp-sitemap-users' ) );
		wpav_check( 'users sitemap not served', 404 === $users['code'], 'HTTP ' . $users['code'] );
	} else {
		wpav_h_skip( 'users sitemap', 'sitemaps are off on this site (HTTP ' . $r['code'] . ')' );
	}

	$posts = get_posts( array( 'numberposts' => 1, 'post_status' => 'publish' ) );
	if ( $posts ) {
		$r = wpav_h_request( add_query_arg( 'url', rawurlencode( get_permalink( $posts[0] ) ), $rest . 'oembed/1.0/embed' ) );
		$j = json_decode( $r['body'], true );
		$a = is_array( $j ) && isset( $j['author_name'] ) ? $j['author_name'] : '';
		wpav_check( 'oEmbed names the site, not the author', 200 === $r['code'] && is_array( $j ) && ! isset( $j['author_url'] ) && get_bloginfo( 'name' ) === $a, 'HTTP ' . $r['code'] . ', author: ' . ( '' === $a ? 'none' : $a ) );
	} else {
		wpav_h_skip( 'oEmbed', 'no published post' );
	}
} else {
	wpav_h_skip( 'usernames', 'setting off' );
}

echo "\n== 2. XML-RPC is off\n";
$front = wpav_h_request( $home );
if ( WPAV_Settings::get( 'harden_xmlrpc' ) && ! WPAV_Hardening::jetpack_active() ) {
	$xml = '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>';
	$r   = wpav_h_request( site_url( 'xmlrpc.php' ), $xml );
	wpav_check( 'XML-RPC requests refused', 403 === $r['code'], 'HTTP ' . $r['code'] . ': ' . substr( trim( wp_strip_all_tags( $r['body'] ) ), 0, 60 ) );
	wpav_check( 'no X-Pingback header', '' === wpav_h_header( $front, 'x-pingback' ) );
	wpav_check( 'no RSD link in the page', false === stripos( $front['body'], 'EditURI' ) );
} else {
	wpav_h_skip( 'XML-RPC', 'setting off or Jetpack active' );
}

echo "\n== 3. The WordPress version is not shown\n";
if ( WPAV_Settings::get( 'harden_wp_version' ) ) {
	$v = get_bloginfo( 'version' );
	wpav_check( 'no generator tag in the page', false === stripos( $front['body'], 'content="WordPress' ) );
	wpav_check( 'no ver=' . $v . ' in asset URLs', false === strpos( $front['body'], 'ver=' . $v ) );
	$r = wpav_h_request( get_feed_link() );
	wpav_check( 'no version in the feed', 200 === $r['code'] && false === strpos( $r['body'], '?v=' . $v ), 'HTTP ' . $r['code'] );
} else {
	wpav_h_skip( 'version', 'setting off' );
}

echo "\n== 4. Security headers\n";
if ( WPAV_Settings::get( 'harden_headers' ) ) {
	$want = array(
		'x-content-type-options' => 'nosniff',
		'x-frame-options'        => 'SAMEORIGIN',
		'referrer-policy'        => 'strict-origin-when-cross-origin',
	);
	foreach ( $want as $name => $value ) {
		$got = wpav_h_header( $front, $name );
		wpav_check( $name . ': ' . $value, 0 === strcasecmp( $got, $value ), '' === $got ? 'missing' : $got );
	}
} else {
	wpav_h_skip( 'headers', 'setting off' );
}

echo "\n== 5. Application passwords are off\n";
if ( WPAV_Settings::get( 'harden_app_passwords' ) ) {
	$r = wpav_h_request( $rest );
	$j = json_decode( $r['body'], true );
	wpav_check( 'REST index offers no application passwords', is_array( $j ) && empty( $j['authentication']['application-passwords'] ), 'HTTP ' . $r['code'] );
} else {
	wpav_h_skip( 'application passwords', 'setting off' );
}

<?php
/**
 * Hardening: closes the doors hacked WordPress sites are usually entered or
 * abused through. Every measure can be switched off in Settings → Hardening.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Hardening.
 */
class WPAV_Hardening {

	const MARKER       = 'WPAV';
	const UPLOAD_CHECK = 'wpav_uploads_check';

	/**
	 * Registers hooks for the enabled measures.
	 */
	public static function init() {
		if ( WPAV_Settings::get( 'harden_xmlrpc' ) ) {
			self::xmlrpc();
		}
		if ( WPAV_Settings::get( 'harden_file_editor' ) ) {
			add_filter( 'map_meta_cap', array( __CLASS__, 'no_file_editor' ), 10, 2 );
		}
		if ( WPAV_Settings::get( 'harden_user_enum' ) ) {
			add_action( 'parse_request', array( __CLASS__, 'block_author_scan' ), 1 );
			add_filter( 'rest_endpoints', array( __CLASS__, 'hide_user_endpoints' ) );
			add_filter( 'wp_sitemaps_add_provider', array( __CLASS__, 'no_user_sitemap' ), 10, 2 );
			add_filter( 'oembed_response_data', array( __CLASS__, 'oembed_no_author' ) );
		}
		if ( WPAV_Settings::get( 'harden_wp_version' ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
			add_filter( 'style_loader_src', array( __CLASS__, 'mask_version' ), 20 );
			add_filter( 'script_loader_src', array( __CLASS__, 'mask_version' ), 20 );
		}
		if ( WPAV_Settings::get( 'harden_headers' ) ) {
			add_action( 'send_headers', array( __CLASS__, 'security_headers' ) );
			add_action( 'admin_init', array( __CLASS__, 'security_headers' ) );
			add_action( 'login_init', array( __CLASS__, 'security_headers' ) );
		}
		if ( WPAV_Settings::get( 'harden_app_passwords' ) ) {
			add_filter( 'wp_is_application_passwords_available', '__return_false' );
		}
	}

	/* ------------------------------------------------------------------
	 * XML-RPC
	 * ------------------------------------------------------------------ */

	/**
	 * Turns XML-RPC off. Jetpack needs it, so with Jetpack active only the
	 * abused methods (multicall password guessing, pingbacks) are removed.
	 */
	private static function xmlrpc() {
		add_filter( 'xmlrpc_methods', array( __CLASS__, 'xmlrpc_methods' ) );
		add_filter( 'wp_headers', array( __CLASS__, 'no_pingback_header' ) );
		remove_action( 'wp_head', 'rsd_link' );
		if ( ! self::jetpack_active() ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
				add_action( 'plugins_loaded', array( __CLASS__, 'refuse_xmlrpc' ), 0 );
			}
		}
	}

	/**
	 * Whether Jetpack is active (it needs XML-RPC).
	 *
	 * @return bool
	 */
	public static function jetpack_active() {
		$active = (array) get_option( 'active_plugins', array() );
		return in_array( 'jetpack/jetpack.php', $active, true ) || defined( 'JETPACK__VERSION' );
	}

	/**
	 * Answers XML-RPC requests with 403.
	 */
	public static function refuse_xmlrpc() {
		if ( ! headers_sent() ) {
			status_header( 403 );
			header( 'Content-Type: text/plain; charset=UTF-8' );
		}
		echo 'XML-RPC is disabled on this site.';
		exit;
	}

	/**
	 * Removes the methods attackers use.
	 *
	 * @param array $methods Methods.
	 * @return array
	 */
	public static function xmlrpc_methods( $methods ) {
		if ( ! self::jetpack_active() ) {
			return array();
		}
		unset( $methods['system.multicall'], $methods['pingback.ping'], $methods['pingback.extensions.getPingbacks'] );
		return $methods;
	}

	/**
	 * No X-Pingback header.
	 *
	 * @param array $headers Headers.
	 * @return array
	 */
	public static function no_pingback_header( $headers ) {
		unset( $headers['X-Pingback'] );
		return $headers;
	}

	/* ------------------------------------------------------------------
	 * File editor
	 * ------------------------------------------------------------------ */

	/**
	 * Nobody may use the built-in plugin/theme file editor.
	 *
	 * @param string[] $caps Primitive caps.
	 * @param string   $cap  Meta cap.
	 * @return string[]
	 */
	public static function no_file_editor( $caps, $cap ) {
		if ( in_array( $cap, array( 'edit_plugins', 'edit_themes', 'edit_files' ), true ) ) {
			return array( 'do_not_allow' );
		}
		return $caps;
	}

	/**
	 * Whether the file editor is off (by WPAV or wp-config.php).
	 *
	 * @return bool
	 */
	public static function file_editor_disabled() {
		return WPAV_Settings::get( 'harden_file_editor' )
			|| ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT )
			|| ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS );
	}

	/* ------------------------------------------------------------------
	 * Username discovery
	 * ------------------------------------------------------------------ */

	/**
	 * Stops "?author=1" scans, which reveal usernames through the redirect
	 * to the author page.
	 *
	 * @param WP $wp Request.
	 */
	public static function block_author_scan( $wp ) {
		if ( is_admin() || is_user_logged_in() ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( isset( $_GET['author'] ) || ( isset( $wp->query_vars['author'] ) && preg_match( '/^\d+$/', (string) $wp->query_vars['author'] ) && empty( $wp->query_vars['author_name'] ) ) ) {
			wp_safe_redirect( home_url( '/' ), 301 );
			exit;
		}
	}

	/**
	 * Visitors who are not signed in cannot list users through the REST API.
	 *
	 * @param array $endpoints Endpoints.
	 * @return array
	 */
	public static function hide_user_endpoints( $endpoints ) {
		if ( is_user_logged_in() ) {
			return $endpoints;
		}
		foreach ( array_keys( $endpoints ) as $route ) {
			if ( 0 === strpos( $route, '/wp/v2/users' ) ) {
				unset( $endpoints[ $route ] );
			}
		}
		return $endpoints;
	}

	/**
	 * No users sitemap.
	 *
	 * @param WP_Sitemaps_Provider|false $provider Provider.
	 * @param string                     $name     Name.
	 * @return WP_Sitemaps_Provider|false
	 */
	public static function no_user_sitemap( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}

	/**
	 * oEmbed responses do not reveal the author's username.
	 *
	 * @param array $data Data.
	 * @return array
	 */
	public static function oembed_no_author( $data ) {
		unset( $data['author_url'] );
		if ( isset( $data['author_name'] ) ) {
			$data['author_name'] = get_bloginfo( 'name' );
		}
		return $data;
	}

	/* ------------------------------------------------------------------
	 * Version, headers
	 * ------------------------------------------------------------------ */

	/**
	 * Replaces "ver=<WordPress version>" in asset URLs by a hash, so the
	 * version is not visible but browser caches still refresh after updates.
	 *
	 * @param string $src URL.
	 * @return string
	 */
	public static function mask_version( $src ) {
		$version = get_bloginfo( 'version' );
		if ( $src && false !== strpos( $src, 'ver=' . $version ) ) {
			$src = add_query_arg( 'ver', substr( md5( $version . wp_salt( 'nonce' ) ), 0, 8 ), $src );
		}
		return $src;
	}

	/**
	 * Basic security headers (no Content-Security-Policy: it breaks too many
	 * themes and plugins to be a safe default).
	 */
	public static function security_headers() {
		if ( headers_sent() ) {
			return;
		}
		header( 'X-Content-Type-Options: nosniff' );
		header( 'X-Frame-Options: SAMEORIGIN' );
		header( 'Referrer-Policy: strict-origin-when-cross-origin' );
	}

	/* ------------------------------------------------------------------
	 * PHP in uploads
	 * ------------------------------------------------------------------ */

	/**
	 * Uploads folder.
	 *
	 * @return string
	 */
	private static function uploads_dir() {
		$up = wp_get_upload_dir();
		return empty( $up['basedir'] ) ? '' : wp_normalize_path( $up['basedir'] );
	}

	/**
	 * Writes the rule that stops PHP files in the uploads folder from running
	 * (Apache and LiteSpeed). The rule is then tested (in the background
	 * unless $test_now): if the server rejects it, which would break images,
	 * it is removed again.
	 *
	 * @param bool $test_now Test right away instead of in the background.
	 * @return array { ok, message }
	 */
	public static function apply_file_rules( $test_now = false ) {
		if ( ! WPAV_Settings::get( 'harden_uploads_php' ) ) {
			return array(
				'ok'      => false,
				'message' => __( 'The setting is off.', 'wpav' ),
			);
		}
		$dir = self::uploads_dir();
		if ( ! $dir || ! is_dir( $dir ) || ! wp_is_writable( $dir ) ) {
			return self::save_check( false, __( 'The uploads folder is not writable.', 'wpav' ) );
		}
		require_once ABSPATH . 'wp-admin/includes/misc.php';
		$rules = array(
			'# Do not run scripts uploaded to this folder.',
			'<FilesMatch "\.(?i:php[0-9]?|phtml|pht|phar|phps|shtml|pl|py|cgi|sh)$">',
			'  <IfModule mod_authz_core.c>',
			'    Require all denied',
			'  </IfModule>',
			'  <IfModule !mod_authz_core.c>',
			'    Order allow,deny',
			'    Deny from all',
			'  </IfModule>',
			'</FilesMatch>',
		);
		if ( ! insert_with_markers( $dir . '/.htaccess', self::MARKER, $rules ) ) {
			return self::save_check( false, __( 'The .htaccess file in the uploads folder could not be written.', 'wpav' ) );
		}
		delete_option( self::UPLOAD_CHECK );
		if ( $test_now ) {
			return self::test_rules();
		}
		if ( ! wp_next_scheduled( 'wpav_uploads_test' ) ) {
			wp_schedule_single_event( time() + 30, 'wpav_uploads_test' );
		}
		return array(
			'ok'      => null,
			'message' => __( 'The rule was written and will be tested in a moment.', 'wpav' ),
		);
	}

	/**
	 * Removes the rule.
	 */
	public static function remove_file_rules() {
		delete_option( self::UPLOAD_CHECK );
		$dir  = self::uploads_dir();
		$file = $dir . '/.htaccess';
		if ( ! $dir || ! is_file( $file ) ) {
			return;
		}
		$content = (string) @file_get_contents( $file ); // phpcs:ignore
		if ( false === strpos( $content, '# BEGIN ' . self::MARKER ) ) {
			return;
		}
		// The whole block goes, markers included: insert_with_markers() with
		// no rules would leave the markers and WordPress's comment lines.
		$rest = (string) preg_replace( self::block_pattern(), '', $content );
		if ( '' === trim( $rest ) ) {
			@unlink( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
		} else {
			@file_put_contents( $file, $rest, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		}
	}

	/**
	 * Regular expression for WPAV's block in an .htaccess file, from the
	 * BEGIN line to the END line.
	 *
	 * @return string
	 */
	private static function block_pattern() {
		$m = preg_quote( self::MARKER, '/' );
		return '/^# BEGIN ' . $m . '[ \t]*\r?$.*?^# END ' . $m . '[ \t]*\r?$\R?/ms';
	}

	/**
	 * Tests the rule with two temporary files: a text file must still load
	 * (otherwise the server rejected the rule and images would break) and a
	 * PHP file must not run.
	 *
	 * @return array { ok, message }
	 */
	public static function test_rules() {
		if ( ! WPAV_Settings::get( 'harden_uploads_php' ) ) {
			return array(
				'ok'      => false,
				'message' => __( 'The setting is off.', 'wpav' ),
			);
		}
		$dir  = self::uploads_dir();
		$up   = wp_get_upload_dir();
		$name = 'wpav-check-' . wp_generate_password( 12, false, false );
		$txt  = $dir . '/' . $name . '.txt';
		$php  = $dir . '/' . $name . '.php';
		$mark = 'WPAV-' . wp_generate_password( 10, false, false );
		$args = array(
			'timeout'     => 15,
			'redirection' => 0,
			'sslverify'   => apply_filters( 'https_local_ssl_verify', false ),
			'user-agent'  => 'WPAV uploads check',
		);
		@file_put_contents( $txt, $mark ); // phpcs:ignore
		$resp = wp_remote_get( $up['baseurl'] . '/' . $name . '.txt', $args );
		@unlink( $txt ); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
		if ( is_wp_error( $resp ) ) {
			return self::save_check( null, __( 'The rule was written, but the site cannot test it (loopback requests are blocked).', 'wpav' ) );
		}
		if ( 500 <= (int) wp_remote_retrieve_response_code( $resp ) ) {
			self::remove_file_rules();
			return self::save_check( false, __( 'The server does not accept this rule (it caused an error), so it was removed again. Ask your host to block PHP in the uploads folder.', 'wpav' ) );
		}
		@file_put_contents( $php, '<?php echo "' . $mark . '-" . "RUN";' ); // phpcs:ignore
		$resp = wp_remote_get( $up['baseurl'] . '/' . $name . '.php', $args );
		@unlink( $php ); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
		if ( is_wp_error( $resp ) ) {
			return self::save_check( null, __( 'The rule was written, but the site cannot test it.', 'wpav' ) );
		}
		if ( false !== strpos( wp_remote_retrieve_body( $resp ), $mark . '-RUN' ) ) {
			return self::save_check( false, __( 'PHP files in the uploads folder still run: this server ignores .htaccess files (nginx, or overrides switched off). Ask your host to add the nginx rule from the WPAV readme.', 'wpav' ) );
		}
		return self::save_check( true, __( 'PHP files in the uploads folder are blocked.', 'wpav' ) );
	}

	/**
	 * Stores the test result.
	 *
	 * @param bool|null $ok      Result (null: unknown).
	 * @param string    $message Message.
	 * @return array
	 */
	private static function save_check( $ok, $message ) {
		$result = array(
			'ok'      => $ok,
			'message' => $message,
			'time'    => time(),
		);
		update_option( self::UPLOAD_CHECK, $result, false );
		if ( false === $ok ) {
			WPAV_Logger::log( 'uploads_rule', $message, 'low' );
		}
		return $result;
	}

	/**
	 * Whether PHP in uploads is blocked (as far as WPAV can tell).
	 *
	 * @return bool
	 */
	public static function uploads_protected() {
		$check = get_option( self::UPLOAD_CHECK );
		if ( is_array( $check ) && null !== $check['ok'] ) {
			return (bool) $check['ok'];
		}
		// Not tested yet: protected if WPAV's block holds the rule (an empty block does not count).
		$file = self::uploads_dir() . '/.htaccess';
		return is_readable( $file )
			&& preg_match( self::block_pattern(), (string) @file_get_contents( $file ), $block ) // phpcs:ignore
			&& false !== strpos( $block[0], '<FilesMatch' );
	}

	/**
	 * Status of all measures for the settings screen.
	 *
	 * @return array key => { on, note }
	 */
	public static function status() {
		$check = get_option( self::UPLOAD_CHECK );
		return array(
			'xmlrpc'      => array(
				'on'   => (bool) WPAV_Settings::get( 'harden_xmlrpc' ),
				'note' => self::jetpack_active() ? __( 'Jetpack is active, so XML-RPC stays on; only the methods used for attacks are removed.', 'wpav' ) : '',
			),
			'file_editor' => array(
				'on'   => self::file_editor_disabled(),
				'note' => ! WPAV_Settings::get( 'harden_file_editor' ) && self::file_editor_disabled() ? __( 'Already disabled in wp-config.php.', 'wpav' ) : '',
			),
			'uploads_php' => array(
				'on'   => self::uploads_protected(),
				'note' => is_array( $check ) ? $check['message'] : '',
			),
		);
	}
}

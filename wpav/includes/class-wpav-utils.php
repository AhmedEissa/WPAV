<?php
/**
 * Shared helpers: paths, request context, crypto, privileges, severities.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Utilities.
 */
class WPAV_Utils {

	const SEVERITIES = array( 'info', 'low', 'medium', 'high', 'critical' );

	/**
	 * Publisher's website, and its copyright notice (HTML).
	 */
	const PUBLISHER_URL = 'https://app-one.co.uk';
	const COPYRIGHT     = '&copy;Copyright 2026, AppOne Microservices UK Limited.';

	/**
	 * The copyright notice as a link to the publisher's website.
	 *
	 * @param string $style Inline CSS for the link (e-mails have no stylesheet).
	 * @return string HTML.
	 */
	public static function copyright_link( $style = '' ) {
		return '<a href="' . esc_url( self::PUBLISHER_URL ) . '" target="_blank" rel="noopener"' . ( '' !== $style ? ' style="' . esc_attr( $style ) . '"' : '' ) . '>' . self::COPYRIGHT . '</a>';
	}

	/* ------------------------------------------------------------------
	 * Paths
	 * ------------------------------------------------------------------ */

	/**
	 * Normalised WordPress root with a trailing slash.
	 *
	 * @return string
	 */
	public static function abspath() {
		return trailingslashit( wp_normalize_path( ABSPATH ) );
	}

	/**
	 * Path relative to the WordPress root (or normalised absolute path when outside).
	 *
	 * @param string $abs Absolute path.
	 * @return string
	 */
	public static function rel_path( $abs ) {
		$abs  = wp_normalize_path( $abs );
		$root = self::abspath();
		if ( 0 === strpos( $abs, $root ) ) {
			return substr( $abs, strlen( $root ) );
		}
		return $abs;
	}

	/**
	 * Absolute path from a stored (relative or absolute) path.
	 *
	 * @param string $path Stored path.
	 * @return string
	 */
	public static function abs_path( $path ) {
		$path = wp_normalize_path( $path );
		if ( self::is_absolute( $path ) ) {
			return $path;
		}
		return self::abspath() . ltrim( $path, '/' );
	}

	/**
	 * Whether a normalised path is absolute.
	 *
	 * @param string $path Path.
	 * @return bool
	 */
	public static function is_absolute( $path ) {
		return '' !== $path && ( '/' === $path[0] || (bool) preg_match( '#^[a-zA-Z]:/#', $path ) );
	}

	/**
	 * Directories the scanner covers (WordPress root plus content dirs kept elsewhere).
	 *
	 * @return string[] Normalised absolute paths without trailing slash.
	 */
	public static function scan_roots() {
		$roots = array( untrailingslashit( self::abspath() ) );
		$extra = array( WP_CONTENT_DIR, WP_PLUGIN_DIR, defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : '' );
		foreach ( $extra as $dir ) {
			if ( ! $dir ) {
				continue;
			}
			$dir = untrailingslashit( wp_normalize_path( $dir ) );
			$in  = false;
			foreach ( $roots as $root ) {
				if ( 0 === strpos( $dir . '/', $root . '/' ) ) {
					$in = true;
					break;
				}
			}
			if ( ! $in && is_dir( $dir ) ) {
				$roots[] = $dir;
			}
		}
		return $roots;
	}

	/**
	 * True when the path resolves inside one of the scan roots (blocks traversal).
	 *
	 * @param string $abs Absolute path (may not exist yet).
	 * @return bool
	 */
	public static function is_within_roots( $abs ) {
		$abs  = wp_normalize_path( $abs );
		$real = realpath( $abs );
		if ( false === $real ) {
			$dir = realpath( dirname( $abs ) );
			if ( false === $dir ) {
				return false;
			}
			$real = $dir . '/' . basename( $abs );
		}
		$real = wp_normalize_path( $real );
		foreach ( self::scan_roots() as $root ) {
			$r = realpath( $root );
			if ( $r && 0 === strpos( $real, trailingslashit( wp_normalize_path( $r ) ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Files that must never be removed automatically (removing them breaks the site).
	 *
	 * @param string $rel Relative path.
	 * @return bool
	 */
	public static function is_protected_path( $rel ) {
		$protected = array( 'wp-config.php', '.htaccess', 'index.php', 'wp-load.php', 'wp-settings.php', 'wp-blog-header.php', 'web.config' );
		if ( in_array( $rel, $protected, true ) ) {
			return true;
		}
		$wpav = self::rel_path( WPAV_DIR );
		return 0 === strpos( $rel, $wpav );
	}

	/**
	 * Standard WordPress entry scripts (used to judge where a request came from).
	 *
	 * @param string $rel Relative path of SCRIPT_FILENAME.
	 * @return bool
	 */
	public static function is_core_entry_script( $rel ) {
		$entries = array( 'index.php', 'wp-login.php', 'wp-cron.php', 'xmlrpc.php', 'wp-signup.php', 'wp-activate.php', 'wp-trackback.php', 'wp-comments-post.php', 'wp-mail.php', 'wp-links-opml.php', 'wp-load.php' );
		if ( in_array( $rel, $entries, true ) ) {
			return true;
		}
		if ( 0 === strpos( $rel, 'wp-admin/' ) ) {
			$sums = WPAV_Integrity::core_checksums( false );
			return is_array( $sums ) ? isset( $sums[ $rel ] ) : true;
		}
		return false;
	}

	/* ------------------------------------------------------------------
	 * Request context
	 * ------------------------------------------------------------------ */

	/**
	 * Visitor IP using the configured header (falls back to REMOTE_ADDR).
	 *
	 * @return string
	 */
	public static function client_ip() {
		$header     = class_exists( 'WPAV_Settings' ) ? (string) WPAV_Settings::get( 'login_ip_header' ) : 'REMOTE_ADDR';
		$candidates = array();
		if ( $header && 'REMOTE_ADDR' !== $header && ! empty( $_SERVER[ $header ] ) ) {
			$parts        = explode( ',', sanitize_text_field( wp_unslash( $_SERVER[ $header ] ) ) );
			$candidates[] = trim( $parts[0] );
		}
		if ( ! empty( $_SERVER['REMOTE_ADDR'] ) ) {
			$candidates[] = sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) );
		}
		foreach ( $candidates as $ip ) {
			if ( filter_var( $ip, FILTER_VALIDATE_IP ) ) {
				return $ip;
			}
		}
		return '0.0.0.0';
	}

	/**
	 * Short label describing how the current request reached WordPress.
	 *
	 * @return string
	 */
	public static function context_label() {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return 'cli';
		}
		if ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() ) {
			return 'cron';
		}
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return 'xmlrpc';
		}
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return 'rest';
		}
		if ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) {
			return 'ajax';
		}
		if ( is_admin() ) {
			return 'admin';
		}
		$script = isset( $_SERVER['SCRIPT_FILENAME'] ) ? basename( sanitize_text_field( wp_unslash( $_SERVER['SCRIPT_FILENAME'] ) ) ) : '';
		if ( 'wp-login.php' === $script ) {
			return 'login';
		}
		return 'frontend';
	}

	/**
	 * Forensic snapshot of the current request (never includes values of
	 * submitted fields, only their names, so passwords are not recorded).
	 *
	 * @return array
	 */
	public static function request_context() {
		$server = function ( $key, $max = 300 ) {
			return isset( $_SERVER[ $key ] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) ), 0, $max ) : '';
		};
		$user_id    = 0;
		$user_login = '';
		if ( function_exists( 'wp_get_current_user' ) && did_action( 'plugins_loaded' ) ) {
			$user       = wp_get_current_user();
			$user_id    = (int) $user->ID;
			$user_login = $user_id ? $user->user_login : '';
		}
		$script = $server( 'SCRIPT_FILENAME', 500 );
		// phpcs:disable WordPress.Security.NonceVerification
		$post_keys = array_slice( array_map( 'sanitize_key', array_keys( (array) $_POST ) ), 0, 40 );
		$get_keys  = array_slice( array_map( 'sanitize_key', array_keys( (array) $_GET ) ), 0, 40 );
		// phpcs:enable
		return array(
			'time'          => gmdate( 'Y-m-d H:i:s' ) . ' UTC',
			'ip'            => self::client_ip(),
			'remote_addr'   => $server( 'REMOTE_ADDR', 64 ),
			'forwarded_for' => $server( 'HTTP_X_FORWARDED_FOR', 200 ),
			'method'        => $server( 'REQUEST_METHOD', 10 ),
			'uri'           => $server( 'REQUEST_URI', 500 ),
			'script'        => $script ? self::rel_path( $script ) : '',
			'user_agent'    => $server( 'HTTP_USER_AGENT', 300 ),
			'referer'       => $server( 'HTTP_REFERER', 300 ),
			'context'       => self::context_label(),
			'user_id'       => $user_id,
			'user_login'    => $user_login,
			'app_password'  => WPAV_User_Guard::$app_password_uuid,
			'post_fields'   => $post_keys,
			'query_fields'  => $get_keys,
		);
	}

	/**
	 * Files on the call stack outside WPAV, for tracing who triggered an event.
	 *
	 * @return array[] { file, line, function }
	 */
	public static function backtrace_files() {
		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace
		$frames = debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 80 );
		$own    = wp_normalize_path( WPAV_DIR );
		$out    = array();
		foreach ( $frames as $frame ) {
			if ( empty( $frame['file'] ) ) {
				continue;
			}
			$file = wp_normalize_path( $frame['file'] );
			if ( 0 === strpos( $file, $own ) ) {
				continue;
			}
			$function = ( isset( $frame['class'] ) ? $frame['class'] . ( isset( $frame['type'] ) ? $frame['type'] : '::' ) : '' ) . ( isset( $frame['function'] ) ? $frame['function'] : '' );
			$out[]    = array(
				'file'     => self::rel_path( $file ),
				'line'     => isset( $frame['line'] ) ? (int) $frame['line'] : 0,
				'function' => $function,
			);
		}
		return $out;
	}

	/**
	 * Call-stack files that are not genuine WordPress core files: the likely origin
	 * of a suspicious action (a plugin, theme, mu-plugin or a dropped backdoor).
	 *
	 * @param array $frames From backtrace_files().
	 * @return string[] Relative paths.
	 */
	public static function suspect_files( array $frames ) {
		$sums    = WPAV_Integrity::core_checksums( false );
		$suspect = array();
		foreach ( $frames as $frame ) {
			$rel = $frame['file'];
			if ( is_array( $sums ) && isset( $sums[ $rel ] ) ) {
				continue; // Listed core file (its integrity is checked separately).
			}
			if ( ! is_array( $sums ) && ( 0 === strpos( $rel, 'wp-includes/' ) || 0 === strpos( $rel, 'wp-admin/' ) ) ) {
				continue;
			}
			$suspect[ $rel ] = true;
		}
		return array_keys( $suspect );
	}

	/* ------------------------------------------------------------------
	 * Privileges
	 * ------------------------------------------------------------------ */

	/**
	 * Capabilities that make an account dangerous in the wrong hands.
	 *
	 * @return string[]
	 */
	public static function dangerous_caps() {
		return array(
			'manage_options', 'create_users', 'edit_users', 'promote_users', 'delete_users', 'list_users',
			'install_plugins', 'activate_plugins', 'edit_plugins', 'update_plugins', 'delete_plugins',
			'install_themes', 'edit_themes', 'switch_themes', 'delete_themes', 'update_themes', 'edit_theme_options',
			'unfiltered_html', 'unfiltered_upload', 'update_core', 'import', 'edit_files', 'manage_network',
		);
	}

	/**
	 * Roles that hold at least one dangerous capability.
	 *
	 * @return string[]
	 */
	public static function privileged_roles() {
		$out   = array();
		$roles = wp_roles();
		$caps  = self::dangerous_caps();
		foreach ( $roles->roles as $name => $role ) {
			foreach ( $caps as $cap ) {
				if ( ! empty( $role['capabilities'][ $cap ] ) ) {
					$out[] = $name;
					break;
				}
			}
		}
		return $out;
	}

	/**
	 * Whether a role slug is privileged.
	 *
	 * @param string $role Role.
	 * @return bool
	 */
	public static function is_privileged_role( $role ) {
		return in_array( $role, self::privileged_roles(), true );
	}

	/**
	 * Whether a stored capabilities array (role => true, cap => true) grants
	 * dangerous rights.
	 *
	 * @param array $caps Raw capabilities meta.
	 * @return bool
	 */
	public static function caps_are_privileged( $caps ) {
		if ( ! is_array( $caps ) ) {
			return false;
		}
		$roles     = self::privileged_roles();
		$dangerous = self::dangerous_caps();
		foreach ( $caps as $key => $granted ) {
			if ( ! $granted ) {
				continue;
			}
			if ( in_array( $key, $roles, true ) || in_array( $key, $dangerous, true ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether a user (ID or object) has privileged capabilities.
	 *
	 * @param int|WP_User $user User.
	 * @return bool
	 */
	public static function is_privileged_user( $user ) {
		global $wpdb;
		$id = $user instanceof WP_User ? $user->ID : (int) $user;
		if ( ! $id ) {
			return false;
		}
		if ( is_multisite() && is_super_admin( $id ) ) {
			return true;
		}
		// Read the raw meta so filters (e.g. malware hiding caps) cannot mask it.
		$raw = $wpdb->get_var( $wpdb->prepare( "SELECT meta_value FROM {$wpdb->usermeta} WHERE user_id = %d AND meta_key = %s", $id, $wpdb->get_blog_prefix() . 'capabilities' ) );
		return self::caps_are_privileged( self::unserialize_safe( $raw ) );
	}

	/**
	 * Unserialises a stored value without instantiating objects (database
	 * content may have been written by an attacker).
	 *
	 * @param mixed $raw Raw value.
	 * @return mixed
	 */
	public static function unserialize_safe( $raw ) {
		if ( ! is_string( $raw ) || ! is_serialized( $raw ) ) {
			return $raw;
		}
		$value = @unserialize( trim( $raw ), array( 'allowed_classes' => false ) ); // phpcs:ignore
		return false === $value && 'b:0;' !== trim( $raw ) ? null : $value;
	}

	/**
	 * True when the current actor may legitimately create/promote privileged
	 * accounts: WP-CLI, WPAV itself, or an approved administrator working in
	 * wp-admin (not XML-RPC, not an application password, not cron).
	 *
	 * @return bool
	 */
	public static function is_trusted_actor() {
		$trusted = false;
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			$trusted = true;
		} elseif ( WPAV_User_Guard::$internal ) {
			$trusted = true;
		} elseif ( wp_doing_cron() || ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || WPAV_User_Guard::$app_password_uuid ) {
			$trusted = false;
		} else {
			$uid = get_current_user_id();
			if ( $uid && WPAV_User_Guard::is_approved( $uid ) && ( user_can( $uid, 'create_users' ) || user_can( $uid, 'promote_users' ) || user_can( $uid, 'manage_options' ) ) ) {
				$trusted = ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || is_admin() || wp_doing_ajax();
			}
		}
		/**
		 * Filters whether the current request may create or promote privileged users.
		 *
		 * @param bool $trusted Whether trusted.
		 */
		return (bool) apply_filters( 'wpav_is_trusted_actor', $trusted );
	}

	/* ------------------------------------------------------------------
	 * Crypto (API key at rest)
	 * ------------------------------------------------------------------ */

	/**
	 * Key derived from the site's secret keys.
	 *
	 * @return string Binary key.
	 */
	public static function crypto_key() {
		return hash( 'sha256', 'wpav|' . wp_salt( 'secure_auth' ), true );
	}

	/**
	 * Encrypts a secret for storage in the database.
	 *
	 * @param string      $plain Plain text.
	 * @param string|null $key   Binary key (defaults to the site key).
	 * @return string
	 */
	public static function encrypt( $plain, $key = null ) {
		if ( '' === (string) $plain ) {
			return '';
		}
		$key = $key ? $key : self::crypto_key();
		if ( function_exists( 'openssl_encrypt' ) ) {
			$iv     = random_bytes( 16 );
			$cipher = openssl_encrypt( $plain, 'aes-256-cbc', $key, OPENSSL_RAW_DATA, $iv );
			if ( false !== $cipher ) {
				$mac = hash_hmac( 'sha256', $iv . $cipher, $key, true );
				return 'v1:' . base64_encode( $iv . $mac . $cipher );
			}
		}
		return 'v0:' . base64_encode( $plain );
	}

	/**
	 * Decrypts a stored secret. Returns '' if it cannot be read (e.g. after the
	 * site keys were changed).
	 *
	 * @param string      $stored Stored value.
	 * @param string|null $key    Binary key.
	 * @return string
	 */
	public static function decrypt( $stored, $key = null ) {
		$stored = (string) $stored;
		if ( 0 === strpos( $stored, 'v0:' ) ) {
			return (string) base64_decode( substr( $stored, 3 ) );
		}
		if ( 0 !== strpos( $stored, 'v1:' ) || ! function_exists( 'openssl_decrypt' ) ) {
			return '';
		}
		$raw = base64_decode( substr( $stored, 3 ), true );
		if ( false === $raw || strlen( $raw ) < 49 ) {
			return '';
		}
		$key    = $key ? $key : self::crypto_key();
		$iv     = substr( $raw, 0, 16 );
		$mac    = substr( $raw, 16, 32 );
		$cipher = substr( $raw, 48 );
		if ( ! hash_equals( hash_hmac( 'sha256', $iv . $cipher, $key, true ), $mac ) ) {
			return '';
		}
		$plain = openssl_decrypt( $cipher, 'aes-256-cbc', $key, OPENSSL_RAW_DATA, $iv );
		return false === $plain ? '' : $plain;
	}

	/* ------------------------------------------------------------------
	 * Severities and formatting
	 * ------------------------------------------------------------------ */

	/**
	 * Numeric rank of a severity (info=0 .. critical=4).
	 *
	 * @param string $severity Severity.
	 * @return int
	 */
	public static function severity_rank( $severity ) {
		$rank = array_search( $severity, self::SEVERITIES, true );
		return false === $rank ? 0 : (int) $rank;
	}

	/**
	 * The higher of two severities.
	 *
	 * @param string $a Severity.
	 * @param string $b Severity.
	 * @return string
	 */
	public static function max_severity( $a, $b ) {
		return self::severity_rank( $a ) >= self::severity_rank( $b ) ? $a : $b;
	}

	/**
	 * Severity for a 0-100 risk score, never below $min.
	 *
	 * @param int    $score Score.
	 * @param string $min   Minimum severity.
	 * @return string
	 */
	public static function severity_from_score( $score, $min = 'low' ) {
		if ( $score >= 85 ) {
			$sev = 'critical';
		} elseif ( $score >= 60 ) {
			$sev = 'high';
		} elseif ( $score >= 35 ) {
			$sev = 'medium';
		} elseif ( $score >= 10 ) {
			$sev = 'low';
		} else {
			$sev = 'info';
		}
		return self::max_severity( $sev, $min );
	}

	/**
	 * Human readable bytes.
	 *
	 * @param int $bytes Bytes.
	 * @return string
	 */
	public static function bytes( $bytes ) {
		return size_format( (int) $bytes, (int) $bytes >= 1048576 ? 1 : 0 );
	}

	/**
	 * Formats a UTC MySQL datetime in the site timezone.
	 *
	 * @param string $gmt UTC datetime.
	 * @return string
	 */
	public static function local_time( $gmt ) {
		if ( ! $gmt || 0 === strpos( $gmt, '0000' ) ) {
			return '—';
		}
		return get_date_from_gmt( $gmt, get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) );
	}

	/**
	 * Formats a Unix timestamp in the site timezone.
	 *
	 * @param int $ts Timestamp.
	 * @return string
	 */
	public static function local_ts( $ts ) {
		if ( ! $ts ) {
			return '—';
		}
		return wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $ts );
	}

	/**
	 * JSON encode for storage.
	 *
	 * @param mixed $data Data.
	 * @return string
	 */
	public static function json( $data ) {
		$json = wp_json_encode( $data, JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR );
		return false === $json ? '{}' : $json;
	}

	/**
	 * Decodes stored JSON into an array.
	 *
	 * @param string|null $json JSON.
	 * @return array
	 */
	public static function unjson( $json ) {
		if ( ! $json ) {
			return array();
		}
		$data = json_decode( $json, true );
		return is_array( $data ) ? $data : array();
	}

	/**
	 * Converts any string to valid UTF-8 (file contents can be binary/latin-1).
	 *
	 * @param string $text Text.
	 * @return string
	 */
	public static function utf8( $text ) {
		$text = (string) $text;
		if ( function_exists( 'mb_check_encoding' ) && mb_check_encoding( $text, 'UTF-8' ) ) {
			return $text;
		}
		if ( function_exists( 'mb_convert_encoding' ) ) {
			return mb_convert_encoding( $text, 'UTF-8', 'ISO-8859-1' );
		}
		return wp_check_invalid_utf8( $text, true );
	}

	/**
	 * Admin page URL.
	 *
	 * @param string $page Sub page slug (without wpav- prefix) or '' for dashboard.
	 * @param array  $args Extra query args.
	 * @return string
	 */
	public static function admin_url( $page = '', array $args = array() ) {
		$slug = $page ? 'wpav-' . $page : 'wpav';
		return add_query_arg( array_merge( array( 'page' => $slug ), $args ), admin_url( 'admin.php' ) );
	}
}

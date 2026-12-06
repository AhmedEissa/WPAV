<?php
/**
 * Login protection: lockouts after repeated failures (also through XML-RPC
 * and application passwords), generic error messages, alerts for
 * administrator sign-ins from new places, strong passwords for privileged
 * accounts.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Login guard.
 */
class WPAV_Login_Guard {

	const KNOWN_IPS = 'wpav_known_ips';

	/**
	 * Registers hooks.
	 */
	public static function init() {
		if ( WPAV_Settings::get( 'login_protection' ) ) {
			add_filter( 'authenticate', array( __CLASS__, 'check_lockout' ), 1, 1 );
			add_filter( 'authenticate', array( __CLASS__, 'enforce_lockout' ), 100, 1 );
			add_action( 'wp_login_failed', array( __CLASS__, 'on_failed' ), 10, 1 );
			add_action( 'wp_login', array( __CLASS__, 'on_success' ), 10, 2 );
		}
		if ( WPAV_Settings::get( 'harden_login_errors' ) ) {
			add_filter( 'wp_login_errors', array( __CLASS__, 'generic_errors' ), 10, 1 );
		}
		if ( WPAV_Settings::get( 'alert_admin_login' ) ) {
			add_action( 'wp_login', array( __CLASS__, 'admin_login_alert' ), 20, 2 );
		}
		if ( WPAV_Settings::get( 'harden_strong_passwords' ) ) {
			add_action( 'user_profile_update_errors', array( __CLASS__, 'check_profile_password' ), 10, 3 );
			add_action( 'validate_password_reset', array( __CLASS__, 'check_reset_password' ), 10, 2 );
		}
	}

	/* ------------------------------------------------------------------
	 * Lockouts
	 * ------------------------------------------------------------------ */

	/**
	 * Transient key for an IP.
	 *
	 * @param string $kind fail|lock|count.
	 * @param string $ip   IP.
	 * @return string
	 */
	private static function key( $kind, $ip ) {
		return 'wpav_l' . $kind . '_' . md5( $ip );
	}

	/**
	 * Whether the IP is on the allow list.
	 *
	 * @param string $ip IP.
	 * @return bool
	 */
	public static function is_allowed( $ip ) {
		foreach ( preg_split( '/[\r\n]+/', (string) WPAV_Settings::get( 'login_allowlist' ) ) as $entry ) {
			$entry = trim( $entry );
			if ( '' !== $entry && self::ip_matches( $ip, $entry ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * IP equals an address or lies in a CIDR range (IPv4 or IPv6).
	 *
	 * @param string $ip    IP.
	 * @param string $range Address or CIDR.
	 * @return bool
	 */
	public static function ip_matches( $ip, $range ) {
		if ( false === strpos( $range, '/' ) ) {
			return $ip === $range;
		}
		list( $subnet, $bits ) = explode( '/', $range, 2 );
		$ip_bin                = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$net_bin               = @inet_pton( $subnet ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $ip_bin || false === $net_bin || strlen( $ip_bin ) !== strlen( $net_bin ) ) {
			return false;
		}
		$bits  = max( 0, min( strlen( $ip_bin ) * 8, (int) $bits ) );
		$bytes = intdiv( $bits, 8 );
		if ( substr( $ip_bin, 0, $bytes ) !== substr( $net_bin, 0, $bytes ) ) {
			return false;
		}
		$rest = $bits % 8;
		if ( ! $rest ) {
			return true;
		}
		$mask = chr( ( 0xff << ( 8 - $rest ) ) & 0xff );
		return ( $ip_bin[ $bytes ] & $mask ) === ( $net_bin[ $bytes ] & $mask );
	}

	/**
	 * Seconds left of a lockout (0 when not locked).
	 *
	 * @param string $ip IP.
	 * @return int
	 */
	public static function locked_for( $ip ) {
		$until = (int) get_transient( self::key( 'lock', $ip ) );
		return $until > time() ? $until - time() : 0;
	}

	/**
	 * Before the password check: a locked IP does not get to try passwords
	 * at all (also saves server load during brute-force attacks).
	 *
	 * @param WP_User|WP_Error|null $user User.
	 * @return WP_User|WP_Error|null
	 */
	public static function check_lockout( $user ) {
		$ip = WPAV_Utils::client_ip();
		if ( self::is_allowed( $ip ) || ! self::locked_for( $ip ) ) {
			return $user;
		}
		remove_filter( 'authenticate', 'wp_authenticate_username_password', 20 );
		remove_filter( 'authenticate', 'wp_authenticate_email_password', 20 );
		remove_filter( 'authenticate', 'wp_authenticate_application_password', 20 );
		return self::lockout_error( $ip );
	}

	/**
	 * After all checks: a locked IP never gets a user back.
	 *
	 * @param WP_User|WP_Error|null $user User.
	 * @return WP_User|WP_Error|null
	 */
	public static function enforce_lockout( $user ) {
		$ip = WPAV_Utils::client_ip();
		if ( $user instanceof WP_User && ! self::is_allowed( $ip ) && self::locked_for( $ip ) ) {
			return self::lockout_error( $ip );
		}
		return $user;
	}

	/**
	 * The lockout message.
	 *
	 * @param string $ip IP.
	 * @return WP_Error
	 */
	private static function lockout_error( $ip ) {
		$minutes = max( 1, (int) ceil( self::locked_for( $ip ) / 60 ) );
		/* translators: %d: minutes */
		return new WP_Error( 'wpav_locked_out', sprintf( _n( '<strong>Error:</strong> Too many failed login attempts. Please try again in %d minute.', '<strong>Error:</strong> Too many failed login attempts. Please try again in %d minutes.', $minutes, 'wpav' ), $minutes ) );
	}

	/**
	 * Counts a failure; locks the IP when the limit is reached.
	 *
	 * @param string $username Username tried.
	 */
	public static function on_failed( $username ) {
		$ip = WPAV_Utils::client_ip();
		if ( self::is_allowed( $ip ) || self::locked_for( $ip ) ) {
			return;
		}
		$window = max( 1, (int) WPAV_Settings::get( 'login_window_min' ) ) * MINUTE_IN_SECONDS;
		$data   = get_transient( self::key( 'fail', $ip ) );
		$data   = is_array( $data ) ? $data : array(
			'count' => 0,
			'first' => time(),
			'names' => array(),
		);
		$data['count']++;
		$name = substr( sanitize_user( (string) $username ), 0, 60 );
		if ( $name && ! in_array( $name, $data['names'], true ) && count( $data['names'] ) < 10 ) {
			$data['names'][] = $name;
		}
		set_transient( self::key( 'fail', $ip ), $data, $window );

		if ( $data['count'] < max( 2, (int) WPAV_Settings::get( 'login_max_attempts' ) ) ) {
			return;
		}
		// Lock. Repeat offenders (3 lockouts within a day) are locked for 24 hours.
		$lockouts = (int) get_transient( self::key( 'count', $ip ) ) + 1;
		set_transient( self::key( 'count', $ip ), $lockouts, DAY_IN_SECONDS );
		$seconds = $lockouts >= 3 ? DAY_IN_SECONDS : max( 1, (int) WPAV_Settings::get( 'login_lockout_min' ) ) * MINUTE_IN_SECONDS;
		set_transient( self::key( 'lock', $ip ), time() + $seconds, $seconds );
		delete_transient( self::key( 'fail', $ip ) );

		$existing = array();
		foreach ( $data['names'] as $tried ) {
			if ( username_exists( $tried ) || ( is_email( $tried ) && email_exists( $tried ) ) ) {
				$existing[] = $tried;
			}
		}
		/* translators: 1: IP, 2: attempts, 3: minutes */
		$message = sprintf( __( 'IP %1$s was locked out after %2$d failed logins (for %3$d minutes).', 'wpav' ), $ip, $data['count'], (int) round( $seconds / 60 ) );
		WPAV_Logger::log(
			'login_lockout',
			$message,
			$existing ? 'medium' : 'low',
			array(
				'ip'        => $ip,
				'usernames' => $data['names'],
				'existing'  => $existing,
				'context'   => WPAV_Utils::context_label(),
				'until'     => time() + $seconds,
			)
		);
		if ( WPAV_Settings::get( 'alert_lockouts' ) ) {
			WPAV_Notifier::alert(
				'lockouts',
				__( 'Login lockout', 'wpav' ),
				$message,
				array(
					__( 'Usernames tried', 'wpav' )         => implode( ', ', $data['names'] ),
					__( 'Real accounts targeted', 'wpav' ) => $existing ? implode( ', ', $existing ) : __( 'none', 'wpav' ),
				),
				array(
					'severity' => 'low',
					'throttle' => 'lockout-' . md5( $ip ),
					'ttl'      => HOUR_IN_SECONDS,
				)
			);
		}
	}

	/**
	 * A successful login resets the counter for the IP.
	 *
	 * @param string  $login Login.
	 * @param WP_User $user  User.
	 */
	public static function on_success( $login, $user = null ) {
		delete_transient( self::key( 'fail', WPAV_Utils::client_ip() ) );
	}

	/**
	 * Removes a lockout (from the admin screen).
	 *
	 * @param string $ip IP.
	 */
	public static function unlock( $ip ) {
		delete_transient( self::key( 'lock', $ip ) );
		delete_transient( self::key( 'fail', $ip ) );
		delete_transient( self::key( 'count', $ip ) );
		WPAV_Logger::log( 'login_unlock', sprintf( /* translators: %s: IP */ __( 'Lockout of %s removed.', 'wpav' ), $ip ), 'info' );
	}

	/**
	 * Lockouts that are still active (from the log).
	 *
	 * @return array[] { ip, until, usernames }
	 */
	public static function active_lockouts() {
		$rows = WPAV_Logger::query(
			array(
				'event'    => 'login_lockout',
				'per_page' => 100,
			)
		);
		$out  = array();
		foreach ( $rows['items'] as $row ) {
			$ctx = WPAV_Utils::unjson( $row['context'] );
			$ip  = isset( $ctx['ip'] ) ? $ctx['ip'] : '';
			if ( ! $ip || isset( $out[ $ip ] ) ) {
				continue;
			}
			$left = self::locked_for( $ip );
			if ( $left ) {
				$out[ $ip ] = array(
					'ip'        => $ip,
					'until'     => time() + $left,
					'usernames' => isset( $ctx['usernames'] ) ? (array) $ctx['usernames'] : array(),
				);
			}
		}
		return array_values( $out );
	}

	/* ------------------------------------------------------------------
	 * Messages, alerts, passwords
	 * ------------------------------------------------------------------ */

	/**
	 * One message for wrong username and wrong password, so the login form
	 * does not reveal which usernames exist.
	 *
	 * @param WP_Error $errors Errors.
	 * @return WP_Error
	 */
	public static function generic_errors( $errors ) {
		if ( ! $errors instanceof WP_Error ) {
			return $errors;
		}
		$codes = array( 'invalid_username', 'incorrect_password', 'invalid_email' );
		if ( ! array_intersect( $errors->get_error_codes(), $codes ) ) {
			return $errors;
		}
		foreach ( $codes as $code ) {
			$errors->remove( $code );
		}
		$errors->add( 'wpav_invalid_login', __( '<strong>Error:</strong> The username or password is incorrect.', 'wpav' ) );
		return $errors;
	}

	/**
	 * Alerts when an administrator signs in from an IP address not seen before.
	 *
	 * @param string  $login Login.
	 * @param WP_User $user  User.
	 */
	public static function admin_login_alert( $login, $user = null ) {
		if ( ! $user instanceof WP_User || ! WPAV_Utils::is_privileged_user( $user->ID ) ) {
			return;
		}
		$ip    = WPAV_Utils::client_ip();
		$known = get_user_meta( $user->ID, self::KNOWN_IPS, true );
		$known = is_array( $known ) ? $known : array();
		$first = ! $known;
		$new   = ! isset( $known[ $ip ] );
		$known[ $ip ] = time();
		arsort( $known );
		update_user_meta( $user->ID, self::KNOWN_IPS, array_slice( $known, 0, 10, true ) );
		if ( $first || ! $new ) {
			return; // The first sign-in after activation only teaches WPAV the usual address.
		}
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 200 ) : '';
		WPAV_Logger::log( 'admin_login_new_ip', sprintf( /* translators: 1: login, 2: IP */ __( 'Administrator "%1$s" signed in from a new IP address (%2$s).', 'wpav' ), $user->user_login, $ip ), 'medium', array( 'ip' => $ip ) );
		WPAV_Notifier::alert(
			'admin_login',
			__( 'Administrator sign-in from a new location', 'wpav' ),
			/* translators: %s: login */
			sprintf( __( 'The administrator account "%s" just signed in from an IP address it has not used before. If this was not you, change the password now and sign out all sessions (WPAV → Tools).', 'wpav' ), $user->user_login ),
			array(
				__( 'IP address', 'wpav' ) => $ip,
				__( 'Browser', 'wpav' )    => $ua,
				__( 'Time', 'wpav' )       => WPAV_Utils::local_ts( time() ),
			),
			array(
				'severity' => 'medium',
				'throttle' => 'newip-' . $user->ID . '-' . md5( $ip ),
				'ttl'      => DAY_IN_SECONDS,
			)
		);
	}

	/**
	 * Password strength rule for privileged accounts.
	 *
	 * @param string $password Password.
	 * @param string $login    Login.
	 * @return string Error message or ''.
	 */
	public static function weak_password_reason( $password, $login = '' ) {
		$password = (string) $password;
		$classes  = 0;
		foreach ( array( '/[a-z]/', '/[A-Z]/', '/[0-9]/', '/[^A-Za-z0-9]/' ) as $re ) {
			$classes += preg_match( $re, $password ) ? 1 : 0;
		}
		$common = array( 'password', 'passw0rd', 'qwerty', '123456', 'letmein', 'welcome', 'admin', 'wordpress', 'iloveyou', 'monkey', 'dragon', 'abc123' );
		$lower  = strtolower( $password );
		foreach ( $common as $word ) {
			if ( false !== strpos( $lower, $word ) && strlen( $password ) < 20 ) {
				return __( 'Administrator passwords must not contain common words such as "password", "admin" or "123456".', 'wpav' );
			}
		}
		if ( $login && strlen( $login ) >= 3 && false !== strpos( $lower, strtolower( $login ) ) ) {
			return __( 'Administrator passwords must not contain the username.', 'wpav' );
		}
		if ( strlen( $password ) < 12 || $classes < 3 ) {
			return __( 'Administrator passwords must be at least 12 characters long and mix at least three of: lowercase letters, capital letters, numbers and symbols.', 'wpav' );
		}
		return '';
	}

	/**
	 * Profile screen: strong passwords for privileged accounts.
	 *
	 * @param WP_Error $errors Errors.
	 * @param bool     $update Updating an existing user.
	 * @param object   $user   User data (user_pass holds the new plain password).
	 */
	public static function check_profile_password( $errors, $update, $user ) {
		if ( empty( $user->user_pass ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Core verified the nonce.
		$role       = isset( $_POST['role'] ) ? sanitize_key( wp_unslash( $_POST['role'] ) ) : '';
		$privileged = ( ! empty( $user->ID ) && WPAV_Utils::is_privileged_user( $user->ID ) ) || ( $role && WPAV_Utils::is_privileged_role( $role ) );
		if ( ! $privileged ) {
			return;
		}
		$reason = self::weak_password_reason( $user->user_pass, isset( $user->user_login ) ? $user->user_login : '' );
		if ( $reason ) {
			$errors->add( 'pass', '<strong>' . __( 'Error:', 'wpav' ) . '</strong> ' . $reason, array( 'form-field' => 'pass1' ) );
		}
	}

	/**
	 * Password reset form: same rule.
	 *
	 * @param WP_Error         $errors Errors.
	 * @param WP_User|WP_Error $user   User.
	 */
	public static function check_reset_password( $errors, $user ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Core checks the reset key.
		$pass = isset( $_POST['pass1'] ) ? (string) wp_unslash( $_POST['pass1'] ) : '';
		if ( '' === $pass || ! $user instanceof WP_User || ! WPAV_Utils::is_privileged_user( $user->ID ) ) {
			return;
		}
		$reason = self::weak_password_reason( $pass, $user->user_login );
		if ( $reason ) {
			$errors->add( 'password_reset_mismatch', '<strong>' . __( 'Error:', 'wpav' ) . '</strong> ' . $reason );
		}
	}
}

<?php
/**
 * Settings guard: attackers who get code running often flip a few WordPress
 * settings so they can come back (open registration with "administrator" as
 * the default role, a role given administrator capabilities, a new site
 * address or admin e-mail). Untrusted changes of those settings are blocked;
 * the hourly check finds and repairs changes made straight in the database.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Option guard.
 */
class WPAV_Option_Guard {

	const BASELINE = 'wpav_option_baseline';

	/**
	 * Changes WPAV itself is about to make (option => true), used once.
	 *
	 * @var array
	 */
	private static $allowed = array();

	/**
	 * Blocked changes already reported in this request.
	 *
	 * @var array
	 */
	private static $reported = array();

	/**
	 * Request cache of tampered roles.
	 *
	 * @var string[]|null
	 */
	private static $tampered = null;

	/**
	 * Registers hooks.
	 */
	public static function init() {
		foreach ( array_merge( self::wpav_options(), self::core_options() ) as $option ) {
			add_filter( 'pre_update_option_' . $option, array( __CLASS__, 'filter_update' ), 1, 3 );
		}
		add_action( 'update_option_active_plugins', array( __CLASS__, 'on_plugins_changed' ), 10, 2 );
		add_action( 'switch_theme', array( __CLASS__, 'on_theme_switched' ), 10, 1 );
	}

	/**
	 * Lets WPAV change one of its protected options once.
	 *
	 * @param string $option Option name.
	 */
	public static function allow_internal_change( $option ) {
		self::$allowed[ (string) $option ] = true;
	}

	/**
	 * WPAV's own options (always protected).
	 *
	 * @return string[]
	 */
	private static function wpav_options() {
		return array( WPAV_Settings::OPTION, WPAV_User_Guard::OPTION, WPAV_User_Guard::REVIEW_OPTION, 'wpav_ai_key', self::BASELINE, 'wpav_qkey', 'wpav_bg_token' );
	}

	/**
	 * WordPress options protected when the setting is on.
	 *
	 * @return string[]
	 */
	private static function core_options() {
		return array( 'default_role', 'users_can_register', 'siteurl', 'home', 'admin_email', self::roles_option() );
	}

	/**
	 * Name of the roles option (wp_user_roles with the site's table prefix).
	 *
	 * @return string
	 */
	private static function roles_option() {
		global $wpdb;
		return $wpdb->get_blog_prefix() . 'user_roles';
	}

	/**
	 * Whether the current request may change protected settings.
	 *
	 * @return bool
	 */
	private static function trusted() {
		if ( WPAV_Utils::is_trusted_actor() ) {
			return true;
		}
		// While the list of approved administrators waits for confirmation,
		// administrators keep working normally in wp-admin.
		return 'ok' !== WPAV_User_Guard::list_status() && is_admin() && ! wp_doing_cron() && current_user_can( 'manage_options' );
	}

	/**
	 * Blocks untrusted harmful changes.
	 *
	 * @param mixed  $value     New value.
	 * @param mixed  $old_value Old value.
	 * @param string $option    Option.
	 * @return mixed Value to store (the old one when blocked).
	 */
	public static function filter_update( $value, $old_value, $option ) {
		if ( isset( self::$allowed[ $option ] ) ) {
			unset( self::$allowed[ $option ] );
			return $value;
		}
		if ( $value === $old_value ) {
			return $value;
		}
		$is_wpav = in_array( $option, self::wpav_options(), true );
		if ( ! $is_wpav && ! WPAV_Settings::get( 'harden_option_guard' ) ) {
			return $value;
		}
		if ( self::trusted() ) {
			if ( ! $is_wpav ) {
				self::update_baseline( $option, $value );
			}
			return $value;
		}
		$reason = $is_wpav ? __( 'WPAV security settings can only be changed by an approved administrator.', 'wpav' ) : self::harm( $option, $value, $old_value );
		if ( '' === $reason ) {
			return $value;
		}
		self::report_blocked( $option, $reason, $value, $old_value );
		return $old_value;
	}

	/**
	 * Why a change is harmful ('' when it is not).
	 *
	 * @param string $option Option.
	 * @param mixed  $value  New value.
	 * @param mixed  $old    Old value.
	 * @return string
	 */
	private static function harm( $option, $value, $old ) {
		switch ( $option ) {
			case 'default_role':
				/* translators: %s: role */
				return WPAV_Utils::is_privileged_role( (string) $value ) ? sprintf( __( 'New accounts would get the "%s" role.', 'wpav' ), $value ) : '';
			case 'users_can_register':
				return (int) $value && ! (int) $old ? __( 'Anyone would be able to register an account.', 'wpav' ) : '';
			case 'siteurl':
			case 'home':
				/* translators: %s: URL */
				return untrailingslashit( (string) $value ) !== untrailingslashit( (string) $old ) ? sprintf( __( 'The site address would change to %s.', 'wpav' ), esc_url_raw( (string) $value ) ) : '';
			case 'admin_email':
				/* translators: %s: e-mail */
				return strtolower( (string) $value ) !== strtolower( (string) $old ) ? sprintf( __( 'The administration e-mail would change to %s.', 'wpav' ), sanitize_text_field( (string) $value ) ) : '';
		}
		if ( self::roles_option() === $option ) {
			$gained = self::roles_gaining_privileges( is_array( $old ) ? $old : array(), is_array( $value ) ? $value : array() );
			/* translators: %s: role names */
			return $gained ? sprintf( __( 'The role(s) %s would get administrator-level capabilities.', 'wpav' ), implode( ', ', $gained ) ) : '';
		}
		return '';
	}

	/**
	 * Existing roles without dangerous capabilities that gain some.
	 *
	 * @param array $old Old roles option.
	 * @param array $new New roles option.
	 * @return string[] Role names.
	 */
	private static function roles_gaining_privileges( array $old, array $new ) {
		$out = array();
		foreach ( $new as $name => $role ) {
			if ( ! isset( $old[ $name ] ) ) {
				continue; // New roles grant nothing until assigned (the account guard checks that).
			}
			if ( ! self::role_is_privileged( $old[ $name ] ) && self::role_is_privileged( $role ) ) {
				$out[] = (string) $name;
			}
		}
		return $out;
	}

	/**
	 * Whether a role definition holds a dangerous capability.
	 *
	 * @param mixed $role Role array.
	 * @return bool
	 */
	private static function role_is_privileged( $role ) {
		$caps = is_array( $role ) && isset( $role['capabilities'] ) ? (array) $role['capabilities'] : array();
		foreach ( WPAV_Utils::dangerous_caps() as $cap ) {
			if ( ! empty( $caps[ $cap ] ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Roles that hold administrator-level capabilities now but did not when
	 * WPAV took its baseline (changed without an approved administrator).
	 *
	 * @return string[]
	 */
	public static function tampered_roles() {
		if ( null === self::$tampered ) {
			self::$tampered = array();
			$base           = get_option( self::BASELINE );
			$now            = get_option( self::roles_option() );
			if ( is_array( $base ) && ! empty( $base['roles'] ) && is_array( $now ) ) {
				self::$tampered = self::roles_gaining_privileges( $base['roles'], $now );
			}
		}
		return self::$tampered;
	}

	/**
	 * Logs, records and reports a blocked change; flags the files involved.
	 *
	 * @param string $option Option.
	 * @param string $reason Why it was harmful.
	 * @param mixed  $value  Attempted value.
	 * @param mixed  $old    Current value.
	 */
	private static function report_blocked( $option, $reason, $value, $old ) {
		if ( isset( self::$reported[ $option ] ) ) {
			return;
		}
		self::$reported[ $option ] = true;
		$throttle                  = 'wpav_ob_' . md5( $option );
		if ( get_transient( $throttle ) ) {
			return; // Still blocked, but reported at most once an hour.
		}
		set_transient( $throttle, 1, HOUR_IN_SECONDS );
		$ctx      = WPAV_Utils::request_context();
		$suspects = WPAV_Utils::suspect_files( WPAV_Utils::backtrace_files() );
		/* translators: %s: option name */
		$title = sprintf( __( 'Blocked an unauthorized change of the "%s" setting', 'wpav' ), $option );
		WPAV_Logger::log( 'option_blocked', $title . ': ' . $reason, 'critical', array_merge( $ctx, array( 'suspects' => array_slice( $suspects, 0, 10 ) ) ) );
		$grant = array();
		if ( self::roles_option() === $option && is_array( $value ) && is_array( $old ) ) {
			foreach ( self::roles_gaining_privileges( $old, $value ) as $name ) {
				$grant[ $name ] = array_keys( array_filter( array_diff_key( (array) $value[ $name ]['capabilities'], (array) $old[ $name ]['capabilities'] ) ) );
			}
		}
		WPAV_Scanner::record(
			array(
				'type'      => 'option_tamper',
				'severity'  => 'critical',
				'path'      => '',
				'file_hash' => 'opt-' . md5( $option ),
				'title'     => $title,
				'details'   => array(
					'option'    => $option,
					'reason'    => $reason,
					'attempted' => self::summarize( $option, $value, $old ),
					'request'   => $ctx,
					'stack'     => array_slice( $suspects, 0, 10 ),
					'fix'       => $grant ? 'allow_role' : '',
					'grant'     => $grant,
					'advice'    => __( 'Code running on the site tried to change a security-relevant setting. WPAV kept the current value. The files listed under "Code involved" are the most likely backdoor: let WPAV analyse them, or have them checked.', 'wpav' ),
				),
				'ai'        => false,
			)
		);
		if ( $suspects || ! empty( $ctx['script'] ) ) {
			WPAV_Scanner::flag_suspects( array_merge( $suspects, array( $ctx['script'] ) ), $title );
		}
		WPAV_Notifier::alert(
			'threats',
			__( 'Blocked an unauthorized settings change', 'wpav' ),
			$title . '. ' . $reason,
			array(
				__( 'Request', 'wpav' )       => trim( $ctx['method'] . ' ' . $ctx['uri'] ),
				__( 'From IP', 'wpav' )       => $ctx['ip'],
				__( 'Code involved', 'wpav' ) => $suspects ? implode( ', ', array_slice( $suspects, 0, 5 ) ) : ( $ctx['script'] ? $ctx['script'] : '—' ),
			),
			array(
				'severity' => 'critical',
				'advice'   => array( __( 'Something on the site is running attacker code. Run a full scan now, change the database password at your host and rotate the WordPress security keys (WPAV → Tools).', 'wpav' ) ),
				'button'   => array( __( 'Open WPAV', 'wpav' ), WPAV_Utils::admin_url( 'findings' ) ),
			)
		);
	}

	/**
	 * Short description of an attempted change.
	 *
	 * @param string $option Option.
	 * @param mixed  $value  New value.
	 * @param mixed  $old    Old value.
	 * @return string
	 */
	private static function summarize( $option, $value, $old ) {
		if ( self::roles_option() === $option && is_array( $value ) && is_array( $old ) ) {
			$parts = array();
			foreach ( self::roles_gaining_privileges( $old, $value ) as $name ) {
				$added = array();
				foreach ( WPAV_Utils::dangerous_caps() as $cap ) {
					if ( ! empty( $value[ $name ]['capabilities'][ $cap ] ) && empty( $old[ $name ]['capabilities'][ $cap ] ) ) {
						$added[] = $cap;
					}
				}
				$parts[] = $name . ': +' . implode( ', +', array_slice( $added, 0, 8 ) );
			}
			return implode( '; ', $parts );
		}
		if ( in_array( $option, self::wpav_options(), true ) ) {
			return __( '(WPAV setting)', 'wpav' );
		}
		$show = function ( $v ) {
			return is_scalar( $v ) ? substr( (string) $v, 0, 200 ) : wp_json_encode( $v );
		};
		return $show( $old ) . ' → ' . $show( $value );
	}

	/**
	 * Alerts when untrusted code activates plugins.
	 *
	 * @param mixed $old Old list.
	 * @param mixed $new New list.
	 */
	public static function on_plugins_changed( $old, $new ) {
		if ( self::trusted() || ! is_array( $new ) ) {
			return;
		}
		$added = array_diff( $new, is_array( $old ) ? $old : array() );
		if ( ! $added ) {
			return;
		}
		$ctx      = WPAV_Utils::request_context();
		$suspects = WPAV_Utils::suspect_files( WPAV_Utils::backtrace_files() );
		/* translators: %s: plugin files */
		$title = sprintf( __( 'Plugin activated without an approved administrator: %s', 'wpav' ), implode( ', ', $added ) );
		WPAV_Logger::log( 'plugin_activated_untrusted', $title, 'high', array_merge( $ctx, array( 'suspects' => array_slice( $suspects, 0, 10 ) ) ) );
		WPAV_Notifier::alert(
			'threats',
			__( 'A plugin was activated by an unknown process', 'wpav' ),
			$title . '. ' . __( 'Management services (backups, remote updates) can do this legitimately. If you do not know why it happened, deactivate the plugin and run a scan.', 'wpav' ),
			array(
				__( 'Context', 'wpav' ) => $ctx['context'] . ' · ' . $ctx['ip'],
				__( 'Request', 'wpav' ) => trim( $ctx['method'] . ' ' . $ctx['uri'] ),
			),
			array(
				'severity' => 'high',
				'throttle' => 'plugin-act-' . md5( implode( ',', $added ) ),
				'ttl'      => HOUR_IN_SECONDS,
			)
		);
	}

	/**
	 * Alerts when untrusted code switches the theme.
	 *
	 * @param string $name New theme name.
	 */
	public static function on_theme_switched( $name ) {
		if ( self::trusted() ) {
			return;
		}
		$ctx = WPAV_Utils::request_context();
		WPAV_Logger::log( 'theme_switched_untrusted', sprintf( /* translators: %s: theme */ __( 'Theme switched to "%s" without an approved administrator.', 'wpav' ), $name ), 'high', $ctx );
		WPAV_Notifier::alert(
			'threats',
			__( 'The theme was switched by an unknown process', 'wpav' ),
			/* translators: %s: theme */
			sprintf( __( 'The active theme was switched to "%s" without an approved administrator.', 'wpav' ), $name ),
			array( __( 'Context', 'wpav' ) => $ctx['context'] . ' · ' . $ctx['ip'] ),
			array( 'severity' => 'high' )
		);
	}

	/* ------------------------------------------------------------------
	 * Baseline and the periodic check
	 * ------------------------------------------------------------------ */

	/**
	 * Records the current values (activation).
	 */
	public static function store_baseline() {
		$roles = get_option( self::roles_option() );
		self::save_baseline(
			array(
				'time'               => time(),
				'roles'              => is_array( $roles ) ? $roles : array(),
				'default_role'       => (string) get_option( 'default_role' ),
				'users_can_register' => (int) get_option( 'users_can_register' ),
				'siteurl'            => (string) get_option( 'siteurl' ),
				'home'               => (string) get_option( 'home' ),
				'admin_email'        => (string) get_option( 'admin_email' ),
			)
		);
	}

	/**
	 * Saves the baseline.
	 *
	 * @param array $base Baseline.
	 */
	private static function save_baseline( array $base ) {
		self::allow_internal_change( self::BASELINE );
		update_option( self::BASELINE, $base, false );
		self::$tampered = null;
	}

	/**
	 * Keeps the baseline in step with approved changes.
	 *
	 * @param string $option Option.
	 * @param mixed  $value  New value.
	 */
	private static function update_baseline( $option, $value ) {
		$base = get_option( self::BASELINE );
		if ( ! is_array( $base ) ) {
			return;
		}
		$key          = self::roles_option() === $option ? 'roles' : $option;
		$base[ $key ] = 'roles' === $key ? ( is_array( $value ) ? $value : array() ) : $value;
		self::save_baseline( $base );
	}

	/**
	 * Finds risky settings and changes made outside WordPress (database edits);
	 * repairs the dangerous ones unless WPAV is in monitor-only mode.
	 */
	public static function audit() {
		$base = get_option( self::BASELINE );
		if ( ! is_array( $base ) ) {
			self::store_baseline();
			return;
		}
		$repair = 'monitor' !== WPAV_Settings::get( 'remediation_mode' ) && WPAV_Settings::get( 'harden_option_guard' );

		// 1. Default role with administrator-level rights.
		$role = (string) get_option( 'default_role' );
		if ( WPAV_Utils::is_privileged_role( $role ) ) {
			$fixed = $repair && self::set_default_role_safe();
			self::risk(
				'default_role',
				'critical',
				/* translators: %s: role */
				sprintf( __( 'New accounts get the "%s" role', 'wpav' ), $role ),
				$fixed ? __( 'WPAV changed the default role back to Subscriber.', 'wpav' ) : __( 'Set Settings → General → New User Default Role to Subscriber.', 'wpav' ),
				array(
					'fix'   => 'default_role',
					'value' => $role,
					'fixed' => $fixed,
				),
				$fixed
			);
		}

		// 2. Public registration.
		if ( (int) get_option( 'users_can_register' ) ) {
			$changed = empty( $base['users_can_register'] );
			self::risk(
				'registration',
				$changed ? 'high' : 'low',
				$changed ? __( 'Public registration was switched on after WPAV was activated', 'wpav' ) : __( 'Anyone can register an account', 'wpav' ),
				__( 'If your site does not need visitors to create accounts, untick Settings → General → Membership "Anyone can register". Attackers use open registration to create accounts.', 'wpav' ),
				array( 'fix' => 'registration' ),
				false
			);
		}

		// 3. Roles that gained administrator capabilities.
		foreach ( self::tampered_roles() as $name ) {
			$fixed = $repair && self::restore_role( $name );
			self::risk(
				'role-' . $name,
				'critical',
				/* translators: %s: role */
				sprintf( __( 'The "%s" role was given administrator-level capabilities', 'wpav' ), $name ),
				$fixed ? __( 'WPAV restored the role\'s previous capabilities.', 'wpav' ) : __( 'Every account with this role can now act as an administrator. Restore the role\'s previous capabilities.', 'wpav' ),
				array(
					'fix'   => 'role',
					'role'  => $name,
					'fixed' => $fixed,
				),
				$fixed
			);
		}

		// 4. Site address and admin e-mail changed outside WordPress.
		foreach ( array( 'siteurl', 'home', 'admin_email' ) as $option ) {
			$now = (string) get_option( $option );
			if ( isset( $base[ $option ] ) && '' !== $base[ $option ] && strtolower( untrailingslashit( $now ) ) !== strtolower( untrailingslashit( (string) $base[ $option ] ) ) ) {
				self::risk(
					'changed-' . $option,
					'admin_email' === $option ? 'medium' : 'high',
					/* translators: 1: option, 2: old value, 3: new value */
					sprintf( __( 'The "%1$s" setting changed from %2$s to %3$s outside the dashboard', 'wpav' ), $option, $base[ $option ], $now ),
					__( 'If you or your developer moved the site or changed this on purpose, accept the change. Otherwise change it back in Settings → General.', 'wpav' ),
					array(
						'fix'    => 'accept',
						'option' => $option,
						'old'    => $base[ $option ],
						'new'    => $now,
					),
					false
				);
			}
		}
	}

	/**
	 * Records a risky-setting finding.
	 *
	 * @param string $key      Unique key.
	 * @param string $severity Severity.
	 * @param string $title    Title.
	 * @param string $advice   Advice.
	 * @param array  $details  Details.
	 * @param bool   $fixed    Already repaired.
	 */
	private static function risk( $key, $severity, $title, $advice, array $details, $fixed ) {
		$res = WPAV_Scanner::record(
			array(
				'type'      => 'option_risk',
				'severity'  => $severity,
				'path'      => '',
				'file_hash' => 'risk-' . $key,
				'title'     => $title,
				'details'   => array_merge( $details, array( 'advice' => $advice ) ),
				'ai'        => false,
			)
		);
		if ( ! $res ) {
			return;
		}
		if ( $fixed ) {
			WPAV_Findings::update(
				$res['id'],
				array(
					'status'       => 'resolved',
					'action_taken' => 'auto_fixed',
				)
			);
			WPAV_Logger::log( 'option_fixed', $title . '. ' . $advice, 'high' );
		}
		if ( in_array( $severity, array( 'critical', 'high' ), true ) && ( $fixed || 'new' === $res['state'] ) ) {
			WPAV_Notifier::alert(
				'threats',
				$fixed ? __( 'A dangerous setting was repaired', 'wpav' ) : __( 'A dangerous setting was found', 'wpav' ),
				$title . '. ' . $advice,
				array(),
				array(
					'severity' => $severity,
					'button'   => array( __( 'Open WPAV', 'wpav' ), WPAV_Utils::admin_url( 'findings' ) ),
					'throttle' => 'risk-' . $key,
					'ttl'      => 6 * HOUR_IN_SECONDS,
				)
			);
		}
	}

	/**
	 * Sets the default role to Subscriber (or the first harmless role).
	 *
	 * @return bool
	 */
	private static function set_default_role_safe() {
		$target = get_role( 'subscriber' ) ? 'subscriber' : '';
		if ( ! $target ) {
			foreach ( array_keys( wp_roles()->roles ) as $name ) {
				if ( ! WPAV_Utils::is_privileged_role( $name ) ) {
					$target = $name;
					break;
				}
			}
		}
		if ( ! $target ) {
			return false;
		}
		update_option( 'default_role', $target );
		return get_option( 'default_role' ) === $target;
	}

	/**
	 * Restores a role's capabilities from the baseline.
	 *
	 * @param string $name Role.
	 * @return bool
	 */
	private static function restore_role( $name ) {
		$base = get_option( self::BASELINE );
		if ( ! is_array( $base ) || ! isset( $base['roles'][ $name ] ) ) {
			return false;
		}
		$roles = get_option( self::roles_option() );
		if ( ! is_array( $roles ) || ! isset( $roles[ $name ] ) ) {
			return false;
		}
		$roles[ $name ]['capabilities'] = $base['roles'][ $name ]['capabilities'];
		self::allow_internal_change( self::roles_option() );
		update_option( self::roles_option(), $roles );
		self::$tampered = null;
		wp_roles()->for_site(); // Reload the roles in this request.
		return ! in_array( $name, self::tampered_roles(), true );
	}

	/**
	 * Action on a settings finding.
	 *
	 * @param array $f Finding.
	 * @return array|WP_Error { message }
	 */
	public static function fix_finding( array $f ) {
		if ( ! current_user_can( 'manage_options' ) ) {
			return new WP_Error( 'wpav_forbidden', __( 'You are not allowed to change settings.', 'wpav' ) );
		}
		$d = WPAV_Utils::unjson( $f['details'] );
		$fix = isset( $d['fix'] ) ? $d['fix'] : '';
		switch ( $fix ) {
			case 'default_role':
				$ok  = self::set_default_role_safe();
				$msg = __( 'New accounts now get the Subscriber role.', 'wpav' );
				break;
			case 'registration':
				update_option( 'users_can_register', 0 );
				$ok  = ! (int) get_option( 'users_can_register' );
				$msg = __( 'Public registration was switched off.', 'wpav' );
				break;
			case 'role':
				$ok  = self::restore_role( (string) $d['role'] );
				$msg = __( 'The role\'s previous capabilities were restored.', 'wpav' );
				break;
			case 'allow_role':
				// The owner confirms that a plugin may give these capabilities to the role.
				$roles = get_option( self::roles_option() );
				$ok    = is_array( $roles );
				foreach ( isset( $d['grant'] ) ? (array) $d['grant'] : array() as $name => $caps ) {
					if ( $ok && isset( $roles[ $name ] ) ) {
						foreach ( (array) $caps as $cap ) {
							$roles[ $name ]['capabilities'][ sanitize_key( $cap ) ] = true;
						}
					}
				}
				if ( $ok ) {
					self::allow_internal_change( self::roles_option() );
					update_option( self::roles_option(), $roles );
					self::update_baseline( self::roles_option(), $roles );
					wp_roles()->for_site();
				}
				$msg = __( 'The change was allowed.', 'wpav' );
				break;
			case 'accept':
				$option = (string) $d['option'];
				$base   = get_option( self::BASELINE );
				if ( is_array( $base ) && in_array( $option, array( 'siteurl', 'home', 'admin_email' ), true ) ) {
					$base[ $option ] = (string) get_option( $option );
					self::save_baseline( $base );
				}
				$ok  = true;
				$msg = __( 'The change was accepted.', 'wpav' );
				break;
			default:
				return new WP_Error( 'wpav_action', __( 'This finding cannot be fixed automatically.', 'wpav' ) );
		}
		if ( ! $ok ) {
			return new WP_Error( 'wpav_fix_failed', __( 'The setting could not be changed.', 'wpav' ) );
		}
		WPAV_Findings::update(
			(int) $f['id'],
			array(
				'status'       => 'resolved',
				'action_taken' => 'fixed',
			)
		);
		WPAV_Logger::log( 'option_fixed', $f['title'] . ' — ' . $msg, 'medium' );
		return array( 'message' => $msg );
	}
}

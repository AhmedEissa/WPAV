<?php
/**
 * Account guard: only approved accounts may hold administrator-level rights.
 *
 * Accounts with dangerous capabilities (administrators, editors with
 * unfiltered HTML, shop managers, ...) must be on a signed list of approved
 * accounts. Accounts created or promoted by an approved administrator in
 * wp-admin, or by WP-CLI, are approved automatically. Anything else - code
 * planted by an attacker, REST or XML-RPC requests, rows inserted straight
 * into the database - is stopped, and the account is deleted, locked or
 * reported, depending on the "user_action" setting.
 *
 * Safety rules: nothing is enforced unless the approved list is intact and
 * at least one approved administrator still exists; WPAV never deletes the
 * signed-in user, an approved account or an account that owns content
 * (those are locked instead, which can be undone), and a deleted account is
 * kept in the quarantine so it can be restored.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * User guard.
 */
class WPAV_User_Guard {

	const OPTION        = 'wpav_approved_users';
	const REVIEW_OPTION = 'wpav_user_review';
	const BASELINE      = 'wpav_user_baseline';
	const BLOCK_META    = 'wpav_blocked';
	const ORIGIN_META   = 'wpav_origin';
	const LOGIN_META    = 'wpav_last_login';

	/**
	 * True while WPAV itself changes accounts (the guard stands aside).
	 *
	 * @var bool
	 */
	public static $internal = false;

	/**
	 * UUID of the application password that authenticated this request.
	 *
	 * @var string
	 */
	public static $app_password_uuid = '';

	/**
	 * Request caches.
	 *
	 * @var mixed
	 */
	private static $raw_list  = null;
	private static $status    = null;
	private static $enforcing = null;

	/**
	 * Violations handled at the end of the request (user ID => data).
	 *
	 * @var array
	 */
	private static $pending = array();

	/**
	 * Accounts created during this request.
	 *
	 * @var array
	 */
	private static $created_now = array();

	/**
	 * Accounts to approve once their new capabilities are saved.
	 *
	 * @var array
	 */
	private static $approve_after = array();

	/* ------------------------------------------------------------------
	 * Hooks
	 * ------------------------------------------------------------------ */

	/**
	 * Registers hooks.
	 */
	public static function init() {
		add_filter( 'add_user_metadata', array( __CLASS__, 'filter_meta' ), 1, 5 );
		add_filter( 'update_user_metadata', array( __CLASS__, 'filter_meta' ), 1, 5 );
		add_action( 'added_user_meta', array( __CLASS__, 'on_meta_saved' ), 10, 3 );
		add_action( 'updated_user_meta', array( __CLASS__, 'on_meta_saved' ), 10, 3 );
		add_action( 'user_register', array( __CLASS__, 'on_register' ), 1, 2 );
		add_action( 'set_user_role', array( __CLASS__, 'on_role_change' ), 99, 1 );
		add_action( 'remove_user_role', array( __CLASS__, 'on_role_change' ), 99, 1 );
		add_action( 'add_user_role', array( __CLASS__, 'on_role_change' ), 99, 1 );
		add_action( 'profile_update', array( __CLASS__, 'on_profile_update' ), 99, 2 );
		add_action( 'delete_user', array( __CLASS__, 'on_delete_user' ), 1, 1 );
		add_action( 'deleted_user', array( __CLASS__, 'on_deleted_user' ), 10, 1 );
		add_action( 'granted_super_admin', array( __CLASS__, 'on_super_admin' ), 10, 1 );
		add_filter( 'authenticate', array( __CLASS__, 'check_login' ), 99, 3 );
		add_action( 'wp_login', array( __CLASS__, 'on_login' ), 10, 2 );
		add_action( 'wp_authenticate_application_password_errors', array( __CLASS__, 'check_app_password' ), 10, 2 );
		add_action( 'application_password_did_authenticate', array( __CLASS__, 'on_app_password' ), 10, 2 );
		add_action( 'wp_create_application_password', array( __CLASS__, 'on_app_password_created' ), 10, 2 );
		add_action( 'init', array( __CLASS__, 'check_session' ), 1 );
		add_action( 'admin_init', array( __CLASS__, 'admin_checks' ) );
		add_action( 'shutdown', array( __CLASS__, 'process_pending' ), 1 );
	}

	/* ------------------------------------------------------------------
	 * The approved list (signed with the site's secret keys)
	 * ------------------------------------------------------------------ */

	/**
	 * Stored list.
	 *
	 * @return array
	 */
	private static function raw_list() {
		if ( null === self::$raw_list ) {
			$raw            = get_option( self::OPTION );
			self::$raw_list = is_array( $raw ) ? $raw : array();
		}
		return self::$raw_list;
	}

	/**
	 * Signature over the list. Someone who can only write to the database
	 * cannot add an account, because the key comes from wp-config.php.
	 *
	 * @param array       $users Users.
	 * @param string|null $salt  Salt (defaults to the current auth salt).
	 * @return string
	 */
	private static function mac( array $users, $salt = null ) {
		ksort( $users );
		$canon = array();
		foreach ( $users as $uid => $u ) {
			$canon[] = array( (int) $uid, (string) $u['login'], strtolower( (string) $u['email'] ) );
		}
		$key = hash( 'sha256', 'wpav-approved-users|' . ( null === $salt ? wp_salt( 'auth' ) : $salt ), true );
		return hash_hmac( 'sha256', (string) wp_json_encode( $canon ), $key );
	}

	/**
	 * State of the list.
	 *
	 * @return string ok|empty|invalid
	 */
	public static function list_status() {
		if ( null === self::$status ) {
			$raw = self::raw_list();
			if ( empty( $raw['users'] ) || ! is_array( $raw['users'] ) ) {
				self::$status = 'empty';
			} else {
				self::$status = isset( $raw['mac'] ) && hash_equals( self::mac( $raw['users'] ), (string) $raw['mac'] ) ? 'ok' : 'invalid';
			}
		}
		return self::$status;
	}

	/**
	 * Approved accounts (empty when the list cannot be trusted).
	 *
	 * @return array user ID => { login, email, roles, by, at }
	 */
	public static function approved() {
		$raw = self::raw_list();
		return 'ok' === self::list_status() ? $raw['users'] : array();
	}

	/**
	 * Whether an account is approved.
	 *
	 * @param int $uid User ID.
	 * @return bool
	 */
	public static function is_approved( $uid ) {
		$approved = self::approved();
		return isset( $approved[ (int) $uid ] );
	}

	/**
	 * Saves and signs the list.
	 *
	 * @param array       $users Users.
	 * @param string|null $salt  Salt to sign with (used when the keys are rotated).
	 */
	private static function save_list( array $users, $salt = null ) {
		ksort( $users );
		$value = array(
			'users' => $users,
			'mac'   => self::mac( $users, $salt ),
			'saved' => time(),
		);
		WPAV_Option_Guard::allow_internal_change( self::OPTION );
		update_option( self::OPTION, $value, true );
		self::$raw_list  = $value;
		self::$status    = null === $salt ? null : 'ok';
		self::$enforcing = null;
	}

	/**
	 * Signs the list again (after the security keys were rotated).
	 *
	 * @param string|null $salt New auth salt (AUTH_KEY . AUTH_SALT).
	 */
	public static function resign( $salt = null ) {
		if ( 'ok' === self::list_status() ) {
			self::save_list( self::approved(), $salt );
		}
	}

	/**
	 * A list entry for a user row.
	 *
	 * @param array  $row User row.
	 * @param string $by  How it was approved.
	 * @return array
	 */
	private static function entry( array $row, $by ) {
		return array(
			'login' => $row['user_login'],
			'email' => $row['user_email'],
			'roles' => self::roles_of( (int) $row['ID'] ),
			'by'    => $by,
			'at'    => time(),
		);
	}

	/**
	 * Approves an account (only while the list is intact).
	 *
	 * @param int    $uid User ID.
	 * @param string $by  created|promoted|admin:ID|refresh|restored|unblocked.
	 * @return bool
	 */
	public static function approve( $uid, $by = 'admin' ) {
		$uid = (int) $uid;
		$row = self::user_row( $uid );
		if ( ! $row || 'ok' !== self::list_status() ) {
			return false;
		}
		$users = self::approved();
		$entry = self::entry( $row, $by );
		if ( 'refresh' === $by && isset( $users[ $uid ] ) ) {
			$entry['by'] = $users[ $uid ]['by'];
			$entry['at'] = $users[ $uid ]['at'];
		}
		$users[ $uid ] = $entry;
		self::save_list( $users );
		self::remove_review( array( $uid ) );
		return true;
	}

	/**
	 * Removes an approval.
	 *
	 * @param int $uid User ID.
	 */
	public static function unapprove( $uid ) {
		$users = self::approved();
		if ( isset( $users[ (int) $uid ] ) ) {
			unset( $users[ (int) $uid ] );
			self::save_list( $users );
		}
	}

	/**
	 * Builds a new list from the accounts an administrator confirmed (used
	 * when the list was lost or its signature no longer matches).
	 *
	 * @param int[] $ids User IDs.
	 * @return int|WP_Error Number approved.
	 */
	public static function reconfirm( array $ids ) {
		$cur   = get_current_user_id();
		$priv  = self::privileged_ids();
		$ids[] = $cur;
		$users = array();
		foreach ( array_unique( array_map( 'intval', $ids ) ) as $uid ) {
			$row = isset( $priv[ $uid ] ) ? self::user_row( $uid ) : null;
			if ( $row ) {
				$users[ $uid ] = self::entry( $row, 'reconfirm:' . $cur );
			}
		}
		if ( ! $users ) {
			return new WP_Error( 'wpav_users_none', __( 'Select at least one administrator account.', 'wpav' ) );
		}
		self::$status = 'ok'; // A new list replaces the old one.
		self::save_list( $users );
		if ( ! get_option( self::BASELINE ) ) {
			update_option( self::BASELINE, time(), false );
		}
		self::remove_review( array_keys( $users ) );
		$logins = wp_list_pluck( $users, 'login' );
		WPAV_Logger::log( 'users_reconfirmed', sprintf( /* translators: %s: logins */ __( 'Approved administrator accounts confirmed: %s', 'wpav' ), implode( ', ', $logins ) ), 'medium' );
		WPAV_Notifier::alert(
			'system',
			__( 'Approved administrator accounts were confirmed', 'wpav' ),
			__( 'The list of administrator accounts that may exist on this site was confirmed in WPAV. Any other account with administrator-level rights will now be stopped.', 'wpav' ),
			array(
				__( 'Confirmed by', 'wpav' )       => self::login_of( $cur ),
				__( 'Approved accounts', 'wpav' ) => implode( ', ', $logins ),
			),
			array( 'severity' => 'medium' )
		);
		return count( $users );
	}

	/**
	 * Accounts waiting for a review (they became privileged while WPAV was
	 * inactive): reported only, never removed automatically.
	 *
	 * @return int[]
	 */
	public static function review_ids() {
		return array_map( 'intval', (array) get_option( self::REVIEW_OPTION, array() ) );
	}

	/**
	 * Whether an account waits for a review.
	 *
	 * @param int $uid User ID.
	 * @return bool
	 */
	private static function in_review( $uid ) {
		return in_array( (int) $uid, self::review_ids(), true );
	}

	/**
	 * Adds accounts to the review list.
	 *
	 * @param int[] $ids IDs.
	 */
	private static function add_review( array $ids ) {
		WPAV_Option_Guard::allow_internal_change( self::REVIEW_OPTION );
		update_option( self::REVIEW_OPTION, array_values( array_unique( array_merge( self::review_ids(), array_map( 'intval', $ids ) ) ) ), false );
	}

	/**
	 * Removes accounts from the review list.
	 *
	 * @param int[] $ids IDs.
	 */
	private static function remove_review( array $ids ) {
		$review = self::review_ids();
		$left   = array_values( array_diff( $review, array_map( 'intval', $ids ) ) );
		if ( count( $left ) !== count( $review ) ) {
			WPAV_Option_Guard::allow_internal_change( self::REVIEW_OPTION );
			update_option( self::REVIEW_OPTION, $left, false );
		}
	}

	/**
	 * Whether the guard may act. False when the list is missing or cannot be
	 * verified, or when no approved administrator exists any more (fail-safe:
	 * WPAV must never lock the owner out).
	 *
	 * @return bool
	 */
	public static function enforcing() {
		if ( null === self::$enforcing ) {
			self::$enforcing = false;
			if ( 'ok' === self::list_status() ) {
				foreach ( array_keys( self::approved() ) as $uid ) {
					if ( WPAV_Utils::is_privileged_user( $uid ) ) {
						self::$enforcing = true;
						break;
					}
				}
			}
		}
		return self::$enforcing;
	}

	/**
	 * Whether unauthorized changes are blocked (not only reported).
	 *
	 * @return bool
	 */
	private static function will_block() {
		return 'notify' !== WPAV_Settings::get( 'user_action' ) && self::enforcing();
	}

	/**
	 * Approves every current privileged account on first activation. On a
	 * re-activation, accounts that became privileged while WPAV was inactive
	 * are put on the review list instead.
	 */
	public static function baseline_on_activation() {
		$priv = self::privileged_ids();
		if ( 'ok' === self::list_status() ) {
			$approved = self::approved();
			$review   = array();
			foreach ( array_keys( $priv ) as $uid ) {
				if ( ! isset( $approved[ $uid ] ) ) {
					$review[] = $uid;
				}
			}
			if ( $review ) {
				self::add_review( $review );
				$logins = array_map( array( __CLASS__, 'login_of' ), $review );
				WPAV_Logger::log( 'users_review', sprintf( /* translators: %s: logins */ __( 'Accounts that gained administrator rights while WPAV was inactive: %s', 'wpav' ), implode( ', ', $logins ) ), 'high' );
				WPAV_Notifier::alert(
					'users',
					__( 'Please review new administrator accounts', 'wpav' ),
					__( 'While WPAV was deactivated, these accounts received administrator-level rights. WPAV has not changed them. Open WPAV → Users and approve the ones you know; delete the others.', 'wpav' ),
					array( __( 'Accounts', 'wpav' ) => implode( ', ', $logins ) ),
					array(
						'severity' => 'high',
						'button'   => array( __( 'Review accounts', 'wpav' ), WPAV_Utils::admin_url( 'users' ) ),
					)
				);
			}
			return;
		}
		$users = array();
		foreach ( array_keys( $priv ) as $uid ) {
			$row = self::user_row( $uid );
			if ( $row ) {
				$users[ $uid ] = self::entry( $row, 'activation' );
			}
		}
		if ( ! $users ) {
			return;
		}
		self::$status = 'ok';
		self::save_list( $users );
		update_option( self::BASELINE, time(), false );
		delete_option( self::REVIEW_OPTION );
		update_option( 'wpav_review_admins_notice', 1, false );
		$logins = wp_list_pluck( $users, 'login' );
		WPAV_Logger::log( 'users_baseline', sprintf( /* translators: %s: logins */ __( 'Approved the existing administrator-level accounts: %s', 'wpav' ), implode( ', ', $logins ) ), 'info' );
		WPAV_Notifier::alert(
			'users',
			__( 'WPAV is protecting your administrator accounts', 'wpav' ),
			__( 'WPAV approved the accounts below because they already had administrator-level rights when it was activated. From now on, any other account that gets these rights without your approval is stopped. If you do not recognise one of these accounts, delete it now in WPAV → Users.', 'wpav' ),
			array( __( 'Approved accounts', 'wpav' ) => self::describe_list( array_keys( $users ) ) ),
			array(
				'severity' => 'info',
				'button'   => array( __( 'Review accounts', 'wpav' ), WPAV_Utils::admin_url( 'users' ) ),
			)
		);
	}

	/* ------------------------------------------------------------------
	 * Live protection
	 * ------------------------------------------------------------------ */

	/**
	 * Stops untrusted code from giving an account administrator-level rights.
	 *
	 * @param null|bool $check      Short-circuit value.
	 * @param int       $object_id  User ID.
	 * @param string    $meta_key   Meta key.
	 * @param mixed     $meta_value New value.
	 * @param mixed     $extra      Previous value or "unique" flag.
	 * @return null|bool
	 */
	public static function filter_meta( $check, $object_id, $meta_key, $meta_value, $extra = null ) {
		if ( null !== $check || self::$internal ) {
			return $check;
		}
		$kind = self::guarded_key( $meta_key );
		if ( ! $kind ) {
			return $check;
		}
		$uid = (int) $object_id;
		if ( 'level' === $kind ) {
			// Legacy user level: 8-10 meant administrator.
			if ( (int) $meta_value >= 8 && (int) self::raw_meta( $uid, $meta_key ) < 8 && ! WPAV_Utils::is_trusted_actor() && self::will_block() ) {
				return false;
			}
			return $check;
		}
		$gained = array_diff( self::granted( self::caps_array( $meta_value ) ), self::granted( self::caps_array( self::raw_meta( $uid, $meta_key ) ) ) );
		if ( ! $gained ) {
			return $check;
		}
		if ( WPAV_Utils::is_trusted_actor() ) {
			self::$approve_after[ $uid ] = true;
			return $check;
		}
		$block = self::will_block();
		self::queue(
			$uid,
			'escalation',
			array(
				'gained'  => array_values( $gained ),
				'blocked' => $block,
			)
		);
		WPAV_Logger::log(
			'user_escalation',
			sprintf(
				/* translators: 1: login, 2: capabilities */
				$block ? __( 'Blocked an attempt to give "%1$s" administrator-level rights (%2$s).', 'wpav' ) : __( 'Account "%1$s" was given administrator-level rights (%2$s) by untrusted code.', 'wpav' ),
				self::login_of( $uid ),
				implode( ', ', array_slice( $gained, 0, 6 ) )
			),
			'critical',
			WPAV_Utils::request_context()
		);
		return $block ? false : $check;
	}

	/**
	 * Approves an account after an approved administrator gave it rights.
	 *
	 * @param int    $meta_id   Meta ID.
	 * @param int    $object_id User ID.
	 * @param string $meta_key  Key.
	 */
	public static function on_meta_saved( $meta_id, $object_id, $meta_key ) {
		$uid = (int) $object_id;
		if ( isset( self::$approve_after[ $uid ] ) && 'caps' === self::guarded_key( $meta_key ) ) {
			unset( self::$approve_after[ $uid ] );
			if ( WPAV_Utils::is_privileged_user( $uid ) && ! self::is_approved( $uid ) ) {
				self::approve( $uid, 'promoted' );
				WPAV_Logger::log( 'user_approved', sprintf( /* translators: %s: login */ __( 'Account "%s" received administrator-level rights from an approved administrator and was approved.', 'wpav' ), self::login_of( $uid ) ), 'medium', WPAV_Utils::request_context() );
			}
		}
	}

	/**
	 * New account: remember where it came from and judge it.
	 *
	 * @param int   $user_id  User ID.
	 * @param array $userdata Data passed to wp_insert_user().
	 */
	public static function on_register( $user_id, $userdata = array() ) {
		if ( self::$internal ) {
			return;
		}
		$uid                       = (int) $user_id;
		self::$created_now[ $uid ] = true;
		$trusted                   = WPAV_Utils::is_trusted_actor();
		$ctx                       = WPAV_Utils::request_context();
		$suspects                  = WPAV_Utils::suspect_files( WPAV_Utils::backtrace_files() );
		$origin                    = array(
			'time'     => time(),
			'context'  => $ctx['context'],
			'ip'       => $ctx['ip'],
			'script'   => $ctx['script'],
			'uri'      => substr( $ctx['uri'], 0, 200 ),
			'by'       => get_current_user_id(),
			'trusted'  => $trusted,
			'suspects' => array_slice( $suspects, 0, 6 ),
		);
		update_user_meta( $uid, self::ORIGIN_META, $origin );

		$privileged = WPAV_Utils::is_privileged_user( $uid );
		if ( $trusted ) {
			if ( $privileged ) {
				self::approve( $uid, 'created' );
				$row = self::user_row( $uid );
				WPAV_Logger::log( 'user_created', sprintf( /* translators: 1: login, 2: creator */ __( 'Administrator-level account "%1$s" was created by %2$s and approved.', 'wpav' ), $row ? $row['user_login'] : $uid, self::creator_label( $origin ) ), 'medium', $ctx );
				WPAV_Notifier::alert(
					'users',
					__( 'A new administrator account was created', 'wpav' ),
					__( 'An approved administrator created a new account with administrator-level rights. If this was not you or someone you trust, delete the account and change your password.', 'wpav' ),
					self::user_facts( $uid, $origin ),
					array(
						'severity' => 'medium',
						'button'   => array( __( 'Review accounts', 'wpav' ), WPAV_Utils::admin_url( 'users' ) ),
					)
				);
			}
			return;
		}
		if ( $privileged || isset( self::$pending[ $uid ] ) ) {
			self::queue(
				$uid,
				'register',
				array(
					'created' => true,
					'origin'  => $origin,
				)
			);
			return;
		}
		$why = self::suspicious_origin( $ctx['script'], $suspects );
		if ( $why ) {
			self::queue(
				$uid,
				'backdoor',
				array(
					'created' => true,
					'origin'  => $origin,
					'why'     => $why,
				)
			);
		}
	}

	/**
	 * Role changes: approve promotions by approved administrators, notice
	 * approved administrators being demoted by untrusted code.
	 *
	 * @param int $user_id User ID.
	 */
	public static function on_role_change( $user_id ) {
		if ( self::$internal ) {
			return;
		}
		$uid        = (int) $user_id;
		$privileged = WPAV_Utils::is_privileged_user( $uid );
		if ( WPAV_Utils::is_trusted_actor() ) {
			if ( $privileged ) {
				if ( ! self::is_approved( $uid ) ) {
					self::approve( $uid, 'promoted' );
				} else {
					self::approve( $uid, 'refresh' );
				}
			} elseif ( self::is_approved( $uid ) ) {
				self::unapprove( $uid );
			}
			return;
		}
		if ( ! $privileged && self::is_approved( $uid ) ) {
			self::queue( $uid, 'demotion' );
		}
	}

	/**
	 * E-mail changes of approved accounts must come from the account owner or
	 * an approved administrator (attackers change the e-mail, then reset the
	 * password).
	 *
	 * @param int          $user_id       User ID.
	 * @param WP_User|null $old_user_data Previous data.
	 */
	public static function on_profile_update( $user_id, $old_user_data = null ) {
		if ( self::$internal || ! $old_user_data instanceof WP_User ) {
			return;
		}
		$uid = (int) $user_id;
		if ( ! self::is_approved( $uid ) ) {
			return;
		}
		$row = self::user_row( $uid );
		if ( ! $row || strtolower( $row['user_email'] ) === strtolower( $old_user_data->user_email ) ) {
			return;
		}
		$own = get_current_user_id() === $uid && ! self::$app_password_uuid && ! wp_doing_cron() && ! ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST );
		if ( $own || WPAV_Utils::is_trusted_actor() ) {
			self::approve( $uid, 'refresh' );
			return;
		}
		self::queue(
			$uid,
			'email_change',
			array(
				'old_email' => $old_user_data->user_email,
				'new_email' => $row['user_email'],
			)
		);
	}

	/**
	 * Keeps a copy of an approved account that untrusted code deletes.
	 *
	 * @param int $id User ID.
	 */
	public static function on_delete_user( $id ) {
		$uid = (int) $id;
		if ( self::$internal || ! self::is_approved( $uid ) || WPAV_Utils::is_trusted_actor() ) {
			return;
		}
		$snap = self::snapshot( $uid );
		if ( $snap ) {
			$qid = WPAV_Quarantine::store_record( 'user', $snap['user']['user_login'], $snap, 0, __( 'Copy of an approved account that was deleted by untrusted code', 'wpav' ) );
			self::queue(
				$uid,
				'deleted_admin',
				array(
					'quarantine_id' => $qid,
					'login'         => $snap['user']['user_login'],
					'email'         => $snap['user']['user_email'],
				)
			);
		}
	}

	/**
	 * Removes deleted accounts from the list.
	 *
	 * @param int $id User ID.
	 */
	public static function on_deleted_user( $id ) {
		if ( self::is_approved( $id ) ) {
			self::unapprove( $id );
		}
		self::remove_review( array( (int) $id ) );
	}

	/**
	 * Multisite: super admin rights granted by untrusted code are reported.
	 *
	 * @param int $user_id User ID.
	 */
	public static function on_super_admin( $user_id ) {
		if ( ! self::$internal && ! WPAV_Utils::is_trusted_actor() ) {
			self::queue( (int) $user_id, 'super_admin' );
		}
	}

	/**
	 * Login: locked accounts and unapproved administrators cannot sign in.
	 *
	 * @param WP_User|WP_Error|null $user     User.
	 * @param string                $username Username.
	 * @param string                $password Password.
	 * @return WP_User|WP_Error|null
	 */
	public static function check_login( $user, $username = '', $password = '' ) {
		if ( ! $user instanceof WP_User ) {
			return $user;
		}
		if ( get_user_meta( $user->ID, self::BLOCK_META, true ) ) {
			WPAV_Logger::log( 'login_locked_account', sprintf( /* translators: %s: login */ __( 'Login refused for locked account "%s".', 'wpav' ), $user->user_login ), 'high', WPAV_Utils::request_context() );
			return new WP_Error( 'wpav_locked', __( '<strong>Error:</strong> This account has been locked by the site\'s security plugin. Please contact the site owner.', 'wpav' ) );
		}
		if ( WPAV_Utils::is_privileged_user( $user->ID ) && ! self::is_approved( $user->ID ) ) {
			self::queue( $user->ID, 'login' );
			$action = self::resolve_action( $user->ID, self::attacker_made( $user->ID, array() ) );
			if ( 'notify' !== $action[0] ) {
				return new WP_Error( 'wpav_unapproved', __( '<strong>Error:</strong> This administrator account has not been approved by the site owner.', 'wpav' ) );
			}
		}
		return $user;
	}

	/**
	 * Remembers the last login of privileged accounts.
	 *
	 * @param string  $login Login.
	 * @param WP_User $user  User.
	 */
	public static function on_login( $login, $user = null ) {
		if ( $user instanceof WP_User && WPAV_Utils::is_privileged_user( $user->ID ) ) {
			update_user_meta(
				$user->ID,
				self::LOGIN_META,
				array(
					'time' => time(),
					'ip'   => WPAV_Utils::client_ip(),
				)
			);
		}
	}

	/**
	 * Application passwords of locked or unapproved accounts stop working.
	 *
	 * @param WP_Error $error Errors.
	 * @param WP_User  $user  User.
	 */
	public static function check_app_password( $error, $user = null ) {
		if ( ! $error instanceof WP_Error || ! $user instanceof WP_User ) {
			return;
		}
		if ( get_user_meta( $user->ID, self::BLOCK_META, true ) ) {
			$error->add( 'wpav_locked', __( 'This account has been locked by the site\'s security plugin.', 'wpav' ) );
		} elseif ( WPAV_Utils::is_privileged_user( $user->ID ) && ! self::is_approved( $user->ID ) && self::will_block() && ! self::in_review( $user->ID ) ) {
			self::queue( $user->ID, 'login' );
			$error->add( 'wpav_unapproved', __( 'This administrator account has not been approved by the site owner.', 'wpav' ) );
		}
	}

	/**
	 * Notes that this request was authenticated with an application password.
	 *
	 * @param WP_User $user User.
	 * @param array   $item Password item.
	 */
	public static function on_app_password( $user, $item = array() ) {
		self::$app_password_uuid = is_array( $item ) && ! empty( $item['uuid'] ) ? (string) $item['uuid'] : 'app-password';
	}

	/**
	 * Reports new application passwords of privileged accounts (they give
	 * permanent API access without the normal login).
	 *
	 * @param int   $user_id User ID.
	 * @param array $item    New item.
	 */
	public static function on_app_password_created( $user_id, $item = array() ) {
		if ( ! WPAV_Utils::is_privileged_user( $user_id ) ) {
			return;
		}
		$name = is_array( $item ) && isset( $item['name'] ) ? $item['name'] : '';
		WPAV_Logger::log( 'app_password_created', sprintf( /* translators: 1: name, 2: login */ __( 'Application password "%1$s" was created for "%2$s".', 'wpav' ), $name, self::login_of( $user_id ) ), 'high', WPAV_Utils::request_context() );
		WPAV_Notifier::alert(
			'users',
			__( 'An application password was created for an administrator', 'wpav' ),
			__( 'Application passwords give permanent access to the site through its API, without the normal login. If you did not create it, revoke it in Users → Profile → Application Passwords and change the account password.', 'wpav' ),
			array_merge(
				self::user_facts( (int) $user_id ),
				array( __( 'Password name', 'wpav' ) => $name )
			),
			array(
				'severity' => 'high',
				'throttle' => 'app-pw-' . (int) $user_id,
				'ttl'      => 10 * MINUTE_IN_SECONDS,
			)
		);
	}

	/**
	 * Signs out locked accounts and unapproved administrators.
	 */
	public static function check_session() {
		if ( self::$internal || ! is_user_logged_in() ) {
			return;
		}
		$uid = get_current_user_id();
		if ( get_user_meta( $uid, self::BLOCK_META, true ) ) {
			self::sign_out( $uid );
			return;
		}
		if ( ! WPAV_Utils::is_privileged_user( $uid ) || self::is_approved( $uid ) ) {
			return;
		}
		self::queue( $uid, 'session' );
		$action = self::resolve_action( $uid, self::attacker_made( $uid, array() ) );
		if ( 'notify' !== $action[0] ) {
			self::sign_out( $uid );
		}
	}

	/**
	 * Ends every session of an account and the current request's login.
	 *
	 * @param int $uid User ID.
	 */
	private static function sign_out( $uid ) {
		if ( class_exists( 'WP_Session_Tokens' ) ) {
			WP_Session_Tokens::get_instance( $uid )->destroy_all();
		}
		if ( get_current_user_id() === (int) $uid ) {
			wp_set_current_user( 0 );
			if ( ! headers_sent() ) {
				wp_clear_auth_cookie();
			}
		}
	}

	/**
	 * Checks that need wp-admin (filters malware adds only there).
	 */
	public static function admin_checks() {
		if ( wp_doing_ajax() || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		if ( 'empty' === self::list_status() && current_user_can( 'activate_plugins' ) ) {
			self::baseline_on_activation(); // The activation hook did not run (e.g. files copied by hand).
			return;
		}
		if ( ! get_transient( 'wpav_admin_checks' ) ) {
			set_transient( 'wpav_admin_checks', 1, 6 * HOUR_IN_SECONDS );
			self::check_hidden( self::privileged_ids() );
			WPAV_Scanner::check_hidden_plugins();
		}
	}

	/* ------------------------------------------------------------------
	 * Handling violations
	 * ------------------------------------------------------------------ */

	/**
	 * Queues a violation; it is handled when the request ends, so attacker
	 * code that is still running cannot recreate what WPAV removes.
	 *
	 * @param int    $uid   User ID.
	 * @param string $event Event.
	 * @param array  $data  Extra data.
	 */
	private static function queue( $uid, $event, array $data = array() ) {
		$uid = (int) $uid;
		if ( ! $uid ) {
			return;
		}
		if ( ! isset( self::$pending[ $uid ] ) ) {
			self::$pending[ $uid ] = array(
				'events'  => array(),
				'request' => WPAV_Utils::request_context(),
				'stack'   => array_slice( WPAV_Utils::suspect_files( WPAV_Utils::backtrace_files() ), 0, 10 ),
			);
		}
		$events                          = self::$pending[ $uid ]['events'];
		$events[]                        = $event;
		self::$pending[ $uid ]           = array_merge( self::$pending[ $uid ], $data );
		self::$pending[ $uid ]['events'] = array_values( array_unique( $events ) );
		if ( isset( self::$created_now[ $uid ] ) ) {
			self::$pending[ $uid ]['created'] = true;
		}
	}

	/**
	 * Handles queued violations (shutdown).
	 */
	public static function process_pending() {
		if ( ! self::$pending ) {
			return;
		}
		$pending       = self::$pending;
		self::$pending = array();
		$mode          = self::volume_mode( count( $pending ) );
		foreach ( $pending as $uid => $p ) {
			try {
				self::handle( (int) $uid, $p, $mode );
			} catch ( Throwable $e ) {
				WPAV_Logger::log( 'user_guard_error', $e->getMessage(), 'medium' );
			}
		}
	}

	/**
	 * Whether an account was most likely made by an attacker (created while
	 * WPAV was watching, without approval) rather than an older account.
	 *
	 * @param int   $uid User ID.
	 * @param array $p   Pending data.
	 * @return bool
	 */
	private static function attacker_made( $uid, array $p ) {
		if ( ! empty( $p['created'] ) || ( isset( $p['events'] ) && in_array( 'backdoor', $p['events'], true ) ) ) {
			return true;
		}
		$baseline = (int) get_option( self::BASELINE, 0 );
		$row      = self::user_row( $uid );
		return $baseline && $row && strtotime( $row['user_registered'] . ' UTC' ) > $baseline;
	}

	/**
	 * Decides what to do with an account.
	 *
	 * @param int    $uid           User ID.
	 * @param bool   $attacker_made Created without approval while WPAV watched.
	 * @param string $mode          normal|mass (a few at once)|flood (very many at once).
	 * @return array { action: notify|block|delete, note }
	 */
	private static function resolve_action( $uid, $attacker_made, $mode = 'normal' ) {
		$setting = (string) WPAV_Settings::get( 'user_action' );
		if ( 'notify' === $setting ) {
			return array( 'notify', 'setting' );
		}
		if ( 'flood' === $mode ) {
			return array( 'notify', 'flood' ); // Probably a changed role, not individual accounts.
		}
		if ( array_intersect( self::roles_of( $uid ), WPAV_Option_Guard::tampered_roles() ) ) {
			return array( 'notify', 'role' ); // The role itself was changed: fix the role, not the account.
		}
		if ( ! self::enforcing() ) {
			return array( 'notify', 'list' );
		}
		if ( self::in_review( $uid ) ) {
			return array( 'notify', 'review' );
		}
		if ( is_multisite() && is_super_admin( $uid ) ) {
			return array( 'notify', 'super_admin' );
		}
		if ( 'delete' !== $setting ) {
			return array( 'block', '' );
		}
		if ( ! $attacker_made ) {
			return array( 'block', 'existing' );
		}
		if ( 'mass' === $mode ) {
			return array( 'block', 'mass' );
		}
		if ( get_current_user_id() === (int) $uid ) {
			return array( 'block', 'current' );
		}
		if ( is_multisite() ) {
			return array( 'block', 'multisite' );
		}
		if ( self::content_count( $uid ) > 0 ) {
			return array( 'block', 'content' );
		}
		return array( 'delete', '' );
	}

	/**
	 * Handles one account.
	 *
	 * @param int    $uid  User ID.
	 * @param array  $p    Pending data.
	 * @param string $mode normal|mass|flood.
	 */
	private static function handle( $uid, array $p, $mode = 'normal' ) {
		$events = isset( $p['events'] ) ? (array) $p['events'] : array();
		if ( in_array( 'deleted_admin', $events, true ) ) {
			self::report_deleted( $uid, $p );
			return;
		}
		if ( in_array( 'super_admin', $events, true ) ) {
			self::report_super_admin( $uid, $p );
		}
		if ( in_array( 'demotion', $events, true ) ) {
			self::handle_demotion( $uid, $p );
			return;
		}
		if ( in_array( 'email_change', $events, true ) ) {
			self::handle_email_change( $uid, $p );
			return;
		}

		$row = self::user_row( $uid );
		if ( ! $row || self::is_approved( $uid ) ) {
			return;
		}
		$privileged = WPAV_Utils::is_privileged_user( $uid );
		$escalated  = in_array( 'escalation', $events, true );
		$backdoor   = in_array( 'backdoor', $events, true );
		if ( ! $privileged && ! $escalated && ! $backdoor ) {
			return;
		}
		$attacker_made        = self::attacker_made( $uid, $p );
		list( $action, $note ) = self::resolve_action( $uid, $attacker_made, $mode );
		$info                 = self::describe( $uid );

		if ( $privileged ) {
			$type = 'user_unapproved';
			/* translators: 1: login, 2: roles */
			$title = sprintf( __( 'Unapproved administrator-level account "%1$s" (%2$s)', 'wpav' ), $row['user_login'], $info['role_names'] ? implode( ', ', $info['role_names'] ) : __( 'custom rights', 'wpav' ) );
		} elseif ( $escalated ) {
			$type = 'user_violation';
			/* translators: %s: login */
			$title = sprintf( __( 'Attempt to give account "%s" administrator rights', 'wpav' ), $row['user_login'] );
		} else {
			$type = 'user_violation';
			/* translators: %s: login */
			$title = sprintf( __( 'Account "%s" was created by suspicious code', 'wpav' ), $row['user_login'] );
		}

		$details = array_merge(
			$info,
			array(
				'events'   => $events,
				'gained'   => isset( $p['gained'] ) ? $p['gained'] : array(),
				'blocked'  => ! empty( $p['blocked'] ),
				'why'      => isset( $p['why'] ) ? $p['why'] : '',
				'request'  => in_array( 'audit', $events, true ) && 1 === count( $events ) ? null : ( isset( $p['request'] ) ? $p['request'] : null ),
				'stack'    => isset( $p['stack'] ) ? $p['stack'] : array(),
				'decision' => $action,
				'note'     => $note,
				'advice'   => self::advice(),
			)
		);
		$res = WPAV_Scanner::record(
			array(
				'type'      => $type,
				'severity'  => 'critical',
				'path'      => '',
				'file_hash' => 'user-' . $uid,
				'title'     => $title,
				'details'   => $details,
				'ai'        => false,
			)
		);
		$fid      = $res ? (int) $res['id'] : 0;
		$existing = $fid ? WPAV_Findings::get( $fid ) : null;
		$suspects = isset( $p['stack'] ) ? (array) $p['stack'] : array();
		if ( ! empty( $p['origin']['script'] ) ) {
			$suspects[] = $p['origin']['script'];
		}
		if ( $suspects && ! in_array( 'audit', $events, true ) ) {
			WPAV_Scanner::flag_suspects( $suspects, $title );
		}
		if ( $existing && 'ignored' === $existing['status'] ) {
			return; // The owner decided to keep it.
		}

		// Collect the account details for the e-mail first: a deleted account has none.
		$facts = self::user_facts( $uid, isset( $p['origin'] ) ? $p['origin'] : null );
		$done  = self::execute( $uid, $action, $fid, $title );
		if ( $fid ) {
			WPAV_Findings::update(
				$fid,
				array(
					'status'       => $done['status'],
					'action_taken' => $done['action'],
					'details'      => array_merge(
						$details,
						array(
							'quarantine_id' => $done['quarantine_id'],
							'action_error'  => $done['error'],
							'action_time'   => time(),
						)
					),
				)
			);
		}

		$labels = array(
			'deleted'     => __( 'Deleted. A copy is kept in the WPAV quarantine and can be restored.', 'wpav' ),
			'quarantined' => __( 'Locked: its rights were removed and it was signed out. This can be undone in WPAV → Users.', 'wpav' ),
			'open'        => __( 'None, reported only.', 'wpav' ) . ' ' . self::note_text( $note ),
		);
		WPAV_Logger::log(
			'user_violation',
			$title . ' — ' . $labels[ $done['status'] ],
			'critical',
			array(
				'finding' => $fid,
				'user'    => $row['user_login'],
				'events'  => $events,
			)
		);

		$is_new  = $res && in_array( $res['state'], array( 'new', 'reopened', 'reappeared', 'reinfected' ), true );
		$runtime = (bool) array_intersect( $events, array( 'login', 'session', 'register', 'escalation', 'backdoor' ) );
		if ( $is_new || $runtime || 'open' !== $done['status'] ) {
			$facts[ __( 'Detected', 'wpav' ) ]     = self::events_text( $events );
			$facts[ __( 'Action taken', 'wpav' ) ] = $labels[ $done['status'] ];
			WPAV_Notifier::alert(
				'users',
				'deleted' === $done['status'] ? __( 'Unauthorized account deleted', 'wpav' ) : ( 'quarantined' === $done['status'] ? __( 'Unauthorized account locked', 'wpav' ) : __( 'Unauthorized account found', 'wpav' ) ),
				$title . '.',
				$facts,
				array(
					'severity' => 'critical',
					'advice'   => array( self::advice() ),
					'button'   => array( __( 'Open WPAV', 'wpav' ), WPAV_Utils::admin_url( 'users' ) ),
					'throttle' => 'user-' . $uid . '-' . $done['status'],
					'ttl'      => HOUR_IN_SECONDS,
				)
			);
		}
	}

	/**
	 * How careful to be given the number of accounts involved at once.
	 *
	 * @param int $count Accounts.
	 * @return string normal|mass|flood
	 */
	private static function volume_mode( $count ) {
		if ( $count > 10 ) {
			return 'flood';
		}
		return $count > 3 ? 'mass' : 'normal';
	}

	/**
	 * Very many unapproved administrators at once: almost always a role that
	 * was given administrator rights (or a lost list), so nothing is changed
	 * automatically; one finding and one alert explain what to check.
	 *
	 * @param int[] $ids User IDs.
	 */
	private static function report_flood( array $ids ) {
		$roles = array();
		foreach ( $ids as $uid ) {
			foreach ( self::roles_of( $uid ) as $role ) {
				$roles[ $role ] = isset( $roles[ $role ] ) ? $roles[ $role ] + 1 : 1;
			}
		}
		arsort( $roles );
		/* translators: %d: count */
		$title = sprintf( __( '%d accounts have administrator-level rights without approval', 'wpav' ), count( $ids ) );
		$res   = WPAV_Scanner::record(
			array(
				'type'      => 'user_unapproved',
				'severity'  => 'critical',
				'path'      => '',
				'file_hash' => 'flood',
				'title'     => $title,
				'details'   => array(
					'count'    => count( $ids ),
					'accounts' => array_map( array( __CLASS__, 'login_of' ), array_slice( $ids, 0, 50 ) ),
					'roles'    => $roles,
					'advice'   => __( 'When this many accounts suddenly have administrator-level rights, a user role (for example Subscriber or Customer) was usually given administrator capabilities. WPAV did not change any account. Check WPAV → Findings for a changed role and restore it, then scan again.', 'wpav' ),
				),
				'ai'        => false,
			)
		);
		if ( $res && 'existing' !== $res['state'] ) {
			WPAV_Notifier::alert(
				'users',
				__( 'Many accounts suddenly have administrator rights', 'wpav' ),
				$title . '. ' . __( 'A user role was probably given administrator capabilities. WPAV did not change any account automatically.', 'wpav' ),
				array( __( 'Roles involved', 'wpav' ) => implode( ', ', array_keys( $roles ) ) ),
				array(
					'severity' => 'critical',
					'advice'   => array( self::advice() ),
					'button'   => array( __( 'Open WPAV', 'wpav' ), WPAV_Utils::admin_url( 'findings' ) ),
				)
			);
		}
	}

	/**
	 * Carries out a decision, falling back to the gentler action on failure.
	 *
	 * @param int    $uid    User ID.
	 * @param string $action notify|block|delete.
	 * @param int    $fid    Finding ID.
	 * @param string $reason Reason.
	 * @return array { status, action, quarantine_id, error }
	 */
	private static function execute( $uid, $action, $fid, $reason ) {
		$error = '';
		if ( 'delete' === $action ) {
			$qid = self::delete_account( $uid, $fid, $reason );
			if ( ! is_wp_error( $qid ) ) {
				return array(
					'status'        => 'deleted',
					'action'        => 'auto_deleted',
					'quarantine_id' => (int) $qid,
					'error'         => '',
				);
			}
			$error  = $qid->get_error_message();
			$action = 'block';
		}
		if ( 'block' === $action ) {
			$res = self::block_account( $uid, $fid, $reason );
			if ( ! is_wp_error( $res ) ) {
				return array(
					'status'        => 'quarantined',
					'action'        => 'auto_blocked',
					'quarantine_id' => 0,
					'error'         => $error,
				);
			}
			$error = $res->get_error_message();
		}
		return array(
			'status'        => 'open',
			'action'        => '',
			'quarantine_id' => 0,
			'error'         => $error,
		);
	}

	/**
	 * Approved administrator demoted by untrusted code: restore its rights.
	 *
	 * @param int   $uid User ID.
	 * @param array $p   Pending data.
	 */
	private static function handle_demotion( $uid, array $p ) {
		if ( ! self::is_approved( $uid ) || WPAV_Utils::is_privileged_user( $uid ) ) {
			return;
		}
		$restored = self::will_block() && self::restore_rights( $uid );
		self::record_tamper(
			$uid,
			'demoted',
			/* translators: %s: login */
			sprintf( __( 'Administrator "%s" lost its rights through untrusted code', 'wpav' ), self::login_of( $uid ) ),
			array(
				'restored' => $restored,
				'request'  => isset( $p['request'] ) ? $p['request'] : null,
				'stack'    => isset( $p['stack'] ) ? $p['stack'] : array(),
			),
			$restored ? __( 'Its rights were restored automatically.', 'wpav' ) : __( 'Restore its rights in WPAV → Users if this was not intended.', 'wpav' )
		);
	}

	/**
	 * E-mail of an approved account changed by untrusted code: change it back.
	 *
	 * @param int   $uid User ID.
	 * @param array $p   Pending data.
	 */
	private static function handle_email_change( $uid, array $p ) {
		global $wpdb;
		$approved = self::approved();
		$row      = self::user_row( $uid );
		if ( ! $row || ! isset( $approved[ $uid ] ) || strtolower( $row['user_email'] ) === strtolower( $approved[ $uid ]['email'] ) ) {
			return;
		}
		$reverted = false;
		if ( self::will_block() && is_email( $approved[ $uid ]['email'] ) ) {
			$reverted = false !== $wpdb->update( $wpdb->users, array( 'user_email' => $approved[ $uid ]['email'] ), array( 'ID' => $uid ) );
			clean_user_cache( $uid );
		}
		self::record_tamper(
			$uid,
			'email',
			/* translators: %s: login */
			sprintf( __( 'E-mail address of administrator "%s" was changed by untrusted code', 'wpav' ), $row['user_login'] ),
			array(
				'old_email' => $approved[ $uid ]['email'],
				'new_email' => $row['user_email'],
				'reverted'  => $reverted,
				'request'   => isset( $p['request'] ) ? $p['request'] : null,
				'stack'     => isset( $p['stack'] ) ? $p['stack'] : array(),
			),
			/* translators: 1: old address, 2: new address */
			sprintf( __( 'Changed from %1$s to %2$s.', 'wpav' ), $approved[ $uid ]['email'], $row['user_email'] ) . ' ' . ( $reverted ? __( 'The original address was restored automatically.', 'wpav' ) : '' )
		);
	}

	/**
	 * Approved account deleted by untrusted code.
	 *
	 * @param int   $uid User ID.
	 * @param array $p   Pending data.
	 */
	private static function report_deleted( $uid, array $p ) {
		self::record_tamper(
			$uid,
			'deleted',
			/* translators: %s: login */
			sprintf( __( 'Approved account "%s" was deleted by untrusted code', 'wpav' ), isset( $p['login'] ) ? $p['login'] : $uid ),
			array(
				'quarantine_id' => isset( $p['quarantine_id'] ) ? (int) $p['quarantine_id'] : 0,
				'login'         => isset( $p['login'] ) ? $p['login'] : '',
				'request'       => isset( $p['request'] ) ? $p['request'] : null,
				'stack'         => isset( $p['stack'] ) ? $p['stack'] : array(),
			),
			__( 'A copy of the account was kept. Restore it in WPAV → Findings if it was deleted without your consent.', 'wpav' )
		);
	}

	/**
	 * Multisite super admin granted by untrusted code.
	 *
	 * @param int   $uid User ID.
	 * @param array $p   Pending data.
	 */
	private static function report_super_admin( $uid, array $p ) {
		self::record_tamper(
			$uid,
			'super_admin',
			/* translators: %s: login */
			sprintf( __( 'Account "%s" was made a network super admin by untrusted code', 'wpav' ), self::login_of( $uid ) ),
			array(
				'request' => isset( $p['request'] ) ? $p['request'] : null,
				'stack'   => isset( $p['stack'] ) ? $p['stack'] : array(),
			),
			__( 'Revoke the super admin rights in Network Admin → Users if you did not grant them.', 'wpav' )
		);
	}

	/**
	 * Records an account-tampering finding and alerts.
	 *
	 * @param int    $uid     User ID.
	 * @param string $kind    demoted|email|deleted|super_admin|changed.
	 * @param string $title   Title.
	 * @param array  $details Details.
	 * @param string $outcome Sentence for the alert.
	 */
	private static function record_tamper( $uid, $kind, $title, array $details, $outcome ) {
		$details = array_merge(
			array(
				'user_id' => (int) $uid,
				'login'   => self::login_of( $uid ),
				'kind'    => $kind,
				'advice'  => self::advice(),
			),
			$details
		);
		$res     = WPAV_Scanner::record(
			array(
				'type'      => 'user_tamper',
				'severity'  => 'critical',
				'path'      => '',
				'file_hash' => 'tamper-' . $kind . '-' . (int) $uid,
				'title'     => $title,
				'details'   => $details,
				'ai'        => false,
			)
		);
		WPAV_Logger::log( 'user_tamper', $title . '. ' . $outcome, 'critical', array( 'finding' => $res ? (int) $res['id'] : 0 ) );
		WPAV_Notifier::alert(
			'users',
			__( 'Administrator account tampering', 'wpav' ),
			$title . '. ' . $outcome,
			array(),
			array(
				'severity' => 'critical',
				'advice'   => array( self::advice() ),
				'button'   => array( __( 'Open WPAV', 'wpav' ), WPAV_Utils::admin_url( 'findings' ) ),
				'throttle' => 'tamper-' . $kind . '-' . (int) $uid,
				'ttl'      => 6 * HOUR_IN_SECONDS,
			)
		);
	}

	/* ------------------------------------------------------------------
	 * Account operations
	 * ------------------------------------------------------------------ */

	/**
	 * Deletes an account, keeping a restorable copy in the quarantine.
	 *
	 * @param int    $uid    User ID.
	 * @param int    $fid    Finding ID.
	 * @param string $reason Reason.
	 * @return int|WP_Error Quarantine ID.
	 */
	public static function delete_account( $uid, $fid = 0, $reason = '' ) {
		$uid = (int) $uid;
		if ( get_current_user_id() === $uid ) {
			return new WP_Error( 'wpav_user_self', __( 'You cannot delete your own account here.', 'wpav' ) );
		}
		if ( self::is_approved( $uid ) ) {
			return new WP_Error( 'wpav_user_approved', __( 'This account is approved. Remove the approval first.', 'wpav' ) );
		}
		$snap = self::snapshot( $uid );
		if ( ! $snap ) {
			return new WP_Error( 'wpav_user_missing', __( 'The account no longer exists.', 'wpav' ) );
		}
		$qid = WPAV_Quarantine::store_record( 'user', $snap['user']['user_login'], $snap, $fid, $reason );
		if ( ! $qid ) {
			return new WP_Error( 'wpav_user_copy', __( 'A copy of the account could not be saved, so it was not deleted.', 'wpav' ) );
		}
		self::sign_out( $uid );
		if ( ! function_exists( 'wp_delete_user' ) ) {
			require_once ABSPATH . 'wp-admin/includes/user.php';
		}
		self::$internal = true;
		$ok             = wp_delete_user( $uid );
		self::$internal = false;
		if ( ! $ok ) {
			WPAV_Quarantine::set_status( $qid, 'failed' );
			return new WP_Error( 'wpav_user_delete', __( 'WordPress could not delete the account.', 'wpav' ) );
		}
		self::remove_review( array( $uid ) );
		WPAV_Logger::log( 'user_deleted', sprintf( /* translators: %s: login */ __( 'Account "%s" was deleted (copy kept in the quarantine).', 'wpav' ), $snap['user']['user_login'] ), 'high', array( 'quarantine' => $qid ) );
		return $qid;
	}

	/**
	 * Locks an account: removes its rights, signs it out and refuses logins.
	 *
	 * @param int    $uid    User ID.
	 * @param int    $fid    Finding ID.
	 * @param string $reason Reason.
	 * @return true|WP_Error
	 */
	public static function block_account( $uid, $fid = 0, $reason = '' ) {
		global $wpdb;
		$uid = (int) $uid;
		if ( ! self::user_row( $uid ) ) {
			return new WP_Error( 'wpav_user_missing', __( 'The account no longer exists.', 'wpav' ) );
		}
		if ( self::is_approved( $uid ) ) {
			return new WP_Error( 'wpav_user_approved', __( 'This account is approved. Remove the approval first.', 'wpav' ) );
		}
		if ( is_multisite() && is_super_admin( $uid ) ) {
			return new WP_Error( 'wpav_user_super', __( 'Network super admins cannot be locked here.', 'wpav' ) );
		}
		$key = $wpdb->get_blog_prefix() . 'capabilities';
		if ( ! get_user_meta( $uid, self::BLOCK_META, true ) ) {
			self::$internal = true;
			update_user_meta(
				$uid,
				self::BLOCK_META,
				array(
					'time'    => time(),
					'caps'    => self::caps_array( self::raw_meta( $uid, $key ) ),
					'finding' => (int) $fid,
					'reason'  => (string) $reason,
					'by'      => get_current_user_id(),
				)
			);
			update_user_meta( $uid, $key, array() );
			update_user_meta( $uid, $wpdb->get_blog_prefix() . 'user_level', 0 );
			self::$internal = false;
		}
		clean_user_cache( $uid );
		self::sign_out( $uid );
		WPAV_Logger::log( 'user_locked', sprintf( /* translators: %s: login */ __( 'Account "%s" was locked.', 'wpav' ), self::login_of( $uid ) ), 'high' );
		return true;
	}

	/**
	 * Unlocks an account and gives back its previous rights (approving it).
	 *
	 * @param int $uid User ID.
	 * @return true|WP_Error
	 */
	public static function unblock_account( $uid ) {
		global $wpdb;
		$uid   = (int) $uid;
		$block = get_user_meta( $uid, self::BLOCK_META, true );
		if ( ! is_array( $block ) ) {
			return new WP_Error( 'wpav_user_not_locked', __( 'This account is not locked.', 'wpav' ) );
		}
		$key            = $wpdb->get_blog_prefix() . 'capabilities';
		self::$internal = true;
		update_user_meta( $uid, $key, isset( $block['caps'] ) ? (array) $block['caps'] : array() );
		delete_user_meta( $uid, self::BLOCK_META );
		clean_user_cache( $uid );
		$user = new WP_User( $uid );
		$user->update_user_level_from_caps();
		self::$internal = false;
		if ( WPAV_Utils::is_privileged_user( $uid ) ) {
			self::approve( $uid, 'unblocked:' . get_current_user_id() );
		}
		WPAV_Logger::log( 'user_unlocked', sprintf( /* translators: %s: login */ __( 'Account "%s" was unlocked.', 'wpav' ), self::login_of( $uid ) ), 'medium' );
		return true;
	}

	/**
	 * Restores a deleted account from its quarantine copy (and approves it).
	 *
	 * @param int $qid Quarantine ID.
	 * @return int|WP_Error User ID.
	 */
	public static function restore_account( $qid ) {
		global $wpdb;
		$row = WPAV_Quarantine::get( $qid );
		if ( ! $row || 'user' !== $row['kind'] || ! in_array( $row['status'], array( 'quarantined', 'failed' ), true ) ) {
			return new WP_Error( 'wpav_q_missing', __( 'No saved copy of this account was found.', 'wpav' ) );
		}
		$data = WPAV_Quarantine::record_data( $row );
		if ( empty( $data['user']['user_login'] ) ) {
			return new WP_Error( 'wpav_q_decrypt', __( 'The saved copy could not be read.', 'wpav' ) );
		}
		$u = $data['user'];
		if ( username_exists( $u['user_login'] ) ) {
			return new WP_Error( 'wpav_user_exists', __( 'An account with this username already exists.', 'wpav' ) );
		}
		if ( ! empty( $u['user_email'] ) && email_exists( $u['user_email'] ) ) {
			return new WP_Error( 'wpav_user_exists', __( 'An account with this e-mail address already exists.', 'wpav' ) );
		}
		$columns = array( 'ID', 'user_login', 'user_pass', 'user_nicename', 'user_email', 'user_url', 'user_registered', 'user_activation_key', 'user_status', 'display_name' );
		$insert  = array_intersect_key( $u, array_flip( $columns ) );
		if ( $wpdb->get_var( $wpdb->prepare( "SELECT ID FROM {$wpdb->users} WHERE ID = %d", (int) $u['ID'] ) ) ) {
			unset( $insert['ID'] );
		}
		self::$internal = true;
		$ok             = $wpdb->insert( $wpdb->users, $insert );
		$new_id         = isset( $insert['ID'] ) ? (int) $insert['ID'] : (int) $wpdb->insert_id;
		if ( $ok && $new_id ) {
			foreach ( isset( $data['meta'] ) ? (array) $data['meta'] : array() as $m ) {
				$wpdb->insert(
					$wpdb->usermeta,
					array(
						'user_id'    => $new_id,
						'meta_key'   => $m['meta_key'], // phpcs:ignore WordPress.DB.SlowDBQuery
						'meta_value' => $m['meta_value'], // phpcs:ignore WordPress.DB.SlowDBQuery
					)
				);
			}
		}
		self::$internal = false;
		if ( ! $ok || ! $new_id ) {
			return new WP_Error( 'wpav_user_restore', __( 'The account could not be restored.', 'wpav' ) );
		}
		clean_user_cache( $new_id );
		if ( WPAV_Utils::is_privileged_user( $new_id ) ) {
			self::approve( $new_id, 'restored:' . get_current_user_id() );
		}
		WPAV_Quarantine::set_status( $qid, 'restored' );
		if ( $row['finding_id'] ) {
			WPAV_Findings::update(
				(int) $row['finding_id'],
				array(
					'status'       => 'resolved',
					'action_taken' => 'user_restored',
				)
			);
		}
		WPAV_Logger::log( 'user_restored', sprintf( /* translators: %s: login */ __( 'Account "%s" was restored from the quarantine.', 'wpav' ), $u['user_login'] ), 'medium' );
		return $new_id;
	}

	/**
	 * Gives an approved account back the roles it had when it was approved.
	 *
	 * @param int $uid User ID.
	 * @return bool Whether it is privileged again.
	 */
	public static function restore_rights( $uid ) {
		$approved = self::approved();
		if ( empty( $approved[ $uid ]['roles'] ) ) {
			return false;
		}
		clean_user_cache( $uid );
		$user           = new WP_User( $uid );
		self::$internal = true;
		foreach ( (array) $approved[ $uid ]['roles'] as $role ) {
			if ( get_role( $role ) && ! in_array( $role, (array) $user->roles, true ) ) {
				$user->add_role( $role );
			}
		}
		self::$internal = false;
		clean_user_cache( $uid );
		return WPAV_Utils::is_privileged_user( $uid );
	}

	/**
	 * Everything needed to restore a deleted account.
	 *
	 * @param int $uid User ID.
	 * @return array|null
	 */
	private static function snapshot( $uid ) {
		global $wpdb;
		$user = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->users} WHERE ID = %d", $uid ), ARRAY_A );
		if ( ! $user ) {
			return null;
		}
		$meta = $wpdb->get_results( $wpdb->prepare( "SELECT meta_key, meta_value FROM {$wpdb->usermeta} WHERE user_id = %d AND meta_key <> 'session_tokens'", $uid ), ARRAY_A );
		return array(
			'user'    => $user,
			'meta'    => $meta ? $meta : array(),
			'time'    => time(),
			'content' => self::content_count( $uid ),
		);
	}

	/* ------------------------------------------------------------------
	 * Audit (scans and the hourly check)
	 * ------------------------------------------------------------------ */

	/**
	 * Checks every account straight from the database, which also catches
	 * administrators inserted with SQL (no WordPress hooks run for those).
	 *
	 * @param int $scan_id Scan ID (0 for the hourly check).
	 */
	public static function audit( $scan_id = 0 ) {
		global $wpdb;
		$status = self::list_status();
		if ( 'empty' === $status ) {
			self::baseline_on_activation();
			$status = self::list_status();
		}
		$priv = self::privileged_ids();

		if ( 'ok' !== $status ) {
			$logins = array_map( array( __CLASS__, 'login_of' ), array_keys( $priv ) );
			WPAV_Scanner::record(
				array(
					'type'      => 'user_unapproved',
					'severity'  => 'high',
					'path'      => '',
					'file_hash' => 'approved-list',
					'title'     => __( 'The list of approved administrators must be confirmed again', 'wpav' ),
					'details'   => array(
						'accounts' => $logins,
						'advice'   => __( 'The list of approved administrator accounts no longer matches its signature. This happens when the security keys in wp-config.php were changed, or when someone edited the database. Until you confirm the list in WPAV → Users, unknown administrators are only reported, not removed.', 'wpav' ),
					),
					'ai'        => false,
				)
			);
			WPAV_Notifier::alert(
				'users',
				__( 'Please confirm your administrator accounts', 'wpav' ),
				__( 'The list of approved administrator accounts could not be verified (the security keys changed, or the database was edited). Until you confirm the list in WPAV → Users, unknown administrators are only reported.', 'wpav' ),
				array( __( 'Administrator-level accounts', 'wpav' ) => implode( ', ', $logins ) ),
				array(
					'severity' => 'high',
					'button'   => array( __( 'Confirm accounts', 'wpav' ), WPAV_Utils::admin_url( 'users' ) ),
					'throttle' => 'approved-list-invalid',
					'ttl'      => DAY_IN_SECONDS,
				)
			);
		} else {
			$approved   = self::approved();
			$unapproved = array_diff( array_keys( $priv ), array_keys( $approved ) );
			$mode       = self::volume_mode( count( $unapproved ) );
			if ( 'flood' === $mode ) {
				self::report_flood( $unapproved );
			} else {
				foreach ( $unapproved as $uid ) {
					self::handle( (int) $uid, array( 'events' => array( 'audit' ) ), $mode );
				}
			}

			// Approved accounts changed outside WordPress (database edits).
			$gone = array();
			foreach ( $approved as $uid => $a ) {
				$row = self::user_row( $uid );
				if ( ! $row ) {
					$gone[] = $uid;
					continue;
				}
				if ( ! isset( $priv[ $uid ] ) && ! get_user_meta( $uid, self::BLOCK_META, true ) ) {
					self::record_tamper(
						$uid,
						'demoted',
						/* translators: %s: login */
						sprintf( __( 'Administrator "%s" lost its administrator rights outside WordPress', 'wpav' ), $row['user_login'] ),
						array( 'roles_before' => isset( $a['roles'] ) ? $a['roles'] : array() ),
						__( 'If nobody in your team did this, restore its rights in WPAV → Findings.', 'wpav' )
					);
				} elseif ( strtolower( $row['user_email'] ) !== strtolower( $a['email'] ) || $row['user_login'] !== $a['login'] ) {
					self::record_tamper(
						$uid,
						'changed',
						/* translators: %s: login */
						sprintf( __( 'Login or e-mail of administrator "%s" was changed outside WordPress', 'wpav' ), $a['login'] ),
						array(
							'old_login' => $a['login'],
							'new_login' => $row['user_login'],
							'old_email' => $a['email'],
							'new_email' => $row['user_email'],
						),
						/* translators: 1: old e-mail, 2: new e-mail */
						sprintf( __( 'E-mail: %1$s → %2$s. If this was not you, change the e-mail back and reset the password.', 'wpav' ), $a['email'], $row['user_email'] )
					);
				}
			}
			if ( $gone ) {
				$users = self::approved();
				foreach ( $gone as $uid ) {
					unset( $users[ $uid ] );
				}
				self::save_list( $users );
			}
		}

		// Accounts deleted or locked above are gone from the list now; checking
		// the old list would report them as "hidden".
		$priv = self::privileged_ids();
		self::check_hidden( $priv );

		// Application passwords of privileged accounts.
		if ( class_exists( 'WP_Application_Passwords' ) ) {
			foreach ( array_keys( $priv ) as $uid ) {
				$items = WP_Application_Passwords::get_user_application_passwords( $uid );
				if ( ! $items ) {
					continue;
				}
				$list = array();
				foreach ( $items as $item ) {
					$list[] = array(
						'name'      => $item['name'],
						'created'   => (int) $item['created'],
						'last_used' => (int) $item['last_used'],
						'last_ip'   => (string) $item['last_ip'],
					);
				}
				WPAV_Scanner::record(
					array(
						'type'      => 'app_password',
						'severity'  => WPAV_Settings::get( 'harden_app_passwords' ) ? 'low' : 'medium',
						'path'      => '',
						'file_hash' => 'app-' . $uid . '-' . count( $items ),
						/* translators: 1: count, 2: login */
						'title'     => sprintf( _n( '%1$d application password for administrator "%2$s"', '%1$d application passwords for administrator "%2$s"', count( $items ), 'wpav' ), count( $items ), self::login_of( $uid ) ),
						'details'   => array(
							'user_id'   => $uid,
							'passwords' => $list,
							'advice'    => __( 'Application passwords allow API access without the normal login. Revoke the ones you do not use in Users → Profile → Application Passwords.', 'wpav' ),
						),
						'ai'        => false,
					)
				);
			}
		}

		// Predictable usernames.
		foreach ( array_keys( $priv ) as $uid ) {
			$login = strtolower( self::login_of( $uid ) );
			if ( in_array( $login, array( 'admin', 'administrator', 'root', 'test', 'webmaster' ), true ) ) {
				WPAV_Scanner::record(
					array(
						'type'      => 'admin_username',
						'severity'  => 'low',
						'path'      => '',
						'file_hash' => 'login-' . $uid,
						/* translators: %s: login */
						'title'     => sprintf( __( 'Administrator uses the easily guessed username "%s"', 'wpav' ), $login ),
						'details'   => array(
							'user_id' => $uid,
							'advice'  => __( 'Attackers try this username first. Create a new administrator with a unique username, sign in with it, then delete this account and assign its content to the new one.', 'wpav' ),
						),
						'ai'        => false,
					)
				);
			}
		}
		update_option( 'wpav_users_audited', time(), false );
	}

	/**
	 * Accounts that exist in the database but are hidden from WordPress user
	 * lists (malware filters user queries to hide its administrator).
	 *
	 * @param array $priv Privileged accounts (ID => caps).
	 */
	private static function check_hidden( array $priv ) {
		$ids = array();
		foreach ( $priv as $uid => $caps ) {
			if ( array( 'super_admin' => true ) !== $caps ) {
				$ids[] = (int) $uid;
			}
		}
		if ( ! $ids ) {
			return;
		}
		$visible = array_map(
			'intval',
			(array) get_users(
				array(
					'include'     => $ids,
					'fields'      => 'ID',
					'number'      => count( $ids ) + 5,
					'count_total' => false,
				)
			)
		);
		foreach ( array_diff( $ids, $visible ) as $uid ) {
			$res = WPAV_Scanner::record(
				array(
					'type'      => 'user_hidden',
					'severity'  => 'critical',
					'path'      => '',
					'file_hash' => 'hidden-' . $uid,
					/* translators: %s: login */
					'title'     => sprintf( __( 'Administrator "%s" is hidden from the WordPress user list', 'wpav' ), self::login_of( $uid ) ),
					'details'   => array_merge(
						self::describe( $uid ),
						array( 'advice' => __( 'Some code on the site filters the user list so this account does not show up. Hidden administrators are a classic sign of a backdoor. Run a full scan; delete the account here if you do not know it.', 'wpav' ) )
					),
					'ai'        => false,
				)
			);
			if ( $res && 'new' === $res['state'] ) {
				WPAV_Notifier::alert(
					'users',
					__( 'Hidden administrator account found', 'wpav' ),
					/* translators: %s: login */
					sprintf( __( 'The administrator account "%s" exists in the database but is hidden from the WordPress user list. This is a classic sign of a backdoor.', 'wpav' ), self::login_of( $uid ) ),
					self::user_facts( $uid ),
					array(
						'severity' => 'critical',
						'advice'   => array( self::advice() ),
						'button'   => array( __( 'Open WPAV', 'wpav' ), WPAV_Utils::admin_url( 'users' ) ),
					)
				);
			}
		}
	}

	/* ------------------------------------------------------------------
	 * Decisions from the admin screens
	 * ------------------------------------------------------------------ */

	/**
	 * Whether the current user may make account decisions.
	 *
	 * @return bool
	 */
	public static function current_user_can_decide() {
		if ( ! current_user_can( 'promote_users' ) && ! current_user_can( 'manage_options' ) ) {
			return false;
		}
		return 'ok' === self::list_status() ? self::is_approved( get_current_user_id() ) : current_user_can( 'manage_options' );
	}

	/**
	 * Action on an account (from a finding or the Users screen).
	 *
	 * @param int    $uid    User ID.
	 * @param string $action approve|unapprove|delete|block|unblock|rights.
	 * @param int    $fid    Finding ID (optional).
	 * @return array|WP_Error { message }
	 */
	public static function account_action( $uid, $action, $fid = 0 ) {
		$uid = (int) $uid;
		if ( ! self::current_user_can_decide() ) {
			return new WP_Error( 'wpav_forbidden', __( 'Only an approved administrator can make this decision.', 'wpav' ) );
		}
		$me = get_current_user_id();
		switch ( $action ) {
			case 'approve':
				if ( 'ok' !== self::list_status() ) {
					return new WP_Error( 'wpav_list', __( 'Confirm the list of administrators first (WPAV → Users).', 'wpav' ) );
				}
				if ( get_user_meta( $uid, self::BLOCK_META, true ) ) {
					$res = self::unblock_account( $uid );
					if ( is_wp_error( $res ) ) {
						return $res;
					}
				}
				if ( ! WPAV_Utils::is_privileged_user( $uid ) ) {
					return new WP_Error( 'wpav_not_admin', __( 'This account has no administrator-level rights.', 'wpav' ) );
				}
				self::approve( $uid, 'admin:' . $me );
				self::close_findings( $uid, 'approved' );
				WPAV_Logger::log( 'user_approved', sprintf( /* translators: 1: login, 2: approver */ __( 'Account "%1$s" was approved by %2$s.', 'wpav' ), self::login_of( $uid ), self::login_of( $me ) ), 'medium' );
				return array( 'message' => __( 'The account is approved.', 'wpav' ) );

			case 'unapprove':
				if ( $uid === $me ) {
					return new WP_Error( 'wpav_user_self', __( 'You cannot remove your own approval.', 'wpav' ) );
				}
				self::unapprove( $uid );
				WPAV_Logger::log( 'user_unapproved', sprintf( /* translators: %s: login */ __( 'The approval of "%s" was removed.', 'wpav' ), self::login_of( $uid ) ), 'medium' );
				return array( 'message' => __( 'The approval was removed. If the account keeps administrator rights, WPAV will treat it as unauthorized.', 'wpav' ) );

			case 'delete':
				$res = self::delete_account( $uid, $fid, __( 'Deleted by an administrator in WPAV', 'wpav' ) );
				if ( is_wp_error( $res ) ) {
					return $res;
				}
				self::close_findings( $uid, 'deleted', $res );
				return array( 'message' => __( 'The account was deleted. A copy is kept in the quarantine.', 'wpav' ) );

			case 'block':
				if ( $uid === $me ) {
					return new WP_Error( 'wpav_user_self', __( 'You cannot lock your own account.', 'wpav' ) );
				}
				$res = self::block_account( $uid, $fid, __( 'Locked by an administrator in WPAV', 'wpav' ) );
				if ( is_wp_error( $res ) ) {
					return $res;
				}
				self::close_findings( $uid, 'blocked' );
				return array( 'message' => __( 'The account was locked and signed out.', 'wpav' ) );

			case 'unblock':
				$res = self::unblock_account( $uid );
				if ( is_wp_error( $res ) ) {
					return $res;
				}
				self::close_findings( $uid, 'unblocked' );
				return array( 'message' => __( 'The account was unlocked and its rights restored.', 'wpav' ) );

			case 'rights':
				if ( ! self::restore_rights( $uid ) ) {
					return new WP_Error( 'wpav_rights', __( 'The previous rights could not be restored.', 'wpav' ) );
				}
				return array( 'message' => __( 'The account has its administrator rights again.', 'wpav' ) );
		}
		return new WP_Error( 'wpav_action', __( 'Unknown action.', 'wpav' ) );
	}

	/**
	 * Action requested on a user finding.
	 *
	 * @param array  $f      Finding.
	 * @param string $action approve|delete|block|unblock|restore|rights|accept.
	 * @return array|WP_Error
	 */
	public static function finding_action( array $f, $action ) {
		$d   = WPAV_Utils::unjson( $f['details'] );
		$uid = isset( $d['user_id'] ) ? (int) $d['user_id'] : 0;
		$fid = (int) $f['id'];
		if ( ! self::current_user_can_decide() ) {
			return new WP_Error( 'wpav_forbidden', __( 'Only an approved administrator can make this decision.', 'wpav' ) );
		}
		switch ( $action ) {
			case 'restore':
				$qid = isset( $d['quarantine_id'] ) ? (int) $d['quarantine_id'] : 0;
				$res = $qid ? self::restore_account( $qid ) : new WP_Error( 'wpav_q_missing', __( 'No saved copy of this account was found.', 'wpav' ) );
				if ( is_wp_error( $res ) ) {
					return $res;
				}
				WPAV_Findings::update(
					$fid,
					array(
						'status'       => 'resolved',
						'action_taken' => 'user_restored',
					)
				);
				return array( 'message' => __( 'The account was restored and approved.', 'wpav' ) );

			case 'accept':
				if ( $uid && self::user_row( $uid ) ) {
					if ( WPAV_Utils::is_privileged_user( $uid ) ) {
						self::approve( $uid, 'refresh' );
					} else {
						self::unapprove( $uid );
					}
				}
				WPAV_Findings::update(
					$fid,
					array(
						'status'       => 'resolved',
						'action_taken' => 'accepted',
					)
				);
				return array( 'message' => __( 'The change was accepted.', 'wpav' ) );

			case 'rights':
				$res = self::account_action( $uid, 'rights', $fid );
				if ( ! is_wp_error( $res ) ) {
					WPAV_Findings::update(
						$fid,
						array(
							'status'       => 'resolved',
							'action_taken' => 'rights_restored',
						)
					);
				}
				return $res;
		}
		if ( ! $uid ) {
			return new WP_Error( 'wpav_action', __( 'This finding is not about a single account.', 'wpav' ) );
		}
		return self::account_action( $uid, $action, $fid );
	}

	/**
	 * Closes the open findings about an account after a decision.
	 *
	 * @param int    $uid    User ID.
	 * @param string $how    approved|deleted|blocked|unblocked.
	 * @param int    $qid    Quarantine ID (deleted accounts).
	 */
	private static function close_findings( $uid, $how, $qid = 0 ) {
		global $wpdb;
		$table = WPAV_Findings::table();
		$ids   = $wpdb->get_col( $wpdb->prepare( "SELECT id FROM {$table} WHERE file_hash IN (%s, %s) AND type IN ('user_unapproved','user_violation','user_hidden') AND status IN ('open','quarantined')", 'user-' . (int) $uid, 'hidden-' . (int) $uid ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$map   = array(
			'approved'  => array( 'ignored', 'approved' ),
			'deleted'   => array( 'deleted', 'deleted' ),
			'blocked'   => array( 'quarantined', 'blocked' ),
			'unblocked' => array( 'ignored', 'approved' ),
		);
		foreach ( (array) $ids as $id ) {
			$update = array(
				'status'       => $map[ $how ][0],
				'action_taken' => $map[ $how ][1],
			);
			if ( $qid ) {
				$f                 = WPAV_Findings::get( $id );
				$update['details'] = array_merge( WPAV_Utils::unjson( $f['details'] ), array( 'quarantine_id' => (int) $qid ) );
			}
			WPAV_Findings::update( (int) $id, $update );
		}
	}

	/**
	 * Data for the Users screen.
	 *
	 * @return array
	 */
	public static function overview() {
		$priv     = self::privileged_ids();
		$approved = self::approved();
		$review   = self::review_ids();
		$rows     = array();
		foreach ( array_keys( $priv ) as $uid ) {
			$row = self::user_row( $uid );
			if ( ! $row ) {
				continue;
			}
			$state = isset( $approved[ $uid ] ) ? 'approved' : ( in_array( $uid, $review, true ) ? 'review' : 'unapproved' );
			$rows[] = array_merge(
				self::describe( $uid ),
				array(
					'state'    => $state,
					'approval' => isset( $approved[ $uid ] ) ? $approved[ $uid ] : null,
					'current'  => get_current_user_id() === $uid,
					'apps'     => class_exists( 'WP_Application_Passwords' ) ? count( (array) WP_Application_Passwords::get_user_application_passwords( $uid ) ) : 0,
				)
			);
		}
		$locked = array();
		foreach ( get_users(
			array(
				'meta_key' => self::BLOCK_META, // phpcs:ignore WordPress.DB.SlowDBQuery
				'number'   => 100,
			)
		) as $user ) {
			$locked[] = array_merge( self::describe( $user->ID ), array( 'lock' => get_user_meta( $user->ID, self::BLOCK_META, true ) ) );
		}
		$recent = array();
		foreach ( get_users(
			array(
				'orderby'    => 'registered',
				'order'      => 'DESC',
				'number'     => 25,
				'date_query' => array(
					array(
						'after'  => '30 days ago',
						'column' => 'user_registered',
					),
				),
			)
		) as $user ) {
			$recent[] = self::describe( $user->ID );
		}
		return array(
			'status'     => self::list_status(),
			'enforcing'  => self::enforcing(),
			'action'     => WPAV_Settings::get( 'user_action' ),
			'privileged' => $rows,
			'locked'     => $locked,
			'recent'     => $recent,
			'audited'    => (int) get_option( 'wpav_users_audited', 0 ),
		);
	}

	/* ------------------------------------------------------------------
	 * Helpers
	 * ------------------------------------------------------------------ */

	/**
	 * Accounts with administrator-level rights, read straight from the
	 * database so filters added by malware cannot hide them.
	 *
	 * @return array user ID => caps
	 */
	public static function privileged_ids() {
		global $wpdb;
		$names = array_values( array_unique( array_merge( WPAV_Utils::privileged_roles(), WPAV_Utils::dangerous_caps() ) ) );
		$args  = array( $wpdb->get_blog_prefix() . 'capabilities' );
		foreach ( $names as $name ) {
			$args[] = '%' . $wpdb->esc_like( '"' . $name . '"' ) . '%';
		}
		$likes = implode( ' OR ', array_fill( 0, count( $names ), 'm.meta_value LIKE %s' ) );
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT m.user_id, m.meta_value FROM {$wpdb->usermeta} m INNER JOIN {$wpdb->users} u ON u.ID = m.user_id WHERE m.meta_key = %s AND ({$likes})", $args ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$out   = array();
		foreach ( (array) $rows as $row ) {
			$caps = self::caps_array( $row['meta_value'] );
			if ( WPAV_Utils::caps_are_privileged( $caps ) ) {
				$out[ (int) $row['user_id'] ] = $caps;
			}
		}
		if ( is_multisite() ) {
			foreach ( (array) get_super_admins() as $login ) {
				$user = get_user_by( 'login', $login );
				if ( $user && ! isset( $out[ (int) $user->ID ] ) ) {
					$out[ (int) $user->ID ] = array( 'super_admin' => true );
				}
			}
		}
		ksort( $out );
		return $out;
	}

	/**
	 * Which meta keys the guard watches.
	 *
	 * @param string $meta_key Key.
	 * @return string caps|level|''
	 */
	private static function guarded_key( $meta_key ) {
		global $wpdb;
		$prefix = $wpdb->get_blog_prefix();
		if ( $prefix . 'capabilities' === $meta_key ) {
			return 'caps';
		}
		if ( $prefix . 'user_level' === $meta_key ) {
			return 'level';
		}
		return '';
	}

	/**
	 * Raw meta value straight from the database.
	 *
	 * @param int    $uid User ID.
	 * @param string $key Key.
	 * @return string|null
	 */
	private static function raw_meta( $uid, $key ) {
		global $wpdb;
		return $wpdb->get_var( $wpdb->prepare( "SELECT meta_value FROM {$wpdb->usermeta} WHERE user_id = %d AND meta_key = %s LIMIT 1", $uid, $key ) );
	}

	/**
	 * Capabilities array from a raw or unserialised value.
	 *
	 * @param mixed $raw Value.
	 * @return array
	 */
	private static function caps_array( $raw ) {
		$value = is_array( $raw ) ? $raw : WPAV_Utils::unserialize_safe( $raw );
		return is_array( $value ) ? $value : array();
	}

	/**
	 * Dangerous capabilities granted by a capabilities array (roles expanded).
	 *
	 * @param array $caps Capabilities meta.
	 * @return string[]
	 */
	private static function granted( array $caps ) {
		$roles     = wp_roles()->roles;
		$dangerous = WPAV_Utils::dangerous_caps();
		$out       = array();
		foreach ( $caps as $key => $on ) {
			if ( ! $on ) {
				continue;
			}
			if ( isset( $roles[ $key ] ) ) {
				foreach ( (array) $roles[ $key ]['capabilities'] as $cap => $grant ) {
					if ( $grant && in_array( $cap, $dangerous, true ) ) {
						$out[ $cap ] = true;
					}
				}
			} elseif ( in_array( $key, $dangerous, true ) ) {
				$out[ $key ] = true;
			}
		}
		return array_keys( $out );
	}

	/**
	 * Role slugs of an account (from the database).
	 *
	 * @param int $uid User ID.
	 * @return string[]
	 */
	private static function roles_of( $uid ) {
		global $wpdb;
		$caps = self::caps_array( self::raw_meta( $uid, $wpdb->get_blog_prefix() . 'capabilities' ) );
		return array_values( array_intersect( array_keys( array_filter( $caps ) ), array_keys( wp_roles()->roles ) ) );
	}

	/**
	 * User row straight from the database.
	 *
	 * @param int $uid User ID.
	 * @return array|null
	 */
	private static function user_row( $uid ) {
		global $wpdb;
		if ( ! $uid ) {
			return null;
		}
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT ID, user_login, user_email, user_registered, display_name FROM {$wpdb->users} WHERE ID = %d", $uid ), ARRAY_A );
		return $row ? $row : null;
	}

	/**
	 * Login name of an account.
	 *
	 * @param int $uid User ID.
	 * @return string
	 */
	public static function login_of( $uid ) {
		$row = self::user_row( (int) $uid );
		return $row ? $row['user_login'] : '#' . (int) $uid;
	}

	/**
	 * Posts, pages, products, media, ... owned by an account.
	 *
	 * @param int $uid User ID.
	 * @return int
	 */
	private static function content_count( $uid ) {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_author = %d AND post_type NOT IN ('revision','nav_menu_item','customize_changeset','oembed_cache','user_request','wp_global_styles') AND post_status NOT IN ('auto-draft','trash')", $uid ) );
	}

	/**
	 * Whether an account creation came from a suspicious place: code in the
	 * uploads folder, an unknown PHP script, or unknown files on the stack.
	 *
	 * @param string   $script   Relative path of the executed script.
	 * @param string[] $suspects Non-core files on the call stack.
	 * @return string uploads|script|stack|''
	 */
	private static function suspicious_origin( $script, array $suspects ) {
		$uploads = wp_get_upload_dir();
		$uploads = isset( $uploads['basedir'] ) ? trailingslashit( WPAV_Utils::rel_path( $uploads['basedir'] ) ) : '';
		foreach ( array_filter( array_merge( array( $script ), $suspects ) ) as $file ) {
			if ( $uploads && 0 === strpos( $file, $uploads ) ) {
				return 'uploads';
			}
		}
		if ( $script && ! WPAV_Utils::is_core_entry_script( $script ) && ! self::in_extension_dir( $script ) ) {
			return 'script';
		}
		foreach ( $suspects as $file ) {
			if ( ! self::in_extension_dir( $file ) ) {
				return 'stack';
			}
		}
		return '';
	}

	/**
	 * Whether a file belongs to a plugin, must-use plugin or theme folder.
	 *
	 * @param string $rel Relative path.
	 * @return bool
	 */
	private static function in_extension_dir( $rel ) {
		$dirs = array( WP_PLUGIN_DIR, get_theme_root() );
		if ( defined( 'WPMU_PLUGIN_DIR' ) ) {
			$dirs[] = WPMU_PLUGIN_DIR;
		}
		foreach ( $dirs as $dir ) {
			$prefix = trailingslashit( WPAV_Utils::rel_path( $dir ) );
			if ( 0 === strpos( $rel, $prefix ) && strlen( $rel ) > strlen( $prefix ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Facts about an account for findings and the Users screen.
	 *
	 * @param int $uid User ID.
	 * @return array
	 */
	public static function describe( $uid ) {
		$row    = self::user_row( $uid );
		$roles  = self::roles_of( $uid );
		$names  = array();
		$wp     = wp_roles()->role_names;
		foreach ( $roles as $role ) {
			$names[] = isset( $wp[ $role ] ) ? translate_user_role( $wp[ $role ] ) : $role;
		}
		$origin = get_user_meta( $uid, self::ORIGIN_META, true );
		$login  = get_user_meta( $uid, self::LOGIN_META, true );
		return array(
			'user_id'    => (int) $uid,
			'login'      => $row ? $row['user_login'] : '',
			'email'      => $row ? $row['user_email'] : '',
			'name'       => $row ? $row['display_name'] : '',
			'registered' => $row ? $row['user_registered'] : '',
			'roles'      => $roles,
			'role_names' => $names,
			'origin'     => is_array( $origin ) ? $origin : null,
			'last_login' => is_array( $login ) ? $login : null,
			'content'    => self::content_count( $uid ),
		);
	}

	/**
	 * Account facts for e-mails.
	 *
	 * @param int        $uid    User ID.
	 * @param array|null $origin Origin data.
	 * @return array label => value
	 */
	private static function user_facts( $uid, $origin = null ) {
		$d      = self::describe( $uid );
		$origin = $origin ? $origin : $d['origin'];
		$facts  = array(
			__( 'Account', 'wpav' ) => $d['login'] . ( $d['email'] ? ' (' . $d['email'] . ')' : '' ),
			__( 'Role', 'wpav' )    => $d['role_names'] ? implode( ', ', $d['role_names'] ) : '—',
			__( 'Created', 'wpav' ) => WPAV_Utils::local_time( $d['registered'] ),
		);
		if ( is_array( $origin ) ) {
			$facts[ __( 'Created from', 'wpav' ) ] = self::creator_label( $origin );
		}
		return $facts;
	}

	/**
	 * "IP 1.2.3.4 via wp-content/uploads/x.php" style label.
	 *
	 * @param array $origin Origin data.
	 * @return string
	 */
	public static function creator_label( array $origin ) {
		$parts = array();
		if ( ! empty( $origin['by'] ) ) {
			$parts[] = sprintf( /* translators: %s: login */ __( 'user %s', 'wpav' ), self::login_of( (int) $origin['by'] ) );
		}
		if ( ! empty( $origin['ip'] ) ) {
			$parts[] = 'IP ' . $origin['ip'];
		}
		if ( ! empty( $origin['context'] ) ) {
			$parts[] = $origin['context'];
		}
		if ( ! empty( $origin['script'] ) ) {
			$parts[] = $origin['script'];
		}
		if ( ! empty( $origin['suspects'] ) ) {
			$parts[] = sprintf( /* translators: %s: files */ __( 'code in %s', 'wpav' ), implode( ', ', array_slice( (array) $origin['suspects'], 0, 3 ) ) );
		}
		return $parts ? implode( ' · ', $parts ) : __( 'unknown', 'wpav' );
	}

	/**
	 * "login (email)" list.
	 *
	 * @param int[] $ids IDs.
	 * @return string
	 */
	private static function describe_list( array $ids ) {
		$out = array();
		foreach ( $ids as $uid ) {
			$d     = self::describe( $uid );
			$out[] = $d['login'] . ' (' . $d['email'] . ( $d['role_names'] ? ', ' . implode( ', ', $d['role_names'] ) : '' ) . ')';
		}
		return implode( "\n", $out );
	}

	/**
	 * Plain description of the events.
	 *
	 * @param string[] $events Events.
	 * @return string
	 */
	private static function events_text( array $events ) {
		$labels = array(
			'register'   => __( 'when the account was created', 'wpav' ),
			'escalation' => __( 'when code tried to give it administrator rights', 'wpav' ),
			'backdoor'   => __( 'the account was created by code in a suspicious location', 'wpav' ),
			'login'      => __( 'when it tried to sign in', 'wpav' ),
			'session'    => __( 'while it was signed in', 'wpav' ),
			'audit'      => __( 'by the scheduled account check', 'wpav' ),
		);
		$out = array();
		foreach ( $events as $event ) {
			if ( isset( $labels[ $event ] ) ) {
				$out[] = $labels[ $event ];
			}
		}
		return $out ? ucfirst( implode( '; ', $out ) ) : '—';
	}

	/**
	 * Why no automatic action was taken.
	 *
	 * @param string $note Note.
	 * @return string
	 */
	private static function note_text( $note ) {
		$notes = array(
			'setting'     => __( '(Settings: unauthorized accounts are reported only.)', 'wpav' ),
			'list'        => __( '(The list of approved administrators must be confirmed first.)', 'wpav' ),
			'review'      => __( '(The account waits for your review.)', 'wpav' ),
			'super_admin' => __( '(Network super admins are never changed automatically.)', 'wpav' ),
			'flood'       => __( '(Too many accounts at once: probably a changed role. Check WPAV → Findings.)', 'wpav' ),
			'role'        => __( '(Its role was given administrator capabilities. Restore the role in WPAV → Findings.)', 'wpav' ),
		);
		return isset( $notes[ $note ] ) ? $notes[ $note ] : '';
	}

	/**
	 * Standard advice after an account incident.
	 *
	 * @return string
	 */
	private static function advice() {
		return __( 'An account that nobody approved usually means the attacker still has a way in: a hidden backdoor file, a stolen password or access to the database. Run a full scan now, change the database password at your host, and rotate the WordPress security keys (WPAV → Tools).', 'wpav' );
	}
}

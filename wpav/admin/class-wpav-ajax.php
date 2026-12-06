<?php
/**
 * AJAX endpoints of the admin screens, the background scan loop and the
 * health-check ping.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * AJAX.
 */
class WPAV_Ajax {

	/**
	 * Registers the endpoints.
	 */
	public static function init() {
		$admin = array(
			'scan_start',
			'scan_step',
			'scan_cancel',
			'finding_action',
			'finding_bulk',
			'finding_detail',
			'user_action',
			'users_confirm',
			'quarantine_action',
			'quarantine_view',
			'ai_test',
			'ai_remove_key',
			'tool',
			'unlock_ip',
			'dismiss',
			'checklist',
			'log_clear',
		);
		foreach ( $admin as $name ) {
			add_action( 'wp_ajax_wpav_' . $name, array( __CLASS__, $name ) );
		}
		// Background scan steps (loopback, no user) and the health check.
		add_action( 'wp_ajax_wpav_bg_step', array( __CLASS__, 'bg_step' ) );
		add_action( 'wp_ajax_nopriv_wpav_bg_step', array( __CLASS__, 'bg_step' ) );
		add_action( 'wp_ajax_wpav_ping', array( __CLASS__, 'ping' ) );
		add_action( 'wp_ajax_nopriv_wpav_ping', array( __CLASS__, 'ping' ) );
	}

	/**
	 * Checks the nonce and capability.
	 *
	 * @param bool $edit Requires an approved administrator.
	 */
	private static function guard( $edit = true ) {
		if ( ! check_ajax_referer( 'wpav_admin', 'nonce', false ) ) {
			wp_send_json_error( array( 'message' => __( 'Your session expired. Please reload the page.', 'wpav' ) ), 403 );
		}
		if ( ! current_user_can( WPAV_Admin::CAP ) ) {
			wp_send_json_error( array( 'message' => __( 'You do not have permission to do this.', 'wpav' ) ), 403 );
		}
		if ( $edit && ! WPAV_Admin::can_edit() ) {
			wp_send_json_error( array( 'message' => __( 'Only an approved administrator can do this.', 'wpav' ) ), 403 );
		}
	}

	/**
	 * Integer from the request.
	 *
	 * @param string $key Key.
	 * @return int
	 */
	private static function int( $key ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified in guard().
		return isset( $_POST[ $key ] ) ? (int) $_POST[ $key ] : 0;
	}

	/**
	 * Key-like string from the request.
	 *
	 * @param string $key Key.
	 * @return string
	 */
	private static function key( $key ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified in guard().
		return isset( $_POST[ $key ] ) ? sanitize_key( wp_unslash( $_POST[ $key ] ) ) : '';
	}

	/**
	 * Sends the result of an action.
	 *
	 * @param array|WP_Error $result Result.
	 * @param array          $extra  Extra data.
	 */
	private static function respond( $result, array $extra = array() ) {
		if ( is_wp_error( $result ) ) {
			wp_send_json_error( array_merge( array( 'message' => $result->get_error_message() ), $extra ) );
		}
		wp_send_json_success( array_merge( is_array( $result ) ? $result : array(), $extra ) );
	}

	/* ------------------------------------------------------------------
	 * Scans
	 * ------------------------------------------------------------------ */

	/**
	 * Starts a full scan.
	 */
	public static function scan_start() {
		self::guard();
		$state = WPAV_Scanner::start( 'manual' );
		if ( is_wp_error( $state ) && ! WPAV_Scanner::is_running() ) {
			self::respond( $state );
		}
		// If the browser is closed, scheduled steps finish the scan.
		if ( ! wp_next_scheduled( 'wpav_scan_continue' ) ) {
			wp_schedule_single_event( time() + 90, 'wpav_scan_continue' );
		}
		wp_send_json_success( array( 'progress' => WPAV_Scanner::progress() ) );
	}

	/**
	 * Runs one step of the scan (the open dashboard drives the scan).
	 */
	public static function scan_step() {
		self::guard( false );
		if ( WPAV_Scanner::is_running() ) {
			if ( function_exists( 'session_write_close' ) ) {
				session_write_close();
			}
			WPAV_Scanner::step( 12 );
		}
		$progress = WPAV_Scanner::progress();
		$out      = array( 'progress' => $progress );
		if ( empty( $progress['running'] ) ) {
			$out['summary'] = get_option( WPAV_Scanner::LAST );
			$out['health']  = WPAV_Health::score();
		}
		wp_send_json_success( $out );
	}

	/**
	 * Cancels the scan.
	 */
	public static function scan_cancel() {
		self::guard();
		WPAV_Scanner::cancel();
		wp_send_json_success( array( 'progress' => WPAV_Scanner::progress() ) );
	}

	/**
	 * Background step (loopback from WPAV itself).
	 */
	public static function bg_step() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$token  = isset( $_REQUEST['token'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['token'] ) ) : '';
		$expect = hash_hmac( 'sha256', 'wpav_bg_step', (string) get_option( 'wpav_bg_token' ) );
		if ( ! get_option( 'wpav_bg_token' ) || ! hash_equals( $expect, $token ) ) {
			wp_die( '', '', array( 'response' => 403 ) );
		}
		if ( function_exists( 'fastcgi_finish_request' ) ) {
			fastcgi_finish_request();
		}
		WPAV_Cron::work();
		wp_die( '', '', array( 'response' => 200 ) );
	}

	/**
	 * Health-check endpoint (WordPress, plugins and theme loaded fine).
	 */
	public static function ping() {
		wp_send_json_success( array( 'ok' => true ) );
	}

	/* ------------------------------------------------------------------
	 * Findings
	 * ------------------------------------------------------------------ */

	/**
	 * Action on one finding.
	 */
	public static function finding_action() {
		self::guard();
		$action = self::key( 'act' );
		$id     = self::int( 'id' );
		if ( 'analyze' === $action ) {
			$res = WPAV_AI::analyze_finding( $id, true );
			if ( ! is_wp_error( $res ) ) {
				$res = array(
					/* translators: 1: verdict, 2: confidence */
					'message' => sprintf( __( 'Claude\'s verdict: %1$s (%2$d%% confidence).', 'wpav' ), $res['verdict'], $res['confidence'] ),
				);
			}
		} else {
			$res = WPAV_Remediation::apply( $id, $action, false );
		}
		$f = WPAV_Findings::get( $id );
		self::respond( $res, array( 'row' => $f ? self::row_html( $f ) : '' ) );
	}

	/**
	 * Action on several findings.
	 */
	public static function finding_bulk() {
		self::guard();
		$action = self::key( 'act' );
		if ( ! in_array( $action, array( 'quarantine', 'ignore', 'restore', 'analyze', 'reopen' ), true ) ) {
			wp_send_json_error( array( 'message' => __( 'Unknown action.', 'wpav' ) ) );
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified in guard().
		$ids  = isset( $_POST['ids'] ) ? array_slice( array_map( 'intval', (array) $_POST['ids'] ), 0, 100 ) : array();
		$ok   = 0;
		$errs = array();
		$end  = microtime( true ) + 50;
		foreach ( $ids as $id ) {
			if ( microtime( true ) > $end ) {
				$errs[] = __( 'Time limit reached; run the action again for the rest.', 'wpav' );
				break;
			}
			$f = WPAV_Findings::get( $id );
			if ( ! $f || ! array_key_exists( $action, WPAV_Admin::finding_actions( $f ) ) ) {
				continue; // Not applicable to this finding.
			}
			$res = 'analyze' === $action ? WPAV_AI::analyze_finding( $id, true ) : WPAV_Remediation::apply( $id, $action, false );
			if ( is_wp_error( $res ) ) {
				$errs[] = $f['path'] ? $f['path'] . ': ' . $res->get_error_message() : $res->get_error_message();
			} else {
				$ok++;
			}
		}
		/* translators: %d: count */
		$message = sprintf( _n( '%d item done.', '%d items done.', $ok, 'wpav' ), $ok );
		wp_send_json_success(
			array(
				'message' => $message . ( $errs ? ' ' . implode( ' ', array_slice( array_unique( $errs ), 0, 5 ) ) : '' ),
				'reload'  => true,
			)
		);
	}

	/**
	 * Detail panel of a finding.
	 */
	public static function finding_detail() {
		self::guard( false );
		$f = WPAV_Findings::get( self::int( 'id' ) );
		if ( ! $f ) {
			wp_send_json_error( array( 'message' => __( 'Finding not found.', 'wpav' ) ) );
		}
		ob_start();
		include WPAV_DIR . 'admin/views/finding-detail.php';
		wp_send_json_success( array( 'html' => ob_get_clean() ) );
	}

	/**
	 * Table row of a finding (after an action).
	 *
	 * @param array $f Finding.
	 * @return string
	 */
	public static function row_html( array $f ) {
		ob_start();
		include WPAV_DIR . 'admin/views/finding-row.php';
		return ob_get_clean();
	}

	/* ------------------------------------------------------------------
	 * Accounts
	 * ------------------------------------------------------------------ */

	/**
	 * Action on an account.
	 */
	public static function user_action() {
		self::guard();
		self::respond( WPAV_User_Guard::account_action( self::int( 'uid' ), self::key( 'act' ) ), array( 'reload' => true ) );
	}

	/**
	 * Confirms the list of approved administrators.
	 */
	public static function users_confirm() {
		self::guard( false );
		if ( ! current_user_can( 'promote_users' ) || ( 'ok' === WPAV_User_Guard::list_status() && ! WPAV_Admin::can_edit() ) ) {
			wp_send_json_error( array( 'message' => __( 'Only an approved administrator can do this.', 'wpav' ) ), 403 );
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified in guard().
		$ids = isset( $_POST['ids'] ) ? array_map( 'intval', (array) $_POST['ids'] ) : array();
		$res = WPAV_User_Guard::reconfirm( $ids );
		if ( is_wp_error( $res ) ) {
			self::respond( $res );
		}
		delete_option( 'wpav_review_admins_notice' );
		wp_send_json_success(
			array(
				'message' => __( 'The list of approved administrators was saved.', 'wpav' ),
				'reload'  => true,
			)
		);
	}

	/* ------------------------------------------------------------------
	 * Quarantine
	 * ------------------------------------------------------------------ */

	/**
	 * Restore or delete a quarantine entry.
	 */
	public static function quarantine_action() {
		self::guard();
		$qid    = self::int( 'qid' );
		$action = self::key( 'act' );
		$row    = WPAV_Quarantine::get( $qid );
		if ( ! $row ) {
			wp_send_json_error( array( 'message' => __( 'Quarantine entry not found.', 'wpav' ) ) );
		}
		if ( 'delete' === $action ) {
			$res = WPAV_Quarantine::delete( $qid );
			self::respond( is_wp_error( $res ) ? $res : array( 'message' => __( 'Deleted permanently.', 'wpav' ) ), array( 'reload' => true ) );
		}
		if ( 'restore' !== $action ) {
			wp_send_json_error( array( 'message' => __( 'Unknown action.', 'wpav' ) ) );
		}
		// A finding that points to this entry is undone through the finding, so its status stays right.
		$f = $row['finding_id'] ? WPAV_Findings::get( (int) $row['finding_id'] ) : null;
		if ( $f && 'quarantined' === $row['status'] ) {
			$d = WPAV_Utils::unjson( $f['details'] );
			if ( isset( $d['quarantine_id'] ) && (int) $d['quarantine_id'] === $qid ) {
				if ( 'user' === $row['kind'] ) {
					self::respond( WPAV_User_Guard::finding_action( $f, 'restore' ), array( 'reload' => true ) );
				}
				if ( in_array( $f['status'], array( 'quarantined', 'restored', 'cleaned' ), true ) ) {
					self::respond( WPAV_Remediation::apply( (int) $f['id'], 'undo', false ), array( 'reload' => true ) );
				}
			}
		}
		switch ( $row['kind'] ) {
			case 'user':
				$res = WPAV_User_Guard::restore_account( $qid );
				break;
			case 'db':
				$res = WPAV_DB_Scanner::restore_record( $qid );
				break;
			default:
				$res = WPAV_Quarantine::restore( $qid, 'backup' === $row['status'] );
		}
		self::respond( is_wp_error( $res ) ? $res : array( 'message' => __( 'Restored.', 'wpav' ) ), array( 'reload' => true ) );
	}

	/**
	 * Shows a quarantined file as text (never executed).
	 */
	public static function quarantine_view() {
		self::guard( false );
		$qid = self::int( 'qid' );
		$row = WPAV_Quarantine::get( $qid );
		if ( ! $row ) {
			wp_send_json_error( array( 'message' => __( 'Quarantine entry not found.', 'wpav' ) ) );
		}
		if ( 'file' === $row['kind'] ) {
			if ( WPAV_Tools::config_path() && wp_normalize_path( WPAV_Utils::abs_path( $row['original_path'] ) ) === WPAV_Tools::config_path() ) {
				wp_send_json_error( array( 'message' => __( 'Backups of wp-config.php are not shown because they contain the database password.', 'wpav' ) ) );
			}
			$content = WPAV_Quarantine::content( $qid );
			if ( is_wp_error( $content ) ) {
				self::respond( $content );
			}
			$text = WPAV_Utils::utf8( substr( $content, 0, 300 * KB_IN_BYTES ) );
		} else {
			$data = WPAV_Quarantine::record_data( $row );
			unset( $data['user']['user_pass'], $data['user']['user_activation_key'], $data['value'] );
			if ( isset( $data['meta'] ) && is_array( $data['meta'] ) ) {
				// Profile fields only: other meta can hold secrets (2FA keys, tokens, application passwords).
				global $wpdb;
				$show = array( 'nickname', 'first_name', 'last_name', $wpdb->get_blog_prefix() . 'capabilities', $wpdb->get_blog_prefix() . 'user_level' );
				$meta = array();
				foreach ( $data['meta'] as $m ) {
					if ( isset( $m['meta_key'] ) ) {
						$meta[ $m['meta_key'] ] = in_array( $m['meta_key'], $show, true ) ? $m['meta_value'] : '(' . __( 'hidden', 'wpav' ) . ')';
					}
				}
				$data['meta'] = $meta;
			}
			if ( 'db' === $row['kind'] ) {
				$data['note'] = __( 'The saved value is not shown here because it can contain malicious code or personal data. Use "Restore" to put it back.', 'wpav' );
			}
			$text = (string) wp_json_encode( $data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR );
			$text = substr( $text, 0, 300 * KB_IN_BYTES );
		}
		wp_send_json_success(
			array(
				'title' => $row['original_path'],
				'html'  => '<pre class="wpav-code-plain">' . esc_html( $text ) . '</pre>',
			)
		);
	}

	/* ------------------------------------------------------------------
	 * Claude
	 * ------------------------------------------------------------------ */

	/**
	 * Tests the key (free) or a tiny analysis (about one cent).
	 */
	public static function ai_test() {
		self::guard();
		$res = 'analysis' === self::key( 'kind' ) ? WPAV_AI::test_analysis() : WPAV_AI::test_connection();
		wp_send_json_success(
			array(
				'ok'      => $res['ok'],
				'message' => $res['message'],
			)
		);
	}

	/**
	 * Removes the stored key.
	 */
	public static function ai_remove_key() {
		self::guard();
		WPAV_AI::delete_key();
		wp_send_json_success(
			array(
				'message' => __( 'The API key was removed.', 'wpav' ),
				'reload'  => true,
			)
		);
	}

	/* ------------------------------------------------------------------
	 * Tools
	 * ------------------------------------------------------------------ */

	/**
	 * Runs a tool.
	 */
	public static function tool() {
		self::guard();
		$tool = self::key( 'tool' );
		switch ( $tool ) {
			case 'logout':
				$res = WPAV_Tools::logout_everyone();
				break;
			case 'app_passwords':
				$res = WPAV_Tools::revoke_app_passwords();
				break;
			case 'salts':
				$res = WPAV_Tools::rotate_salts();
				break;
			case 'baseline':
				$res = WPAV_Tools::reset_baseline();
				break;
			case 'test_file':
				$res = WPAV_Tools::create_test_file();
				break;
			case 'delete_test_file':
				$res = WPAV_Tools::delete_test_file();
				break;
			case 'self_test':
				$rows = WPAV_Tools::self_test();
				ob_start();
				echo '<table class="widefat striped wpav-selftest"><tbody>';
				foreach ( $rows as $r ) {
					echo '<tr><td class="wpav-st-' . esc_attr( $r['status'] ) . '"><span class="dashicons dashicons-' . esc_attr( 'ok' === $r['status'] ? 'yes-alt' : ( 'warn' === $r['status'] ? 'warning' : 'dismiss' ) ) . '"></span></td><th>' . esc_html( $r['label'] ) . '</th><td>' . esc_html( $r['message'] ) . '</td></tr>';
				}
				echo '</tbody></table>';
				wp_send_json_success( array( 'html' => ob_get_clean() ) );
				break;
			case 'test_email':
				$res = WPAV_Notifier::send_test();
				break;
			case 'send_report':
				$ok  = WPAV_Notifier::send_report();
				$res = array(
					'ok'      => $ok,
					'message' => $ok ? __( 'The report was sent.', 'wpav' ) : __( 'The report could not be sent. See the activity log.', 'wpav' ),
				);
				break;
			case 'uploads_test':
				$res = WPAV_Hardening::apply_file_rules( true );
				break;
			default:
				wp_send_json_error( array( 'message' => __( 'Unknown tool.', 'wpav' ) ) );
		}
		if ( isset( $res['ok'] ) && false === $res['ok'] ) {
			wp_send_json_error( $res );
		}
		wp_send_json_success( $res );
	}

	/**
	 * Removes a login lockout.
	 */
	public static function unlock_ip() {
		self::guard();
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified in guard().
		$ip = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid IP address.', 'wpav' ) ) );
		}
		WPAV_Login_Guard::unlock( $ip );
		wp_send_json_success(
			array(
				/* translators: %s: IP */
				'message' => sprintf( __( '%s can sign in again.', 'wpav' ), $ip ),
				'reload'  => true,
			)
		);
	}

	/**
	 * Hides a notice.
	 */
	public static function dismiss() {
		self::guard( false );
		switch ( self::key( 'notice' ) ) {
			case 'activated':
				delete_transient( 'wpav_activated_notice' );
				break;
			case 'review_admins':
				if ( WPAV_Admin::can_edit() ) {
					delete_option( 'wpav_review_admins_notice' );
				}
				break;
			case 'checklist':
				update_user_meta( get_current_user_id(), 'wpav_hide_checklist', 1 );
				break;
		}
		wp_send_json_success();
	}

	/**
	 * Ticks a manual step of the checklist.
	 */
	public static function checklist() {
		self::guard();
		$item = self::key( 'item' );
		if ( ! in_array( $item, array( 'passwords', 'salts', 'hosting', 'backup' ), true ) ) {
			wp_send_json_error();
		}
		$list          = get_option( 'wpav_checklist', array() );
		$list          = is_array( $list ) ? $list : array();
		$list[ $item ] = self::int( 'done' ) ? time() : 0;
		update_option( 'wpav_checklist', array_filter( $list ), false );
		wp_send_json_success();
	}

	/**
	 * Empties the activity log.
	 */
	public static function log_clear() {
		self::guard();
		WPAV_Logger::clear();
		WPAV_Logger::log( 'log_cleared', __( 'The activity log was cleared.', 'wpav' ), 'low' );
		wp_send_json_success( array( 'reload' => true ) );
	}
}

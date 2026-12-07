<?php
/**
 * Admin screens: menu, assets, notices, settings handling and the helpers
 * the views use.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Admin.
 */
class WPAV_Admin {

	const CAP   = 'manage_options';
	const FLASH = 'wpav_flash_';

	/**
	 * Pages: slug suffix => title.
	 *
	 * @return array
	 */
	public static function pages() {
		return array(
			''           => __( 'Dashboard', 'wpav' ),
			'findings'   => __( 'Findings', 'wpav' ),
			'users'      => __( 'Accounts', 'wpav' ),
			'quarantine' => __( 'Quarantine', 'wpav' ),
			'log'        => __( 'Activity log', 'wpav' ),
			'tools'      => __( 'Tools', 'wpav' ),
			'settings'   => __( 'Settings', 'wpav' ),
		);
	}

	/**
	 * Registers hooks.
	 */
	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
		add_action( 'admin_notices', array( __CLASS__, 'notices' ) );
		add_action( 'admin_post_wpav_save_settings', array( __CLASS__, 'save_settings' ) );
		add_action( 'admin_post_wpav_export', array( __CLASS__, 'export' ) );
		add_filter( 'plugin_action_links_' . WPAV_BASENAME, array( __CLASS__, 'action_links' ) );
		add_filter( 'admin_footer_text', array( __CLASS__, 'footer_text' ) );
		add_action( 'wp_dashboard_setup', array( 'WPAV_Dashboard_Widget', 'register' ) );
		add_action( 'admin_enqueue_scripts', array( 'WPAV_Dashboard_Widget', 'assets' ) );
	}

	/**
	 * The publisher's copyright notice in the footer of the WPAV screens.
	 *
	 * @param string $text WordPress's footer text.
	 * @return string
	 */
	public static function footer_text( $text ) {
		return self::is_wpav_page() ? '<span id="footer-thankyou">' . WPAV_Utils::copyright_link() . '</span>' : $text;
	}

	/* ------------------------------------------------------------------
	 * Menu and assets
	 * ------------------------------------------------------------------ */

	/**
	 * Admin menu.
	 */
	public static function menu() {
		$open   = WPAV_Findings::open_counts();
		$urgent = $open['critical'] + $open['high'];
		$bubble = $urgent ? ' <span class="awaiting-mod count-' . (int) $urgent . '"><span class="pending-count">' . number_format_i18n( $urgent ) . '</span></span>' : '';
		add_menu_page( 'WPAV', 'WPAV' . $bubble, self::CAP, 'wpav', array( __CLASS__, 'render' ), self::menu_icon(), 3 );
		foreach ( self::pages() as $slug => $title ) {
			$menu_title = 'findings' === $slug ? $title . $bubble : $title;
			add_submenu_page( 'wpav', $title . ' ‹ WPAV', $menu_title, self::CAP, $slug ? 'wpav-' . $slug : 'wpav', array( __CLASS__, 'render' ) );
		}
	}

	/**
	 * Shield icon for the menu (WordPress recolours it for the admin scheme).
	 *
	 * @return string
	 */
	private static function menu_icon() {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><path fill="black" d="M10 1 2.5 4v5.4c0 4.6 3.2 8.5 7.5 9.6 4.3-1.1 7.5-5 7.5-9.6V4L10 1zm-1.3 12.7L5.4 10.4l1.4-1.4 1.9 1.9 4.5-4.5 1.4 1.4-5.9 5.9z"/></svg>';
		return 'data:image/svg+xml;base64,' . base64_encode( $svg );
	}

	/**
	 * Whether the current screen is a WPAV page.
	 *
	 * @return bool
	 */
	public static function is_wpav_page() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		return 'wpav' === $page || 0 === strpos( $page, 'wpav-' );
	}

	/**
	 * Current page slug suffix.
	 *
	 * @return string
	 */
	public static function current_page() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : 'wpav';
		$slug = 'wpav' === $page ? '' : substr( $page, 5 );
		return array_key_exists( $slug, self::pages() ) ? $slug : '';
	}

	/**
	 * Styles and scripts on WPAV pages.
	 */
	public static function assets() {
		if ( ! self::is_wpav_page() ) {
			return;
		}
		wp_enqueue_style( 'wpav-admin', WPAV_URL . 'assets/css/admin.css', array(), WPAV_VERSION );
		wp_enqueue_script( 'wpav-admin', WPAV_URL . 'assets/js/admin.js', array( 'jquery' ), WPAV_VERSION, true );
		wp_localize_script(
			'wpav-admin',
			'WPAV',
			array(
				'ajax'    => admin_url( 'admin-ajax.php' ),
				'nonce'   => wp_create_nonce( 'wpav_admin' ),
				'scan'    => WPAV_Scanner::progress(),
				'canEdit' => self::can_edit(),
				'urls'    => array(
					'findings' => WPAV_Utils::admin_url( 'findings' ),
					'login'    => wp_login_url( WPAV_Utils::admin_url( 'tools' ) ),
				),
				'i18n'    => array(
					'working'       => __( 'Working…', 'wpav' ),
					'error'         => __( 'Something went wrong. Please reload the page and try again.', 'wpav' ),
					'confirm'       => __( 'Are you sure?', 'wpav' ),
					'confirmDelete' => __( 'Delete permanently? This cannot be undone.', 'wpav' ),
					'confirmUser'   => __( 'Delete this account? Its posts are kept only if you approve or block instead. A copy is kept in the quarantine.', 'wpav' ),
					'confirmSalts'  => __( 'Change the security keys now? Everybody will be signed out, including you.', 'wpav' ),
					'confirmKey'    => __( 'Remove the API key? Claude analysis stops until a key is added again.', 'wpav' ),
					'confirmClear'  => __( 'Delete all entries of the activity log?', 'wpav' ),
					'scanDone'      => __( 'Scan finished.', 'wpav' ),
					'scanStopped'   => __( 'Scan cancelled.', 'wpav' ),
					'scanRunning'   => __( 'Scanning…', 'wpav' ),
					'leaveScan'     => __( 'The scan continues in the background if you leave this page.', 'wpav' ),
					'loading'       => __( 'Loading…', 'wpav' ),
					'selectFirst'   => __( 'Select at least one item first.', 'wpav' ),
					'show'          => __( 'Show', 'wpav' ),
					'hide'          => __( 'Hide', 'wpav' ),
					'details'       => __( 'Details', 'wpav' ),
					'close'         => __( 'Close', 'wpav' ),
					/* translators: 1: files, 2: issues */
					'progressCounts' => __( '%1$s files checked · %2$s issues found', 'wpav' ),
					/* translators: 1: files, 2: new issues, 3: fixes */
					'scanSummary'   => __( '%1$s files checked, %2$s new issues, %3$s fixed automatically.', 'wpav' ),
					'scanSlow'      => __( 'The server is slow to answer. The scan continues in the background; check back in a few minutes.', 'wpav' ),
					'signedOut'     => __( 'Done. You are now being signed out: sign in again with your password.', 'wpav' ),
					'saveKeyFirst'  => __( 'Click "Save changes" first to store the new key; the test uses the saved key.', 'wpav' ),
				),
			)
		);
	}

	/**
	 * "Settings" and "Dashboard" links on the Plugins screen.
	 *
	 * @param array $links Links.
	 * @return array
	 */
	public static function action_links( $links ) {
		array_unshift(
			$links,
			'<a href="' . esc_url( WPAV_Utils::admin_url() ) . '">' . esc_html__( 'Dashboard', 'wpav' ) . '</a>',
			'<a href="' . esc_url( WPAV_Utils::admin_url( 'settings' ) ) . '">' . esc_html__( 'Settings', 'wpav' ) . '</a>'
		);
		return $links;
	}

	/* ------------------------------------------------------------------
	 * Notices
	 * ------------------------------------------------------------------ */

	/**
	 * Admin notices.
	 */
	public static function notices() {
		if ( ! current_user_can( self::CAP ) ) {
			return;
		}
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		$base   = $screen ? $screen->base : '';
		$ours   = self::is_wpav_page();

		$first_done = (bool) get_option( WPAV_Scanner::LAST );
		if ( $first_done && WPAV_AI::has_key() && get_transient( 'wpav_activated_notice' ) ) {
			delete_transient( 'wpav_activated_notice' ); // Nothing left to announce.
		}
		if ( get_transient( 'wpav_activated_notice' ) && ( $ours || 'plugins' === $base || 'dashboard' === $base ) ) {
			echo '<div class="notice notice-success is-dismissible wpav-notice" data-wpav-dismiss="activated"><p><strong>' . esc_html__( 'WPAV is protecting your site.', 'wpav' ) . '</strong> ';
			if ( $first_done ) {
				echo esc_html__( 'The first full scan has finished.', 'wpav' ) . ' <a href="' . esc_url( WPAV_Utils::admin_url() ) . '">' . esc_html__( 'See the results', 'wpav' ) . '</a>.';
			} else {
				esc_html_e( 'The first full scan starts in the background within a few minutes; you will get an e-mail with the result.', 'wpav' );
			}
			if ( ! WPAV_AI::has_key() ) {
				echo ' <a href="' . esc_url( WPAV_Utils::admin_url( 'settings', array( 'tab' => 'ai' ) ) ) . '">' . esc_html__( 'Add your Anthropic API key to turn on Claude analysis.', 'wpav' ) . '</a>';
			}
			echo '</p></div>';
		}

		$open = WPAV_Findings::open_counts();
		if ( $open['critical'] && ( 'dashboard' === $base || 'plugins' === $base ) ) {
			echo '<div class="notice notice-error wpav-notice"><p><strong>WPAV:</strong> ';
			/* translators: %d: count */
			echo esc_html( sprintf( _n( '%d critical security issue needs your attention.', '%d critical security issues need your attention.', $open['critical'], 'wpav' ), $open['critical'] ) );
			echo ' <a href="' . esc_url( WPAV_Utils::admin_url( 'findings', array( 'severity' => 'critical' ) ) ) . '">' . esc_html__( 'Review now', 'wpav' ) . '</a></p></div>';
		}

		if ( ! $ours ) {
			if ( get_transient( 'wpav_activated_notice' ) && ( 'plugins' === $base || 'dashboard' === $base ) ) {
				self::dismiss_script(); // admin.js only loads on WPAV pages.
			}
			return;
		}
		if ( get_option( 'wpav_review_admins_notice' ) && 'users' !== self::current_page() ) {
			echo '<div class="notice notice-warning is-dismissible wpav-notice" data-wpav-dismiss="review_admins"><p><strong>' . esc_html__( 'Check the administrator accounts.', 'wpav' ) . '</strong> ';
			esc_html_e( 'WPAV recorded the administrator accounts that existed when it was activated as approved. If one of them is not yours or your developer\'s, remove it now.', 'wpav' );
			echo ' <a href="' . esc_url( WPAV_Utils::admin_url( 'users' ) ) . '">' . esc_html__( 'Open Accounts', 'wpav' ) . '</a></p></div>';
		}
		if ( ! self::can_edit() ) {
			echo '<div class="notice notice-warning wpav-notice"><p>' . esc_html__( 'Your account is not on WPAV\'s list of approved administrators, so you can look around but not change anything. An approved administrator can approve your account under WPAV → Accounts.', 'wpav' ) . '</p></div>';
		}
		if ( WPAV_AI::key_unreadable() ) {
			echo '<div class="notice notice-warning wpav-notice"><p>' . esc_html( WPAV_AI::status()['message'] ) . ' <a href="' . esc_url( WPAV_Utils::admin_url( 'settings', array( 'tab' => 'ai' ) ) ) . '">' . esc_html__( 'Settings → Claude AI', 'wpav' ) . '</a></p></div>';
		}
	}

	/**
	 * Makes the dismiss button of WPAV notices on other admin screens remember
	 * the choice.
	 */
	private static function dismiss_script() {
		$data = wp_json_encode(
			array(
				'ajax'  => admin_url( 'admin-ajax.php' ),
				'nonce' => wp_create_nonce( 'wpav_admin' ),
			)
		);
		wp_print_inline_script_tag(
			'(function(d){document.addEventListener("click",function(e){var b=e.target&&e.target.closest?e.target.closest(".wpav-notice[data-wpav-dismiss] .notice-dismiss"):null;if(!b){return;}var f=new FormData();f.append("action","wpav_dismiss");f.append("nonce",d.nonce);f.append("notice",b.closest(".wpav-notice").getAttribute("data-wpav-dismiss"));fetch(d.ajax,{method:"POST",body:f,credentials:"same-origin"});});})(' . $data . ');'
		);
	}

	/**
	 * Stores a message for the next page load.
	 *
	 * @param string $type    success|error|warning|info.
	 * @param string $message Message.
	 */
	public static function flash( $type, $message ) {
		$key   = self::FLASH . get_current_user_id();
		$queue = get_transient( $key );
		$queue = is_array( $queue ) ? $queue : array();
		$queue[] = array( $type, $message );
		set_transient( $key, $queue, 5 * MINUTE_IN_SECONDS );
	}

	/**
	 * Prints and clears stored messages.
	 */
	public static function show_flash() {
		$key   = self::FLASH . get_current_user_id();
		$queue = get_transient( $key );
		if ( ! is_array( $queue ) ) {
			return;
		}
		delete_transient( $key );
		foreach ( $queue as $item ) {
			$type = in_array( $item[0], array( 'success', 'error', 'warning', 'info' ), true ) ? $item[0] : 'info';
			echo '<div class="notice notice-' . esc_attr( $type ) . ' is-dismissible"><p>' . esc_html( $item[1] ) . '</p></div>';
		}
	}

	/* ------------------------------------------------------------------
	 * Rendering
	 * ------------------------------------------------------------------ */

	/**
	 * Renders the requested page.
	 */
	public static function render() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'wpav' ) );
		}
		$page  = self::current_page();
		$pages = self::pages();
		$view  = '' === $page ? 'dashboard' : $page;
		echo '<div class="wrap wpav-wrap wpav-page-' . esc_attr( $view ) . '">';
		self::header( $pages[ $page ] );
		echo '<hr class="wp-header-end">';
		self::show_flash();
		include WPAV_DIR . 'admin/views/' . $view . '.php';
		echo '</div>';
	}

	/**
	 * Logo, title and navigation.
	 *
	 * @param string $title Page title.
	 */
	private static function header( $title ) {
		$health = WPAV_Health::score();
		$page   = self::current_page();
		echo '<div class="wpav-header">';
		echo '<a class="wpav-brand" href="' . esc_url( WPAV_Utils::admin_url() ) . '"><img src="' . esc_url( WPAV_URL . 'assets/images/logo.png' ) . '" alt="AppOne Antivirus with AI Support for WordPress" width="132" height="72"></a>';
		echo '<div class="wpav-header-title"><h1>' . esc_html( $title ) . '</h1><span class="wpav-version">WPAV ' . esc_html( WPAV_VERSION ) . '</span></div>';
		echo '<a class="wpav-header-health wpav-grade-' . esc_attr( $health['grade'] ) . '" href="' . esc_url( WPAV_Utils::admin_url() ) . '" title="' . esc_attr__( 'Health score', 'wpav' ) . '"><strong>' . (int) $health['score'] . '</strong><span>' . esc_html( $health['label'] ) . '</span></a>';
		echo '</div>';
		echo '<nav class="nav-tab-wrapper wpav-nav">';
		foreach ( self::pages() as $slug => $label ) {
			echo '<a href="' . esc_url( WPAV_Utils::admin_url( $slug ) ) . '" class="nav-tab' . ( $slug === $page ? ' nav-tab-active' : '' ) . '">' . esc_html( $label ) . '</a>';
		}
		echo '</nav>';
	}

	/**
	 * Whether the current user may change things in WPAV.
	 *
	 * @return bool
	 */
	public static function can_edit() {
		return current_user_can( self::CAP ) && WPAV_User_Guard::current_user_can_decide();
	}

	/**
	 * Severity badge.
	 *
	 * @param string $sev Severity.
	 * @return string HTML.
	 */
	public static function severity_badge( $sev ) {
		return '<span class="wpav-badge wpav-sev-' . esc_attr( $sev ) . '">' . esc_html( WPAV_Notifier::severity_label( $sev ) ) . '</span>';
	}

	/**
	 * Status badge.
	 *
	 * @param string $status Status.
	 * @return string HTML.
	 */
	public static function status_badge( $status ) {
		return '<span class="wpav-status wpav-status-' . esc_attr( $status ) . '">' . esc_html( WPAV_Notifier::status_label( $status ) ) . '</span>';
	}

	/**
	 * Claude badge of a finding.
	 *
	 * @param array $f Finding.
	 * @return string HTML.
	 */
	public static function ai_badge( array $f ) {
		switch ( $f['ai_status'] ) {
			case 'done':
				$labels = array(
					'malicious'  => __( 'Malicious', 'wpav' ),
					'suspicious' => __( 'Suspicious', 'wpav' ),
					'clean'      => __( 'Harmless', 'wpav' ),
				);
				$label  = isset( $labels[ $f['ai_verdict'] ] ) ? $labels[ $f['ai_verdict'] ] : $f['ai_verdict'];
				return '<span class="wpav-ai wpav-ai-' . esc_attr( $f['ai_verdict'] ) . '" title="' . esc_attr__( 'Claude\'s verdict', 'wpav' ) . '">' . esc_html( $label ) . ' <small>' . (int) $f['ai_confidence'] . '%</small></span>';
			case 'queued':
				return '<span class="wpav-ai wpav-ai-wait">' . esc_html__( 'Waiting for Claude', 'wpav' ) . '</span>';
			case 'running':
				return '<span class="wpav-ai wpav-ai-wait">' . esc_html__( 'Claude is analysing', 'wpav' ) . '</span>';
			case 'failed':
				return '<span class="wpav-ai wpav-ai-none">' . esc_html__( 'Analysis failed', 'wpav' ) . '</span>';
			case 'refused':
				return '<span class="wpav-ai wpav-ai-none">' . esc_html__( 'Not analysed', 'wpav' ) . '</span>';
			case 'skipped':
				return '<span class="wpav-ai wpav-ai-none">' . esc_html__( 'Not analysed (limit)', 'wpav' ) . '</span>';
		}
		return '';
	}

	/**
	 * "3 hours ago".
	 *
	 * @param string $gmt UTC MySQL datetime.
	 * @return string HTML.
	 */
	public static function ago( $gmt ) {
		if ( ! $gmt || 0 === strpos( $gmt, '0000' ) ) {
			return '—';
		}
		$ts = strtotime( $gmt . ' UTC' );
		/* translators: %s: time span */
		return '<span title="' . esc_attr( WPAV_Utils::local_time( $gmt ) ) . '">' . esc_html( sprintf( __( '%s ago', 'wpav' ), human_time_diff( $ts, time() ) ) ) . '</span>';
	}

	/**
	 * Actions offered for a finding: action => array( label, style, confirm ).
	 *
	 * @param array $f Finding.
	 * @return array
	 */
	public static function finding_actions( array $f ) {
		$d       = WPAV_Utils::unjson( $f['details'] );
		$type    = $f['type'];
		$status  = $f['status'];
		$out     = array();
		$is_user = in_array( $type, array( 'user_unapproved', 'user_violation', 'user_hidden' ), true );
		$ai      = WPAV_Utils::unjson( $f['ai_result'] );

		if ( 'open' === $status ) {
			if ( in_array( $type, array( 'core_modified', 'plugin_modified', 'theme_modified', 'self_modified', 'core_missing' ), true ) ) {
				$out['restore'] = array( 'core_missing' === $type ? __( 'Restore missing files', 'wpav' ) : __( 'Restore original', 'wpav' ), 'primary', false );
			}
			if ( in_array( $type, WPAV_Findings::FILE_TYPES, true ) && ! in_array( $type, array( 'core_modified', 'plugin_modified', 'theme_modified', 'self_modified' ), true ) ) {
				$out['quarantine'] = array( __( 'Quarantine', 'wpav' ), 'primary', false );
			}
			if ( in_array( $type, WPAV_Findings::FILE_TYPES, true ) && ! empty( $ai['injected_lines'] ) && 'malicious' === $f['ai_verdict'] ) {
				$out['clean'] = array( __( 'Remove injected code', 'wpav' ), '', false );
			}
			if ( $is_user ) {
				$out['user_approve'] = array( __( 'It is ours – approve', 'wpav' ), '', false );
				$out['user_block']   = array( __( 'Lock account', 'wpav' ), '', false );
				$out['user_delete']  = array( __( 'Delete account', 'wpav' ), 'danger', 'user' );
			}
			if ( 'user_tamper' === $type ) {
				$out['user_rights'] = array( __( 'Restore previous rights', 'wpav' ), 'primary', false );
				$out['user_accept'] = array( __( 'Accept the change', 'wpav' ), '', false );
			}
			if ( in_array( $type, array( 'option_risk', 'option_tamper' ), true ) && ! empty( $d['fix'] ) ) {
				$labels               = array(
					'allow_role' => __( 'Allow this change', 'wpav' ),
					'accept'     => __( 'Accept the new value', 'wpav' ),
				);
				$out['fix_option'] = array( isset( $labels[ $d['fix'] ] ) ? $labels[ $d['fix'] ] : __( 'Fix it', 'wpav' ), isset( $labels[ $d['fix'] ] ) ? '' : 'primary', false );
			}
			if ( 'db_injection' === $type ) {
				$out['fix_option'] = array( __( 'Remove injected scripts', 'wpav' ), 'primary', false );
			}
			if ( 'malware_option' === $type ) {
				$out['fix_option'] = array( __( 'Remove setting', 'wpav' ), 'primary', false );
			}
			if ( in_array( $type, WPAV_Findings::FILE_TYPES, true ) && WPAV_AI::is_ready() && ! in_array( $f['ai_status'], array( 'queued', 'running' ), true ) ) {
				$out['analyze'] = array( 'done' === $f['ai_status'] ? __( 'Ask Claude again', 'wpav' ) : __( 'Analyse with Claude', 'wpav' ), '', false );
			}
			$out['ignore'] = array( $is_user ? __( 'Dismiss', 'wpav' ) : __( 'Mark as safe', 'wpav' ), 'link', false );
		} elseif ( $is_user && 'quarantined' === $status ) {
			$out['user_unblock'] = array( __( 'Unlock and approve', 'wpav' ), '', 'confirm' );
		} elseif ( $is_user && 'deleted' === $status && ! empty( $d['quarantine_id'] ) ) {
			$out['user_restore'] = array( __( 'Restore account', 'wpav' ), '', 'confirm' );
		} elseif ( in_array( $status, array( 'quarantined', 'restored', 'cleaned' ), true ) && ! $is_user ) {
			$out['undo'] = array( __( 'Undo', 'wpav' ), '', 'confirm' );
		} elseif ( in_array( $status, array( 'ignored', 'resolved' ), true ) && ! $is_user ) {
			$out['reopen'] = array( __( 'Reopen', 'wpav' ), 'link', false );
		}
		return $out;
	}

	/**
	 * Buttons for a finding.
	 *
	 * @param array $f Finding.
	 * @return string HTML.
	 */
	public static function finding_buttons( array $f ) {
		$html = '';
		foreach ( self::finding_actions( $f ) as $action => $a ) {
			$class = 'button wpav-act';
			if ( 'primary' === $a[1] ) {
				$class .= ' button-primary';
			} elseif ( 'danger' === $a[1] ) {
				$class .= ' wpav-danger';
			} elseif ( 'link' === $a[1] ) {
				$class = 'button-link wpav-act';
			}
			$html .= '<button type="button" class="' . esc_attr( $class ) . '" data-id="' . (int) $f['id'] . '" data-action="' . esc_attr( $action ) . '"' . ( $a[2] ? ' data-confirm="' . esc_attr( $a[2] ) . '"' : '' ) . ( self::can_edit() ? '' : ' disabled' ) . '>' . esc_html( $a[0] ) . '</button> ';
		}
		return $html;
	}

	/**
	 * Pagination links.
	 *
	 * @param int $total    Items.
	 * @param int $per_page Per page.
	 * @param int $current  Current page.
	 * @return string HTML.
	 */
	public static function pagination( $total, $per_page, $current ) {
		$pages = (int) ceil( $total / max( 1, $per_page ) );
		if ( $pages < 2 ) {
			return '';
		}
		$links = paginate_links(
			array(
				'base'      => add_query_arg( 'paged', '%#%' ),
				'format'    => '',
				'current'   => max( 1, $current ),
				'total'     => $pages,
				'prev_text' => '‹',
				'next_text' => '›',
			)
		);
		return '<div class="tablenav"><div class="tablenav-pages">' . $links . '</div></div>';
	}

	/* ------------------------------------------------------------------
	 * Settings
	 * ------------------------------------------------------------------ */

	/**
	 * Settings fields by tab: key => array( type, label, description, options ).
	 *
	 * @return array
	 */
	public static function fields() {
		$hours = array();
		for ( $h = 0; $h < 24; $h++ ) {
			$hours[ $h ] = sprintf( '%02d:00', $h );
		}
		global $wp_locale;
		$days = array();
		for ( $d = 0; $d < 7; $d++ ) {
			$days[ $d ] = $wp_locale ? $wp_locale->get_weekday( $d ) : (string) $d;
		}
		return array(
			'scanning'      => array(
				'remediation_mode'          => array(
					'radio',
					__( 'Automatic fixes', 'wpav' ),
					'',
					array(
						'auto'       => __( 'Recommended: quarantine malware, restore modified WordPress, plugin and theme files, remove code Claude identified as injected. Anything uncertain is left for you to review.', 'wpav' ),
						'aggressive' => __( 'Aggressive: also quarantine suspicious files and remove injected scripts from the database. For a site that is actively being reinfected.', 'wpav' ),
						'monitor'    => __( 'Report only: WPAV changes nothing and only tells you what it found.', 'wpav' ),
					),
				),
				'user_action'               => array(
					'radio',
					__( 'Administrator accounts nobody approved', 'wpav' ),
					__( 'Accounts with administrator rights that are not on your approved list. Accounts created by malware are stopped the moment they appear.', 'wpav' ),
					array(
						'delete' => __( 'Delete them (recommended). A copy is kept in the quarantine and accounts that own content are locked instead.', 'wpav' ),
						'block'  => __( 'Lock them: remove all rights and sign them out, so you can decide later.', 'wpav' ),
						'notify' => __( 'Only notify me.', 'wpav' ),
					),
				),
				'auto_restore_core'         => array( 'bool', __( 'Restore modified WordPress core files', 'wpav' ), __( 'Replaces changed core files with the official version from WordPress.org.', 'wpav' ) ),
				'auto_restore_plugins'      => array( 'bool', __( 'Restore modified plugin and theme files', 'wpav' ), __( 'Only for plugins and themes from WordPress.org, whose original files can be downloaded.', 'wpav' ) ),
				'scan_frequency'            => array(
					'select',
					__( 'Full scan', 'wpav' ),
					__( 'In addition, WPAV checks the uploads folder, the WordPress core folders and must-use plugins every hour and starts a full scan as soon as a new PHP file appears there.', 'wpav' ),
					array(
						'hourly'     => __( 'Every hour', 'wpav' ),
						'twicedaily' => __( 'Twice a day', 'wpav' ),
						'daily'      => __( 'Daily', 'wpav' ),
						'weekly'     => __( 'Weekly', 'wpav' ),
						'manual'     => __( 'Only when I start it', 'wpav' ),
					),
				),
				'scan_hour'                 => array( 'select', __( 'Scan time (daily and weekly)', 'wpav' ), __( 'Site time zone. Choose a quiet hour.', 'wpav' ), $hours ),
				'scan_extra_dirs'           => array( 'bool', __( 'Also scan other folders in the WordPress root', 'wpav' ), __( 'Hackers often hide files in folders next to WordPress.', 'wpav' ) ),
				'max_file_size_mb'          => array( 'number', __( 'Largest file to read completely (MB)', 'wpav' ), __( 'Bigger media files are still checked at the beginning and end.', 'wpav' ), array( 1, 64, 1 ) ),
				'excluded_paths'            => array( 'textarea', __( 'Skip these paths', 'wpav' ), __( 'One per line, relative to the WordPress folder. * is a wildcard. Never exclude wp-content/uploads.', 'wpav' ) ),
				'quarantine_retention_days' => array( 'number', __( 'Keep quarantined copies (days)', 'wpav' ), __( '0 keeps them forever.', 'wpav' ), array( 0, 365, 1 ) ),
			),
			'ai'            => array(
				'ai_enabled'            => array( 'bool', __( 'Use Claude to analyse suspicious code', 'wpav' ), __( 'Without Claude, WPAV still uses official checksums, malware signatures and its PHP code analysis.', 'wpav' ) ),
				'ai_model'              => array( 'select', __( 'Model', 'wpav' ), '', WPAV_AI::models() ),
				'ai_effort'             => array(
					'select',
					__( 'Thoroughness', 'wpav' ),
					__( 'Higher thoroughness gives Claude more time to think about difficult, obfuscated code and costs more.', 'wpav' ),
					array(
						'low'    => __( 'Low', 'wpav' ),
						'medium' => __( 'Medium', 'wpav' ),
						'high'   => __( 'High (recommended)', 'wpav' ),
						'xhigh'  => __( 'Very high', 'wpav' ),
						'max'    => __( 'Maximum', 'wpav' ),
					),
				),
				'ai_max_files_per_scan' => array( 'number', __( 'Files per scan', 'wpav' ), __( 'Most severe first. The rest waits for the next scan.', 'wpav' ), array( 0, 500, 1 ) ),
				'ai_max_file_kb'        => array( 'number', __( 'Largest file sent (KB)', 'wpav' ), __( 'Bigger files are sent as an excerpt around the suspicious lines.', 'wpav' ), array( 8, 800, 1 ) ),
				'ai_monthly_budget'     => array( 'number', __( 'Monthly budget (US$)', 'wpav' ), __( 'Claude analysis pauses when the estimated cost of the month reaches this amount. 0 = no limit.', 'wpav' ), array( 0, 100000, 0.01 ) ),
				'ai_min_confidence'     => array( 'number', __( 'Minimum confidence to act (%)', 'wpav' ), __( 'Claude\'s verdict is only used for automatic fixes at or above this confidence.', 'wpav' ), array( 50, 100, 1 ) ),
				'ai_report_summary'     => array( 'bool', __( 'Plain-language summary in the e-mail reports', 'wpav' ), __( 'Only counts, issue types and file paths are sent – no names, e-mail or IP addresses.', 'wpav' ) ),
			),
			'notifications' => array(
				'notify_emails'     => array( 'text', __( 'Send e-mails to', 'wpav' ), __( 'Separate several addresses with commas. Empty: the site\'s administration e-mail address.', 'wpav' ) ),
				'alert_threats'     => array( 'bool', __( 'Threats found or fixed', 'wpav' ), '' ),
				'alert_users'       => array( 'bool', __( 'Administrator accounts created, changed or stopped', 'wpav' ), '' ),
				'alert_admin_login' => array( 'bool', __( 'Administrator signs in from a new IP address', 'wpav' ), '' ),
				'alert_lockouts'    => array( 'bool', __( 'Login lockouts', 'wpav' ), __( 'Can be frequent on busy sites.', 'wpav' ) ),
				'report_frequency'  => array(
					'select',
					__( 'Health report', 'wpav' ),
					'',
					array(
						'weekly' => __( 'Weekly', 'wpav' ),
						'daily'  => __( 'Daily', 'wpav' ),
						'off'    => __( 'Off', 'wpav' ),
					),
				),
				'report_day'        => array( 'select', __( 'Day (weekly report)', 'wpav' ), '', $days ),
				'report_hour'       => array( 'select', __( 'Time', 'wpav' ), '', $hours ),
			),
			'hardening'     => array(
				'harden_option_guard'     => array( 'bool', __( 'Protect important WordPress settings', 'wpav' ), __( 'Stops code from making new accounts administrators by default, opening registration, or changing the site address, admin e-mail or the rights of roles. Changes you make in wp-admin are allowed.', 'wpav' ) ),
				'harden_uploads_php'      => array( 'bool', __( 'Block PHP in the uploads folder', 'wpav' ), __( 'Malware uploaded through a vulnerable form cannot run. Apache and LiteSpeed only; WPAV tests that it works.', 'wpav' ) ),
				'harden_file_editor'      => array( 'bool', __( 'Turn off the plugin and theme file editor', 'wpav' ), __( 'Attackers with an administrator login use it to plant code.', 'wpav' ) ),
				'harden_xmlrpc'           => array( 'bool', __( 'Turn off XML-RPC', 'wpav' ), __( 'Used for password guessing and spam. Jetpack keeps working.', 'wpav' ) ),
				'harden_app_passwords'    => array( 'bool', __( 'Turn off application passwords', 'wpav' ), __( 'A way to sign in without the login form. Leave it on only if an app or service needs it.', 'wpav' ) ),
				'harden_user_enum'        => array( 'bool', __( 'Hide usernames from visitors', 'wpav' ), __( 'Stops ?author= scans and user lists through the REST API for visitors who are not signed in.', 'wpav' ) ),
				'harden_login_errors'     => array( 'bool', __( 'Same error for wrong username and wrong password', 'wpav' ), __( 'The login form no longer reveals which usernames exist.', 'wpav' ) ),
				'harden_strong_passwords' => array( 'bool', __( 'Strong passwords for administrators', 'wpav' ), __( 'At least 12 characters, mixed, without the username or common words.', 'wpav' ) ),
				'harden_wp_version'       => array( 'bool', __( 'Hide the WordPress version', 'wpav' ), '' ),
				'harden_headers'          => array( 'bool', __( 'Security headers', 'wpav' ), __( 'X-Content-Type-Options, X-Frame-Options (SAMEORIGIN), Referrer-Policy.', 'wpav' ) ),
			),
			'login'         => array(
				'login_protection'   => array( 'bool', __( 'Lock out IP addresses that keep guessing passwords', 'wpav' ), __( 'Also covers XML-RPC and application passwords. After three lockouts in a day an address is locked for 24 hours.', 'wpav' ) ),
				'login_max_attempts' => array( 'number', __( 'Failed logins allowed', 'wpav' ), '', array( 2, 50, 1 ) ),
				'login_window_min'   => array( 'number', __( 'Within (minutes)', 'wpav' ), '', array( 1, 1440, 1 ) ),
				'login_lockout_min'  => array( 'number', __( 'Lockout (minutes)', 'wpav' ), '', array( 1, 10080, 1 ) ),
				'login_ip_header'    => array(
					'select',
					__( 'Visitor IP address from', 'wpav' ),
					__( 'Change this only if the site is behind Cloudflare or another proxy; a wrong choice lets attackers fake their address.', 'wpav' ),
					array(
						'REMOTE_ADDR'           => __( 'Direct connection (REMOTE_ADDR)', 'wpav' ),
						'HTTP_CF_CONNECTING_IP' => 'Cloudflare (CF-Connecting-IP)',
						'HTTP_X_FORWARDED_FOR'  => 'X-Forwarded-For',
						'HTTP_X_REAL_IP'        => 'X-Real-IP',
						'HTTP_TRUE_CLIENT_IP'   => 'True-Client-IP',
					),
				),
				'login_allowlist'    => array( 'textarea', __( 'Never lock out', 'wpav' ), __( 'IP addresses or ranges (CIDR), one per line. Your current address is %s.', 'wpav' ) ),
			),
			'advanced'      => array(
				'delete_data_on_uninstall' => array( 'bool', __( 'Delete all WPAV data when the plugin is deleted', 'wpav' ), __( 'Findings, log, quarantine, settings and the saved API key. Deactivating alone never deletes anything.', 'wpav' ) ),
			),
		);
	}

	/**
	 * Settings tabs.
	 *
	 * @return array
	 */
	public static function tabs() {
		return array(
			'scanning'      => __( 'Scanning & fixes', 'wpav' ),
			'ai'            => __( 'Claude AI', 'wpav' ),
			'notifications' => __( 'E-mails', 'wpav' ),
			'hardening'     => __( 'Hardening', 'wpav' ),
			'login'         => __( 'Login security', 'wpav' ),
			'advanced'      => __( 'Advanced', 'wpav' ),
		);
	}

	/**
	 * Renders one settings field.
	 *
	 * @param string $key   Setting key.
	 * @param array  $field Field definition.
	 */
	public static function field( $key, array $field ) {
		$value = WPAV_Settings::get( $key );
		$type  = $field[0];
		$id    = 'wpav-' . str_replace( '_', '-', $key );
		$desc  = $field[2];
		if ( 'login_allowlist' === $key ) {
			$desc = sprintf( $desc, WPAV_Utils::client_ip() );
		}
		echo '<tr id="' . esc_attr( $id ) . '-row"><th scope="row">';
		if ( 'radio' !== $type ) {
			echo '<label for="' . esc_attr( $id ) . '">' . esc_html( $field[1] ) . '</label>';
		} else {
			echo esc_html( $field[1] );
		}
		echo '</th><td>';
		switch ( $type ) {
			case 'bool':
				echo '<label class="wpav-switch"><input type="checkbox" id="' . esc_attr( $id ) . '" name="' . esc_attr( $key ) . '" value="1"' . checked( (int) $value, 1, false ) . '><span></span></label>';
				break;
			case 'radio':
				echo '<fieldset>';
				foreach ( $field[3] as $opt => $label ) {
					echo '<label class="wpav-radio"><input type="radio" name="' . esc_attr( $key ) . '" value="' . esc_attr( $opt ) . '"' . checked( (string) $value, (string) $opt, false ) . '> ' . esc_html( $label ) . '</label>';
				}
				echo '</fieldset>';
				break;
			case 'select':
				$options = $field[3];
				if ( 'ai_model' === $key && ! isset( $options[ $value ] ) ) {
					$options[ $value ] = $value;
				}
				echo '<select id="' . esc_attr( $id ) . '" name="' . esc_attr( $key ) . '">';
				foreach ( $options as $opt => $label ) {
					echo '<option value="' . esc_attr( $opt ) . '"' . selected( (string) $value, (string) $opt, false ) . '>' . esc_html( $label ) . '</option>';
				}
				echo '</select>';
				break;
			case 'number':
				echo '<input type="number" class="small-text" id="' . esc_attr( $id ) . '" name="' . esc_attr( $key ) . '" value="' . esc_attr( $value ) . '" min="' . esc_attr( $field[3][0] ) . '" max="' . esc_attr( $field[3][1] ) . '" step="' . esc_attr( $field[3][2] ) . '">';
				break;
			case 'textarea':
				echo '<textarea class="large-text code" rows="5" id="' . esc_attr( $id ) . '" name="' . esc_attr( $key ) . '">' . esc_textarea( (string) $value ) . '</textarea>';
				break;
			default:
				$placeholder = 'notify_emails' === $key ? (string) get_option( 'admin_email' ) : '';
				echo '<input type="text" class="regular-text" id="' . esc_attr( $id ) . '" name="' . esc_attr( $key ) . '" value="' . esc_attr( (string) $value ) . '" placeholder="' . esc_attr( $placeholder ) . '">';
		}
		if ( $desc ) {
			echo '<p class="description">' . esc_html( $desc ) . '</p>';
		}
		echo '</td></tr>';
	}

	/**
	 * Saves a settings tab (admin-post.php).
	 */
	public static function save_settings() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'wpav' ) );
		}
		check_admin_referer( 'wpav_settings' );
		$tab    = isset( $_POST['tab'] ) ? sanitize_key( wp_unslash( $_POST['tab'] ) ) : '';
		$fields = self::fields();
		$back   = WPAV_Utils::admin_url( 'settings', array( 'tab' => $tab ) );
		if ( ! isset( $fields[ $tab ] ) ) {
			wp_safe_redirect( WPAV_Utils::admin_url( 'settings' ) );
			exit;
		}
		if ( ! self::can_edit() ) {
			self::flash( 'error', __( 'Only an approved administrator can change WPAV settings.', 'wpav' ) );
			wp_safe_redirect( $back );
			exit;
		}
		$values = array();
		foreach ( $fields[ $tab ] as $key => $field ) {
			if ( 'bool' === $field[0] ) {
				$values[ $key ] = empty( $_POST[ $key ] ) ? 0 : 1;
			} elseif ( isset( $_POST[ $key ] ) ) {
				$values[ $key ] = wp_unslash( $_POST[ $key ] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- WPAV_Settings::sanitize() handles every field.
			}
		}
		WPAV_Settings::update( $values );
		self::flash( 'success', __( 'Settings saved.', 'wpav' ) );

		if ( 'ai' === $tab ) {
			// The key is never printed back; an empty field keeps the saved key.
			$key = isset( $_POST['wpav_api_key'] ) ? trim( (string) wp_unslash( $_POST['wpav_api_key'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Validated by WPAV_AI::save_key().
			if ( '' !== $key ) {
				if ( 'constant' === WPAV_AI::key_source() ) {
					self::flash( 'warning', __( 'The key is set in wp-config.php (WPAV_ANTHROPIC_API_KEY); change it there.', 'wpav' ) );
				} else {
					$saved = WPAV_AI::save_key( $key );
					if ( is_wp_error( $saved ) ) {
						self::flash( 'error', $saved->get_error_message() );
					} else {
						$test = WPAV_AI::test_connection();
						self::flash( $test['ok'] ? 'success' : 'error', __( 'API key saved.', 'wpav' ) . ' ' . $test['message'] );
					}
				}
				unset( $key );
			}
		}
		if ( 'hardening' === $tab && WPAV_Settings::get( 'harden_uploads_php' ) ) {
			$check = get_option( WPAV_Hardening::UPLOAD_CHECK );
			if ( is_array( $check ) && false === $check['ok'] ) {
				self::flash( 'warning', $check['message'] );
			}
		}
		wp_safe_redirect( $back );
		exit;
	}

	/**
	 * CSV download (admin-post.php).
	 */
	public static function export() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'wpav' ) );
		}
		check_admin_referer( 'wpav_export' );
		WPAV_Tools::export_csv( isset( $_GET['what'] ) ? sanitize_key( wp_unslash( $_GET['what'] ) ) : 'findings' );
	}

	/* ------------------------------------------------------------------
	 * Post-incident checklist
	 * ------------------------------------------------------------------ */

	/**
	 * Steps after a hack; done ones are detected where possible.
	 *
	 * @return array[] { key, label, help, done, auto, link }
	 */
	public static function checklist() {
		$manual  = get_option( 'wpav_checklist', array() );
		$manual  = is_array( $manual ) ? $manual : array();
		$open    = WPAV_Findings::open_counts();
		$last    = get_option( WPAV_Scanner::LAST );
		$updates = WPAV_Notifier::updates();
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$inactive = array_diff( array_keys( get_plugins() ), (array) get_option( 'active_plugins', array() ) );
		$steps    = array(
			array( 'scan', __( 'Run a full scan and deal with every critical and high issue', 'wpav' ), '', is_array( $last ) && ! $open['critical'] && ! $open['high'], true, WPAV_Utils::admin_url( 'findings' ) ),
			array( 'admins', __( 'Confirm that every administrator account is yours', 'wpav' ), '', 'ok' === WPAV_User_Guard::list_status() && ! WPAV_User_Guard::review_ids() && ! get_option( 'wpav_review_admins_notice' ), true, WPAV_Utils::admin_url( 'users' ) ),
			array( 'passwords', __( 'Change the passwords of all administrators', 'wpav' ), __( 'Use long, unique passwords and a password manager.', 'wpav' ), ! empty( $manual['passwords'] ), false, admin_url( 'users.php?role=administrator' ) ),
			array( 'salts', __( 'Change the WordPress security keys', 'wpav' ), __( 'Signs out everybody, including attackers with a stolen login cookie.', 'wpav' ), WPAV_Logger::count_since( 'tool_salts', '2000-01-01' ) > 0 || ! empty( $manual['salts'] ), false, WPAV_Utils::admin_url( 'tools' ) ),
			array( 'updates', __( 'Install all updates', 'wpav' ), __( 'Outdated plugins are how most sites get hacked.', 'wpav' ), ! $updates['core'] && ! $updates['plugins'] && ! $updates['themes'], true, admin_url( 'update-core.php' ) ),
			array( 'unused', __( 'Delete plugins and themes you do not use', 'wpav' ), '', ! $inactive, true, admin_url( 'plugins.php?plugin_status=inactive' ) ),
			array( 'hosting', __( 'Change the hosting, FTP/SFTP and database passwords', 'wpav' ), __( 'Attackers often keep these after a hack. After changing the database password, update it in wp-config.php.', 'wpav' ), ! empty( $manual['hosting'] ), false, '' ),
			array( 'backup', __( 'Make a fresh backup now that the site is clean', 'wpav' ), __( 'Keep it outside the server (for example with your host or in cloud storage).', 'wpav' ), ! empty( $manual['backup'] ), false, '' ),
			array( 'claude', __( 'Add your Anthropic API key for Claude analysis', 'wpav' ), '', WPAV_AI::is_ready(), true, WPAV_Utils::admin_url( 'settings', array( 'tab' => 'ai' ) ) ),
		);
		$out = array();
		foreach ( $steps as $s ) {
			$out[] = array(
				'key'   => $s[0],
				'label' => $s[1],
				'help'  => $s[2],
				'done'  => (bool) $s[3],
				'auto'  => (bool) $s[4],
				'link'  => $s[5],
			);
		}
		return $out;
	}
}

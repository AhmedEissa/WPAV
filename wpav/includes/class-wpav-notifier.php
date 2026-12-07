<?php
/**
 * E-mail notifications: security alerts, scan results, the periodic health
 * report. HTML e-mails with a plain-text part and the WPAV logo.
 *
 * During an attack many alerts can fire at once. To keep the inbox usable,
 * at most a few alerts are sent per hour; the rest are collected and sent as
 * one digest e-mail.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Notifier.
 */
class WPAV_Notifier {

	const LAST_REPORT  = 'wpav_last_report';
	const BACKLOG      = 'wpav_mail_backlog';
	const RATE         = 'wpav_mail_rate';
	const MAX_PER_HOUR = 10;
	const LOGO_CID     = 'wpav-logo';

	/**
	 * Data for the phpmailer_init hook during our own send.
	 *
	 * @var array|null
	 */
	private static $sending = null;

	/**
	 * Last mail error (from wp_mail_failed).
	 *
	 * @var string
	 */
	private static $last_error = '';

	/* ------------------------------------------------------------------
	 * Alerts
	 * ------------------------------------------------------------------ */

	/**
	 * Sends a security alert.
	 *
	 * @param string $category threats|users|admin_login|lockouts|system.
	 * @param string $subject  Subject (without site name).
	 * @param string $intro    First paragraph.
	 * @param array  $facts    Label => value (values may contain line breaks).
	 * @param array  $opts     { severity, advice (string[]), button (array(label, url)), throttle (key), ttl (seconds),
	 *                         force (send even when the hourly allowance is used up: for an alert that cannot wait for the digest) }.
	 * @return bool Sent.
	 */
	public static function alert( $category, $subject, $intro, array $facts = array(), array $opts = array() ) {
		$opts = wp_parse_args(
			$opts,
			array(
				'severity' => 'medium',
				'advice'   => array(),
				'button'   => null,
				'throttle' => '',
				'ttl'      => HOUR_IN_SECONDS,
				'force'    => false,
			)
		);
		if ( ! self::category_enabled( $category ) ) {
			return false;
		}
		if ( $opts['throttle'] ) {
			$key = 'wpav_nt_' . md5( $opts['throttle'] );
			if ( get_transient( $key ) ) {
				return false;
			}
			set_transient( $key, 1, max( 60, (int) $opts['ttl'] ) );
		}
		if ( ! self::take_rate_slot( $opts['severity'] ) && ! $opts['force'] ) {
			self::add_to_backlog( $subject, $intro, $opts['severity'] );
			return false;
		}
		$html = self::render(
			array(
				'title'    => $subject,
				'severity' => $opts['severity'],
				'intro'    => $intro,
				'facts'    => $facts,
				'advice'   => (array) $opts['advice'],
				'button'   => $opts['button'],
			)
		);
		return self::send( self::subject( $subject, $opts['severity'] ), $html );
	}

	/**
	 * Whether alerts of a category are switched on.
	 *
	 * @param string $category Category.
	 * @return bool
	 */
	public static function category_enabled( $category ) {
		$map = array(
			'threats'     => 'alert_threats',
			'users'       => 'alert_users',
			'admin_login' => 'alert_admin_login',
			'lockouts'    => 'alert_lockouts',
		);
		return isset( $map[ $category ] ) ? (bool) WPAV_Settings::get( $map[ $category ] ) : true;
	}

	/**
	 * Takes one slot of the hourly e-mail allowance. Critical alerts may use
	 * a few more slots than the others.
	 *
	 * @param string $severity Severity.
	 * @return bool
	 */
	private static function take_rate_slot( $severity ) {
		$rate = get_option( self::RATE );
		$now  = time();
		if ( ! is_array( $rate ) || $now - (int) $rate['start'] >= HOUR_IN_SECONDS ) {
			$rate = array(
				'start' => $now,
				'count' => 0,
			);
		}
		$limit = 'critical' === $severity ? self::MAX_PER_HOUR + 5 : self::MAX_PER_HOUR;
		if ( $rate['count'] >= $limit ) {
			return false;
		}
		$rate['count']++;
		update_option( self::RATE, $rate, false );
		return true;
	}

	/**
	 * Keeps an alert that exceeded the hourly allowance for the digest.
	 *
	 * @param string $subject  Subject.
	 * @param string $intro    Text.
	 * @param string $severity Severity.
	 */
	private static function add_to_backlog( $subject, $intro, $severity ) {
		$backlog   = get_option( self::BACKLOG, array() );
		$backlog   = is_array( $backlog ) ? $backlog : array();
		$backlog[] = array(
			'time'     => time(),
			'subject'  => wp_strip_all_tags( $subject ),
			'intro'    => wp_trim_words( wp_strip_all_tags( $intro ), 40 ),
			'severity' => $severity,
		);
		update_option( self::BACKLOG, array_slice( $backlog, -100 ), false );
		if ( ! wp_next_scheduled( 'wpav_mail_digest' ) ) {
			$rate = get_option( self::RATE );
			$at   = is_array( $rate ) ? (int) $rate['start'] + HOUR_IN_SECONDS + 60 : time() + HOUR_IN_SECONDS;
			wp_schedule_single_event( max( time() + 60, $at ), 'wpav_mail_digest' );
		}
	}

	/**
	 * Sends the collected alerts as one e-mail (cron).
	 */
	public static function send_digest() {
		$backlog = get_option( self::BACKLOG, array() );
		if ( ! is_array( $backlog ) || ! $backlog ) {
			return;
		}
		delete_option( self::BACKLOG );
		$worst = 'info';
		$rows  = array();
		foreach ( $backlog as $item ) {
			$worst  = WPAV_Utils::max_severity( $worst, $item['severity'] );
			$rows[] = array( WPAV_Utils::local_ts( $item['time'] ), array( 'sev' => $item['severity'] ), $item['subject'] . ( $item['intro'] ? ' — ' . $item['intro'] : '' ) );
		}
		$count = count( $backlog );
		/* translators: %d: number of alerts */
		$title = sprintf( _n( '%d more security alert', '%d more security alerts', $count, 'wpav' ), $count );
		$html  = self::render(
			array(
				'title'    => $title,
				'severity' => $worst,
				'intro'    => __( 'WPAV limits how many alert e-mails it sends per hour so your inbox stays usable during an attack. These alerts were collected in the meantime. All of them are also in the WPAV activity log.', 'wpav' ),
				'tables'   => array(
					array(
						'head' => array( __( 'Time', 'wpav' ), __( 'Severity', 'wpav' ), __( 'Alert', 'wpav' ) ),
						'rows' => $rows,
					),
				),
				'button'   => array( __( 'Open the activity log', 'wpav' ), WPAV_Utils::admin_url( 'log' ) ),
			)
		);
		self::send( self::subject( $title, $worst ), $html );
	}

	/**
	 * The plugin was deactivated: malware often switches security plugins off.
	 */
	public static function alert_deactivated() {
		$user = wp_get_current_user();
		$who  = $user && $user->exists() ? $user->user_login : __( 'unknown (no signed-in user — possibly malicious code)', 'wpav' );
		self::alert(
			'system',
			__( 'WPAV was deactivated', 'wpav' ),
			__( 'The WPAV security plugin was just switched off on your website. The site is no longer protected or monitored. If you or your web developer did not do this, the site may be compromised again: sign in, reactivate WPAV and run a full scan.', 'wpav' ),
			array(
				__( 'By user', 'wpav' )    => $who,
				__( 'IP address', 'wpav' ) => WPAV_Utils::client_ip(),
				__( 'How', 'wpav' )        => WPAV_Utils::context_label(),
				__( 'Time', 'wpav' )       => WPAV_Utils::local_ts( time() ),
			),
			array(
				'severity' => 'high',
				'button'   => array( __( 'Open the Plugins screen', 'wpav' ), admin_url( 'plugins.php' ) ),
				'throttle' => 'deactivated',
				'ttl'      => 5 * MINUTE_IN_SECONDS,
				'force'    => true, // A deactivated WPAV never sends the digest: now or never.
			)
		);
	}

	/**
	 * Automatic fixes were rolled back because the site stopped working.
	 *
	 * @param int[] $ids Finding IDs whose fix was undone.
	 */
	public static function rollback_alert( array $ids ) {
		$files = array();
		foreach ( array_slice( $ids, 0, 20 ) as $id ) {
			$f = WPAV_Findings::get( $id );
			if ( $f ) {
				$files[] = $f['path'];
			}
		}
		self::alert(
			'system',
			__( 'Automatic fixes were undone to keep your site online', 'wpav' ),
			__( 'WPAV fixed some infected files, but afterwards your website stopped responding normally. To keep the site online, WPAV put those files back the way they were. They still need attention: an infected file the site depends on usually has to be cleaned by hand or replaced with a fresh copy.', 'wpav' ),
			array(
				__( 'Changes undone', 'wpav' ) => count( $ids ),
				__( 'Files', 'wpav' )          => $files ? implode( "\n", $files ) : '—',
			),
			array(
				'severity' => 'high',
				'advice'   => array(
					__( 'Open WPAV → Findings, look at each file and use "Clean with Claude" or ask your web developer to clean it.', 'wpav' ),
					__( 'If a file belongs to a plugin or theme, reinstalling that plugin or theme from WordPress.org replaces it with a clean copy.', 'wpav' ),
				),
				'button'   => array( __( 'Review the findings', 'wpav' ), WPAV_Utils::admin_url( 'findings' ) ),
			)
		);
	}

	/* ------------------------------------------------------------------
	 * Scan results
	 * ------------------------------------------------------------------ */

	/**
	 * E-mail after a scan when it found something new or fixed something.
	 * The first scan after installation always sends a report.
	 *
	 * @param array $summary Scan summary.
	 * @return bool Sent.
	 */
	public static function scan_completed( array $summary ) {
		$initial = 'initial' === $summary['trigger'];
		if ( ! $initial && ! WPAV_Settings::get( 'alert_threats' ) ) {
			return false;
		}
		$new     = self::findings_by_id( isset( $summary['new_ids'] ) ? $summary['new_ids'] : array() );
		$rem     = is_array( $summary['remediation'] ) ? $summary['remediation'] : array();
		$actions = isset( $rem['actions'] ) ? $rem['actions'] : array();
		$undone  = isset( $rem['reverted'] ) ? array_map( 'intval', $rem['reverted'] ) : array();
		$open    = $summary['open'];

		// What still needs attention among the new findings.
		$worst_open = '';
		$relevant   = 0;
		foreach ( $new as $f ) {
			if ( WPAV_Utils::severity_rank( $f['severity'] ) >= WPAV_Utils::severity_rank( 'medium' ) ) {
				$relevant++;
				if ( 'open' === $f['status'] ) {
					$worst_open = $worst_open ? WPAV_Utils::max_severity( $worst_open, $f['severity'] ) : $f['severity'];
				}
			}
		}
		if ( ! $initial && ! $relevant && ! $actions ) {
			return false;
		}

		$health = $summary['health'];
		$fixed  = 0;
		foreach ( $actions as $a ) {
			$fixed += in_array( (int) $a['id'], $undone, true ) ? 0 : 1;
		}
		// Serious issues from earlier scans: counted under "Still open" but not listed in this e-mail.
		$older = (int) $open['critical'] + (int) $open['high'];
		foreach ( $new as $f ) {
			if ( 'open' === $f['status'] && in_array( $f['severity'], array( 'critical', 'high' ), true ) ) {
				$older--;
			}
		}
		$older = max( 0, $older );
		if ( $worst_open ) {
			$severity = $worst_open;
			$title    = __( 'Security issues on your website need attention', 'wpav' );
			$intro    = $fixed
				/* translators: %d: number of fixes */
				? sprintf( _n( 'The latest security scan found new problems. WPAV fixed %d of them automatically; the others below need a decision from you or your web developer.', 'The latest security scan found new problems. WPAV fixed %d of them automatically; the others below need a decision from you or your web developer.', $fixed, 'wpav' ), $fixed )
				: __( 'The latest security scan found new problems that need a decision from you or your web developer.', 'wpav' );
			if ( $older ) {
				/* translators: %d: number of issues */
				$intro .= ' ' . sprintf( _n( '%d serious issue from an earlier scan is also still open (see WPAV → Findings).', '%d serious issues from earlier scans are also still open (see WPAV → Findings).', $older, 'wpav' ), $older );
			}
		} elseif ( $fixed ) {
			$severity = 'medium';
			$title    = __( 'Threats found and fixed automatically', 'wpav' );
			/* translators: %d: number of fixes */
			$intro = sprintf( _n( 'The latest security scan found threats on your website and WPAV fixed them automatically (%d change). The details are below.', 'The latest security scan found threats on your website and WPAV fixed them automatically (%d changes). The details are below.', $fixed, 'wpav' ), $fixed );
			// Serious issues from earlier scans may still be waiting for a decision.
			$intro .= ' ' . ( $older
				/* translators: %d: number of issues */
				? sprintf( _n( '%d serious issue from an earlier scan is still open and needs a decision in WPAV → Findings.', '%d serious issues from earlier scans are still open and need a decision in WPAV → Findings.', $older, 'wpav' ), $older )
				: __( 'Nothing else is needed from you unless you see something you did not expect.', 'wpav' ) );
		} elseif ( $initial && ! $open['total'] ) {
			$severity = 'ok';
			$title    = __( 'First scan complete: no threats found', 'wpav' );
			$intro    = __( 'WPAV finished its first full scan of your website and found no threats. From now on it scans the site automatically, watches user accounts and important settings, and e-mails you when something needs attention.', 'wpav' );
		} elseif ( $initial ) {
			$severity = $open['critical'] ? 'critical' : ( $open['high'] ? 'high' : 'medium' );
			$title    = __( 'First scan complete', 'wpav' );
			$intro    = __( 'WPAV finished its first full scan of your website. The results are below. From now on it scans the site automatically and e-mails you when something needs attention.', 'wpav' );
		} else {
			$severity = 'medium';
			$title    = __( 'Security scan results', 'wpav' );
			$intro    = __( 'The latest security scan found new items to review.', 'wpav' );
		}

		$facts = array(
			__( 'Health score', 'wpav' )  => self::health_text( $health ),
			__( 'Files checked', 'wpav' ) => number_format_i18n( $summary['counts']['files'] ),
			__( 'New issues', 'wpav' )    => number_format_i18n( count( $new ) ),
			__( 'Fixed now', 'wpav' )     => number_format_i18n( $fixed ),
			__( 'Still open', 'wpav' )    => self::open_text( $open ),
			__( 'Scan time', 'wpav' )     => human_time_diff( 0, max( 1, (int) $summary['duration'] ) ),
		);
		if ( ! $summary['core_ok'] ) {
			$facts[ __( 'Note', 'wpav' ) ] = __( 'The official WordPress checksums could not be downloaded, so core files were only checked for malware patterns.', 'wpav' );
		}

		$tables = array();
		if ( $actions ) {
			$rows = array();
			foreach ( array_slice( $actions, 0, 25 ) as $a ) {
				$rows[] = array(
					in_array( (int) $a['id'], $undone, true ) ? __( 'Undone (site broke)', 'wpav' ) : self::action_label( $a['action'] ),
					$a['path'] ? $a['path'] : '—',
				);
			}
			$tables[] = array(
				'title' => __( 'What WPAV fixed', 'wpav' ),
				'head'  => array( __( 'Action', 'wpav' ), __( 'File', 'wpav' ) ),
				'rows'  => $rows,
				'more'  => max( 0, count( $actions ) - 25 ),
			);
		}
		$still = array_filter(
			$new,
			static function ( $f ) {
				return 'open' === $f['status'];
			}
		);
		if ( $still ) {
			$tables[] = self::findings_table( __( 'Needs attention', 'wpav' ), $still );
		}

		$advice = array();
		if ( $worst_open ) {
			$advice[] = __( 'Open WPAV → Findings. Each item explains what was found and offers the safe actions (restore the original file, quarantine, clean with Claude, or mark as safe).', 'wpav' );
			$advice[] = __( 'Not sure? Forward this e-mail to your web developer.', 'wpav' );
		}
		if ( ! empty( $summary['notes'] ) ) {
			foreach ( array_slice( $summary['notes'], 0, 5 ) as $note ) {
				$advice[] = $note;
			}
		}
		$html = self::render(
			array(
				'title'    => $title,
				'severity' => $severity,
				'intro'    => $intro,
				'facts'    => $facts,
				'tables'   => $tables,
				'advice'   => $advice,
				'button'   => array( __( 'Open WPAV', 'wpav' ), WPAV_Utils::admin_url( $still || $open['critical'] || $open['high'] ? 'findings' : '' ) ),
			)
		);
		return self::send( self::subject( $title, $severity ), $html );
	}

	/* ------------------------------------------------------------------
	 * Periodic health report
	 * ------------------------------------------------------------------ */

	/**
	 * Sends the daily/weekly report when it is due (called hourly by cron).
	 */
	public static function maybe_send_report() {
		$freq = WPAV_Settings::get( 'report_frequency' );
		if ( 'off' === $freq ) {
			return;
		}
		$last = (int) get_option( self::LAST_REPORT, 0 );
		$now  = current_datetime();
		$hour = (int) $now->format( 'G' );
		if ( $hour < (int) WPAV_Settings::get( 'report_hour' ) ) {
			return;
		}
		if ( 'daily' === $freq ) {
			$due = ! $last || wp_date( 'Y-m-d', $last ) !== $now->format( 'Y-m-d' );
		} else {
			$due = ( (int) $now->format( 'w' ) === (int) WPAV_Settings::get( 'report_day' ) && ( ! $last || time() - $last > 6 * DAY_IN_SECONDS ) )
				|| ( $last && time() - $last > 8 * DAY_IN_SECONDS ); // Missed the day (no cron run): send late rather than skip a week.
		}
		if ( $due ) {
			self::send_report();
		}
	}

	/**
	 * Builds and sends the health report.
	 *
	 * @return bool Sent.
	 */
	public static function send_report() {
		$last   = (int) get_option( self::LAST_REPORT, 0 );
		$period = 'daily' === WPAV_Settings::get( 'report_frequency' ) ? DAY_IN_SECONDS : WEEK_IN_SECONDS;
		$from   = $last ? max( $last, time() - 31 * DAY_IN_SECONDS ) : time() - $period;
		update_option( self::LAST_REPORT, time(), false ); // Before sending: never send twice if mail is slow.

		$data   = self::report_data( $from );
		$health = $data['health'];
		$ok     = ! $data['open']['critical'] && ! $data['open']['high'];
		/* translators: %s: health grade text */
		$title  = sprintf( __( 'Website security report: %s', 'wpav' ), $health['label'] );

		$intro = '';
		if ( WPAV_Settings::get( 'ai_report_summary' ) && WPAV_AI::is_ready() ) {
			$summary = WPAV_AI::summarize_report( self::ai_facts( $data ) );
			if ( ! is_wp_error( $summary ) && '' !== $summary ) {
				$intro = $summary;
			}
		}
		if ( '' === $intro ) {
			$intro = $ok
				? __( 'Your website looks healthy. WPAV keeps scanning it, watching user accounts and important settings, and fixes known threats automatically. The numbers for this period are below.', 'wpav' )
				: __( 'Your website has open security issues that need attention. The details are below; open WPAV → Findings to deal with them, or forward this e-mail to your web developer.', 'wpav' );
		}

		$facts = array(
			__( 'Period', 'wpav' )            => WPAV_Utils::local_ts( $from ) . ' – ' . WPAV_Utils::local_ts( time() ),
			__( 'Health score', 'wpav' )      => self::health_text( $health ),
			__( 'Last full scan', 'wpav' )    => $data['last_scan'] ? WPAV_Utils::local_ts( $data['last_scan']['finished'] ) : __( 'never', 'wpav' ),
			__( 'Open issues', 'wpav' )       => self::open_text( $data['open'] ),
			__( 'Threats fixed', 'wpav' )     => number_format_i18n( $data['fixed'] ),
			__( 'Accounts stopped', 'wpav' )  => number_format_i18n( $data['accounts'] ),
			__( 'Login lockouts', 'wpav' )    => number_format_i18n( $data['lockouts'] ),
			__( 'Updates waiting', 'wpav' )   => $data['updates_text'],
		);
		if ( $data['ai'] ) {
			$facts[ __( 'Claude usage this month', 'wpav' ) ] = $data['ai'];
		}

		$tables = array();
		if ( $data['recent'] ) {
			$tables[] = self::findings_table( __( 'Security events in this period', 'wpav' ), $data['recent'] );
		}
		$advice = array();
		if ( $data['updates_count'] ) {
			$advice[] = __( 'Install the waiting updates (Dashboard → Updates). Outdated plugins are the most common way websites get hacked.', 'wpav' );
		}
		if ( ! $data['last_scan'] || time() - (int) $data['last_scan']['finished'] > 3 * DAY_IN_SECONDS ) {
			$advice[] = __( 'No full scan finished in the last three days. WordPress runs scheduled tasks only when the site has visitors; ask your host to set up a real cron job, or run a scan from the WPAV dashboard.', 'wpav' );
		}
		if ( 'ready' !== $data['ai_state'] && 'off' !== $data['ai_state'] ) {
			$advice[] = WPAV_AI::status()['message'];
		}
		$severity = $data['open']['critical'] ? 'critical' : ( $data['open']['high'] ? 'high' : ( $data['open']['medium'] ? 'medium' : 'ok' ) );
		$html     = self::render(
			array(
				'title'    => $title,
				'severity' => $severity,
				'intro'    => $intro,
				'facts'    => $facts,
				'tables'   => $tables,
				'advice'   => $advice,
				'button'   => array( __( 'Open WPAV', 'wpav' ), WPAV_Utils::admin_url() ),
			)
		);
		$sent = self::send( self::subject( $title, $severity, false ), $html );
		WPAV_Logger::log( 'report_sent', $sent ? __( 'Security report e-mailed.', 'wpav' ) : __( 'Security report could not be e-mailed.', 'wpav' ), $sent ? 'info' : 'medium' );
		return $sent;
	}

	/**
	 * Numbers for the report.
	 *
	 * @param int $from Period start (timestamp).
	 * @return array
	 */
	public static function report_data( $from ) {
		global $wpdb;
		$table   = WPAV_Findings::table();
		$since   = gmdate( 'Y-m-d H:i:s', $from );
		$fixed   = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE updated_at >= %s AND status IN ('quarantined','restored','cleaned','deleted') AND type NOT LIKE %s", $since, 'user%' ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$account = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE updated_at >= %s AND type IN ('user_unapproved','user_violation','user_hidden') AND status IN ('quarantined','deleted')", $since ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$recent  = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE first_seen >= %s AND severity IN ('critical','high','medium') ORDER BY FIELD(severity,'critical','high','medium'), id DESC LIMIT 15", $since ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		$updates = self::updates();
		$parts   = array();
		if ( $updates['core'] ) {
			/* translators: %s: version */
			$parts[] = sprintf( __( 'WordPress %s', 'wpav' ), $updates['core'] );
		}
		if ( $updates['plugins'] ) {
			/* translators: %d: count */
			$parts[] = sprintf( _n( '%d plugin', '%d plugins', count( $updates['plugins'] ), 'wpav' ), count( $updates['plugins'] ) ) . ' (' . implode( ', ', array_slice( $updates['plugins'], 0, 8 ) ) . ')';
		}
		if ( $updates['themes'] ) {
			/* translators: %d: count */
			$parts[] = sprintf( _n( '%d theme', '%d themes', count( $updates['themes'] ), 'wpav' ), count( $updates['themes'] ) );
		}

		$ai_text = '';
		if ( WPAV_AI::has_key() ) {
			$u       = WPAV_AI::usage();
			$budget  = (float) WPAV_Settings::get( 'ai_monthly_budget' );
			/* translators: 1: cost, 2: requests */
			$ai_text = sprintf( __( 'about $%1$s (%2$d requests)', 'wpav' ), number_format_i18n( (float) $u['cost'], 2 ), (int) $u['requests'] );
			if ( $budget > 0 ) {
				/* translators: %s: budget */
				$ai_text .= ' ' . sprintf( __( 'of a $%s budget', 'wpav' ), number_format_i18n( $budget, 2 ) );
			}
		}
		$last_scan = get_option( WPAV_Scanner::LAST );
		return array(
			'health'        => WPAV_Health::score(),
			'open'          => WPAV_Findings::open_counts(),
			'fixed'         => $fixed,
			'accounts'      => $account,
			'lockouts'      => WPAV_Logger::count_since( 'login_lockout', $since ),
			'recent'        => $recent ? $recent : array(),
			'updates'       => $updates,
			'updates_count' => ( $updates['core'] ? 1 : 0 ) + count( $updates['plugins'] ) + count( $updates['themes'] ),
			'updates_text'  => $parts ? implode( '; ', $parts ) : __( 'none', 'wpav' ),
			'last_scan'     => is_array( $last_scan ) ? $last_scan : null,
			'ai'            => $ai_text,
			'ai_state'      => WPAV_AI::status()['state'],
		);
	}

	/**
	 * Report facts for the Claude summary: counts, finding types and file
	 * paths only. No account names, e-mail or IP addresses are sent.
	 *
	 * @param array $data Report data.
	 * @return array
	 */
	private static function ai_facts( array $data ) {
		$events = array();
		foreach ( $data['recent'] as $f ) {
			$is_account = 0 === strpos( $f['type'], 'user_' ) || in_array( $f['type'], array( 'app_password', 'admin_username' ), true );
			$events[]   = array(
				'type'     => WPAV_Findings::type_label( $f['type'] ),
				'severity' => $f['severity'],
				'file'     => $is_account ? '' : $f['path'],
				'status'   => $f['status'],
			);
		}
		return array(
			'health_score'         => $data['health']['score'],
			'health_label'         => $data['health']['label'],
			'open_issues'          => $data['open'],
			'threats_fixed'        => $data['fixed'],
			'accounts_stopped'     => $data['accounts'],
			'login_lockouts'       => $data['lockouts'],
			'updates_waiting'      => $data['updates_count'],
			'last_scan_days_ago'   => $data['last_scan'] ? round( ( time() - (int) $data['last_scan']['finished'] ) / DAY_IN_SECONDS, 1 ) : null,
			'events'               => $events,
			'health_problems'      => array_values( wp_list_pluck( $data['health']['factors'], 'label' ) ),
		);
	}

	/**
	 * Available updates from WordPress' own update checks.
	 *
	 * @return array { core: version|'', plugins: names[], themes: names[] }
	 */
	public static function updates() {
		$out  = array(
			'core'    => '',
			'plugins' => array(),
			'themes'  => array(),
		);
		$core = get_site_transient( 'update_core' );
		if ( is_object( $core ) && ! empty( $core->updates ) ) {
			foreach ( $core->updates as $u ) {
				if ( isset( $u->response ) && 'upgrade' === $u->response && version_compare( $u->current, get_bloginfo( 'version' ), '>' ) ) {
					$out['core'] = $u->current;
					break;
				}
			}
		}
		$plugins = get_site_transient( 'update_plugins' );
		if ( is_object( $plugins ) && ! empty( $plugins->response ) ) {
			if ( ! function_exists( 'get_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			$all = get_plugins();
			foreach ( array_keys( (array) $plugins->response ) as $file ) {
				$out['plugins'][] = isset( $all[ $file ]['Name'] ) ? $all[ $file ]['Name'] : dirname( $file );
			}
		}
		$themes = get_site_transient( 'update_themes' );
		if ( is_object( $themes ) && ! empty( $themes->response ) ) {
			foreach ( array_keys( (array) $themes->response ) as $slug ) {
				$theme           = wp_get_theme( $slug );
				$out['themes'][] = $theme->exists() ? $theme->get( 'Name' ) : $slug;
			}
		}
		return $out;
	}

	/**
	 * Test e-mail (Settings → Notifications).
	 *
	 * @return array { ok, message }
	 */
	public static function send_test() {
		$html = self::render(
			array(
				'title'    => __( 'Test e-mail from WPAV', 'wpav' ),
				'severity' => 'ok',
				'intro'    => __( 'This is a test. If you can read it, WPAV security alerts and reports will reach this inbox. Tip: add the sender address to your contacts so alerts do not end up in spam.', 'wpav' ),
				'facts'    => array(
					__( 'Website', 'wpav' ) => home_url( '/' ),
					__( 'Sent at', 'wpav' ) => WPAV_Utils::local_ts( time() ),
				),
			)
		);
		$ok = self::send( self::subject( __( 'Test e-mail', 'wpav' ), 'ok', false ), $html );
		return array(
			'ok'      => $ok,
			'message' => $ok
				/* translators: %s: recipients */
				? sprintf( __( 'Test e-mail sent to %s. Check the inbox (and the spam folder).', 'wpav' ), implode( ', ', WPAV_Settings::notify_emails() ) )
				/* translators: %s: error */
				: sprintf( __( 'WordPress could not send the e-mail: %s. Many hosts need an SMTP plugin for reliable e-mail.', 'wpav' ), self::$last_error ? self::$last_error : __( 'unknown error', 'wpav' ) ),
		);
	}

	/* ------------------------------------------------------------------
	 * Building blocks
	 * ------------------------------------------------------------------ */

	/**
	 * Findings for a list of IDs, most severe first.
	 *
	 * @param int[] $ids IDs.
	 * @return array[]
	 */
	private static function findings_by_id( array $ids ) {
		global $wpdb;
		$ids = array_slice( array_filter( array_map( 'intval', $ids ) ), 0, 500 );
		if ( ! $ids ) {
			return array();
		}
		$table = WPAV_Findings::table();
		$in    = implode( ',', $ids );
		return (array) $wpdb->get_results( "SELECT * FROM {$table} WHERE id IN ({$in}) ORDER BY FIELD(severity,'critical','high','medium','low','info'), id ASC", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}

	/**
	 * A table of findings.
	 *
	 * @param string  $title    Heading.
	 * @param array[] $findings Rows.
	 * @return array Table spec.
	 */
	private static function findings_table( $title, array $findings ) {
		$rows = array();
		foreach ( array_slice( array_values( $findings ), 0, 20 ) as $f ) {
			$what = $f['title'] ? $f['title'] : WPAV_Findings::type_label( $f['type'] );
			if ( $f['path'] && false === strpos( $what, $f['path'] ) ) {
				$what .= "\n" . $f['path'];
			}
			if ( 'done' === $f['ai_status'] && $f['ai_verdict'] ) {
				/* translators: 1: verdict, 2: confidence */
				$what .= "\n" . sprintf( __( 'Claude: %1$s (%2$d%%)', 'wpav' ), $f['ai_verdict'], (int) $f['ai_confidence'] );
			}
			$rows[] = array( array( 'sev' => $f['severity'] ), $what, self::status_label( $f['status'] ) );
		}
		return array(
			'title' => $title,
			'head'  => array( __( 'Severity', 'wpav' ), __( 'Issue', 'wpav' ), __( 'Status', 'wpav' ) ),
			'rows'  => $rows,
			'more'  => max( 0, count( $findings ) - 20 ),
		);
	}

	/**
	 * "82/100 – Good".
	 *
	 * @param array|null $health Health.
	 * @return string
	 */
	private static function health_text( $health ) {
		if ( ! is_array( $health ) ) {
			return '—';
		}
		return (int) $health['score'] . '/100 – ' . $health['label'];
	}

	/**
	 * "2 critical, 1 high" or "none".
	 *
	 * @param array $open Open counts.
	 * @return string
	 */
	private static function open_text( array $open ) {
		$parts = array();
		foreach ( array( 'critical', 'high', 'medium', 'low' ) as $sev ) {
			if ( ! empty( $open[ $sev ] ) ) {
				$parts[] = number_format_i18n( $open[ $sev ] ) . ' ' . strtolower( self::severity_label( $sev ) );
			}
		}
		return $parts ? implode( ', ', $parts ) : __( 'none', 'wpav' );
	}

	/**
	 * Label of a severity.
	 *
	 * @param string $sev Severity.
	 * @return string
	 */
	public static function severity_label( $sev ) {
		$labels = array(
			'critical' => __( 'Critical', 'wpav' ),
			'high'     => __( 'High', 'wpav' ),
			'medium'   => __( 'Medium', 'wpav' ),
			'low'      => __( 'Low', 'wpav' ),
			'info'     => __( 'Info', 'wpav' ),
			'ok'       => __( 'All good', 'wpav' ),
		);
		return isset( $labels[ $sev ] ) ? $labels[ $sev ] : $sev;
	}

	/**
	 * Label of a finding status.
	 *
	 * @param string $status Status.
	 * @return string
	 */
	public static function status_label( $status ) {
		$labels = array(
			'open'        => __( 'Open', 'wpav' ),
			'quarantined' => __( 'Quarantined', 'wpav' ),
			'restored'    => __( 'Restored', 'wpav' ),
			'cleaned'     => __( 'Cleaned', 'wpav' ),
			'deleted'     => __( 'Removed', 'wpav' ),
			'ignored'     => __( 'Marked safe', 'wpav' ),
			'resolved'    => __( 'Resolved', 'wpav' ),
		);
		return isset( $labels[ $status ] ) ? $labels[ $status ] : $status;
	}

	/**
	 * Label of an automatic action.
	 *
	 * @param string $action Action.
	 * @return string
	 */
	public static function action_label( $action ) {
		$action = (string) $action;
		// Stored results carry an "auto_" prefix when WPAV acted on its own.
		$base   = 0 === strpos( $action, 'auto_' ) ? substr( $action, 5 ) : $action;
		$labels = array(
			'quarantine'      => __( 'Quarantined', 'wpav' ),
			'quarantined'     => __( 'Quarantined', 'wpav' ),
			'restore'         => __( 'Restored original', 'wpav' ),
			'restored'        => __( 'Restored original', 'wpav' ),
			'clean'           => __( 'Removed injected code', 'wpav' ),
			'cleaned'         => __( 'Removed injected code', 'wpav' ),
			'fix_option'      => __( 'Setting repaired', 'wpav' ),
			'fixed'           => __( 'Setting repaired', 'wpav' ),
			'removed'         => __( 'Removed (a backup is in the quarantine)', 'wpav' ),
			'reverted'        => __( 'Fix undone because the site stopped working', 'wpav' ),
			'undone'          => __( 'Fix undone', 'wpav' ),
			'deleted'         => __( 'Account deleted (a copy is in the quarantine)', 'wpav' ),
			'blocked'         => __( 'Account locked', 'wpav' ),
			'approved'        => __( 'Account approved', 'wpav' ),
			'accepted'        => __( 'Accepted as normal', 'wpav' ),
			'ignored'         => __( 'Ignored', 'wpav' ),
			'gone'            => __( 'Already gone', 'wpav' ),
			'rights_restored' => __( 'Account rights given back', 'wpav' ),
			'user_restored'   => __( 'Account restored from the quarantine', 'wpav' ),
			'ai_clean'        => __( 'Closed: Claude found it harmless', 'wpav' ),
		);
		if ( isset( $labels[ $base ] ) ) {
			return $labels[ $base ];
		}
		if ( 0 === strpos( $base, 'user_' ) ) {
			return __( 'Account stopped', 'wpav' );
		}
		return $action;
	}

	/**
	 * Subject line: "[Site] Subject", urgent ones marked.
	 *
	 * @param string $subject  Subject.
	 * @param string $severity Severity.
	 * @param bool   $mark     Mark critical/high alerts.
	 * @return string
	 */
	private static function subject( $subject, $severity, $mark = true ) {
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$site = '' !== trim( $site ) ? $site : wp_parse_url( home_url(), PHP_URL_HOST );
		$pre  = '';
		if ( $mark && 'critical' === $severity ) {
			$pre = __( 'URGENT: ', 'wpav' );
		} elseif ( $mark && 'high' === $severity ) {
			$pre = __( 'Security alert: ', 'wpav' );
		}
		return '[' . $site . '] ' . $pre . wp_strip_all_tags( $subject );
	}

	/**
	 * Colour of a severity.
	 *
	 * @param string $sev Severity.
	 * @return string
	 */
	private static function color( $sev ) {
		$colors = array(
			'critical' => '#b32d2e',
			'high'     => '#d63638',
			'medium'   => '#b26200',
			'low'      => '#2271b1',
			'info'     => '#2271b1',
			'ok'       => '#00a32a',
		);
		return isset( $colors[ $sev ] ) ? $colors[ $sev ] : '#2271b1';
	}

	/**
	 * Renders an HTML e-mail (all values are escaped here).
	 *
	 * @param array $m { title, severity, intro, facts, tables, advice, button }.
	 * @return string
	 */
	public static function render( array $m ) {
		$m     = wp_parse_args(
			$m,
			array(
				'title'    => '',
				'severity' => 'info',
				'intro'    => '',
				'facts'    => array(),
				'tables'   => array(),
				'advice'   => array(),
				'button'   => null,
			)
		);
		$color = self::color( $m['severity'] );
		$font  = "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;";
		$site  = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$logo  = WPAV_URL . 'assets/images/logo-email.png';

		$h  = '<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' . esc_html( $m['title'] ) . '</title></head>';
		$h .= '<body style="margin:0;padding:0;background:#eef1f5;">';
		$h .= '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#eef1f5;"><tr><td align="center" style="padding:24px 12px;">';
		$h .= '<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="max-width:600px;width:100%;background:#ffffff;border-radius:10px;overflow:hidden;' . $font . 'color:#1d2327;">';
		$h .= '<tr><td style="padding:18px 24px 10px;"><img src="' . esc_url( $logo ) . '" width="165" height="90" alt="AppOne Antivirus with AI Support for WordPress" style="display:block;border:0;width:165px;height:90px;"></td></tr>';
		$h .= '<tr><td style="background:' . $color . ';color:#ffffff;padding:9px 24px;font-size:13px;font-weight:600;">' . esc_html( self::severity_label( $m['severity'] ) ) . ' &middot; ' . esc_html( $site ) . '</td></tr>';
		$h .= '<tr><td style="padding:22px 24px 8px;">';
		$h .= '<h1 style="margin:0 0 12px;font-size:21px;line-height:1.3;font-weight:700;">' . esc_html( $m['title'] ) . '</h1>';
		if ( '' !== $m['intro'] ) {
			$h .= '<p style="margin:0 0 18px;font-size:15px;line-height:1.6;">' . nl2br( esc_html( $m['intro'] ) ) . '</p>';
		}
		if ( $m['facts'] ) {
			$h .= '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;margin:0 0 18px;font-size:14px;">';
			foreach ( $m['facts'] as $label => $value ) {
				$value = is_array( $value ) ? implode( ', ', $value ) : (string) $value;
				$h    .= '<tr><td style="padding:7px 12px 7px 0;border-bottom:1px solid #eceef1;color:#50575e;width:38%;vertical-align:top;">' . esc_html( $label ) . '</td>';
				$h    .= '<td style="padding:7px 0;border-bottom:1px solid #eceef1;vertical-align:top;word-break:break-word;">' . nl2br( esc_html( $value ) ) . '</td></tr>';
			}
			$h .= '</table>';
		}
		foreach ( $m['tables'] as $t ) {
			if ( ! empty( $t['title'] ) ) {
				$h .= '<h2 style="margin:22px 0 8px;font-size:16px;">' . esc_html( $t['title'] ) . '</h2>';
			}
			$h .= '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;margin:0 0 8px;font-size:13px;">';
			if ( ! empty( $t['head'] ) ) {
				$h .= '<tr>';
				foreach ( $t['head'] as $col ) {
					$h .= '<th align="left" style="padding:6px 8px 6px 0;border-bottom:2px solid #dcdcde;color:#50575e;font-weight:600;">' . esc_html( $col ) . '</th>';
				}
				$h .= '</tr>';
			}
			foreach ( $t['rows'] as $row ) {
				$h .= '<tr>';
				foreach ( array_values( $row ) as $cell ) {
					$style = 'padding:7px 8px 7px 0;border-bottom:1px solid #eceef1;vertical-align:top;word-break:break-word;';
					if ( is_array( $cell ) && isset( $cell['sev'] ) ) {
						$style .= 'color:' . self::color( $cell['sev'] ) . ';font-weight:600;white-space:nowrap;';
						$cell   = self::severity_label( $cell['sev'] );
					}
					$h .= '<td style="' . $style . '">' . nl2br( esc_html( (string) $cell ) ) . '</td>';
				}
				$h .= '</tr>';
			}
			$h .= '</table>';
			if ( ! empty( $t['more'] ) ) {
				/* translators: %d: count */
				$h .= '<p style="margin:0 0 12px;font-size:13px;color:#50575e;">' . esc_html( sprintf( __( '…and %d more. See WPAV for the full list.', 'wpav' ), $t['more'] ) ) . '</p>';
			}
		}
		$advice = array_values( array_filter( array_map( 'strval', (array) $m['advice'] ) ) );
		if ( $advice ) {
			$h .= '<h2 style="margin:22px 0 8px;font-size:16px;">' . esc_html__( 'What to do', 'wpav' ) . '</h2><ul style="margin:0 0 12px;padding-left:20px;font-size:14px;line-height:1.55;">';
			foreach ( $advice as $line ) {
				$h .= '<li style="margin:0 0 6px;">' . nl2br( esc_html( $line ) ) . '</li>';
			}
			$h .= '</ul>';
		}
		if ( is_array( $m['button'] ) && 2 === count( $m['button'] ) ) {
			$h .= '<table role="presentation" cellpadding="0" cellspacing="0" style="margin:22px 0 10px;"><tr><td style="background:#2271b1;border-radius:6px;">';
			$h .= '<a href="' . esc_url( $m['button'][1] ) . '" style="display:inline-block;padding:12px 22px;color:#ffffff;text-decoration:none;font-weight:600;font-size:15px;">' . esc_html( $m['button'][0] ) . '</a></td></tr></table>';
		}
		$h .= '</td></tr>';
		$h .= '<tr><td style="padding:16px 24px;background:#f6f7f7;font-size:12px;line-height:1.5;color:#646970;">';
		/* translators: %s: site address */
		$h .= esc_html( sprintf( __( 'Sent by AppOne Antivirus with AI Support for WordPress (WPAV) on %s.', 'wpav' ), home_url( '/' ) ) ) . ' ';
		$h .= '<a href="' . esc_url( WPAV_Utils::admin_url( 'settings', array( 'tab' => 'notifications' ) ) ) . '" style="color:#2271b1;">' . esc_html__( 'Choose which e-mails you get', 'wpav' ) . '</a>';
		$h .= '<br>' . WPAV_Utils::copyright_link( 'color:#646970;' );
		$h .= '</td></tr></table></td></tr></table></body></html>';
		return $h;
	}

	/**
	 * Plain-text version of an HTML e-mail.
	 *
	 * @param string $html HTML.
	 * @return string
	 */
	private static function to_text( $html ) {
		$text = preg_replace( '#<head.*?</head>#si', '', $html );
		$text = preg_replace( '#<img[^>]*>#i', '', $text );
		$text = preg_replace( '#<a [^>]*href="([^"]+)"[^>]*>(.*?)</a>#si', '$2: $1', $text );
		$text = preg_replace( '#</(h1|h2|p|tr|li|ul|table)>#i', "\n", $text );
		$text = preg_replace( '#<li[^>]*>#i', '- ', $text );
		$text = preg_replace( '#</t[dh]>#i', "\t", $text );
		$text = preg_replace( '#<br\s*/?>#i', "\n", $text );
		$text = html_entity_decode( wp_strip_all_tags( $text ), ENT_QUOTES, 'UTF-8' );
		$text = preg_replace( "/[ \t]+\n/", "\n", $text );
		$text = preg_replace( "/\n{3,}/", "\n\n", $text );
		return trim( $text );
	}

	/**
	 * Sends an e-mail to the notification recipients.
	 *
	 * @param string $subject Subject.
	 * @param string $html    HTML body.
	 * @return bool
	 */
	public static function send( $subject, $html ) {
		self::$sending    = array(
			'text' => self::to_text( $html ),
			'logo' => WPAV_DIR . 'assets/images/logo-email.png',
			'url'  => WPAV_URL . 'assets/images/logo-email.png',
		);
		self::$last_error = '';
		add_action( 'phpmailer_init', array( __CLASS__, 'phpmailer_init' ), 99 );
		add_action( 'wp_mail_failed', array( __CLASS__, 'on_failed' ) );
		$headers = array( 'Content-Type: text/html; charset=UTF-8' );
		$sent    = false;
		try {
			$sent = wp_mail( WPAV_Settings::notify_emails(), $subject, $html, $headers );
		} catch ( Throwable $e ) {
			self::$last_error = $e->getMessage();
		}
		remove_action( 'phpmailer_init', array( __CLASS__, 'phpmailer_init' ), 99 );
		remove_action( 'wp_mail_failed', array( __CLASS__, 'on_failed' ) );
		self::$sending = null;
		if ( ! $sent ) {
			WPAV_Logger::log( 'mail_failed', sprintf( /* translators: 1: subject, 2: error */ __( 'E-mail "%1$s" could not be sent: %2$s', 'wpav' ), $subject, self::$last_error ? self::$last_error : 'wp_mail() returned false' ), 'medium' );
		}
		return (bool) $sent;
	}

	/**
	 * Adds the plain-text part and embeds the logo (only for our own e-mails).
	 *
	 * @param PHPMailer\PHPMailer\PHPMailer $mailer Mailer.
	 */
	public static function phpmailer_init( $mailer ) {
		if ( ! self::$sending ) {
			return;
		}
		$mailer->AltBody = self::$sending['text']; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
		if ( is_readable( self::$sending['logo'] ) ) {
			try {
				$mailer->addEmbeddedImage( self::$sending['logo'], self::LOGO_CID, 'wpav-logo.png', 'base64', 'image/png' );
				$mailer->Body = str_replace( esc_url( self::$sending['url'] ), 'cid:' . self::LOGO_CID, $mailer->Body ); // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
			} catch ( Throwable $e ) {
				// Keep the remote image URL.
				unset( $e );
			}
		}
	}

	/**
	 * Keeps the wp_mail error message.
	 *
	 * @param WP_Error $error Error.
	 */
	public static function on_failed( $error ) {
		if ( is_wp_error( $error ) ) {
			self::$last_error = $error->get_error_message();
		}
	}
}

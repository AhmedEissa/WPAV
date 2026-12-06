<?php
/**
 * Fixing threats: restore official files, quarantine malicious files, remove
 * injected code, undo. Automatic fixes are verified with a site health check
 * and rolled back if the site stops working.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Remediation.
 */
class WPAV_Remediation {

	/* ------------------------------------------------------------------
	 * Actions
	 * ------------------------------------------------------------------ */

	/**
	 * Applies an action to a finding.
	 *
	 * @param int    $id     Finding ID.
	 * @param string $action quarantine|restore|clean|ignore|reopen|undo|fix_option|user_approve|user_delete|user_block|user_unblock.
	 * @param bool   $auto   Automatic (scan) or manual.
	 * @return array|WP_Error { message }
	 */
	public static function apply( $id, $action, $auto = false ) {
		$f = WPAV_Findings::get( $id );
		if ( ! $f ) {
			return new WP_Error( 'wpav_missing', __( 'Finding not found.', 'wpav' ) );
		}
		if ( 0 === strpos( $action, 'user_' ) ) {
			return WPAV_User_Guard::finding_action( $f, substr( $action, 5 ) );
		}
		switch ( $action ) {
			case 'quarantine':
				return self::quarantine( $f, $auto );
			case 'restore':
				return 'core_missing' === $f['type'] ? self::restore_missing( $f ) : self::restore_original( $f, $auto );
			case 'clean':
				return self::clean( $f, $auto );
			case 'ignore':
				WPAV_Findings::update(
					$id,
					array(
						'status'       => 'ignored',
						'action_taken' => 'ignored',
					)
				);
				WPAV_Logger::log( 'finding_ignored', sprintf( /* translators: %s: title */ __( 'Marked as safe / ignored: %s', 'wpav' ), $f['title'] ), 'low', array( 'finding' => (int) $id ) );
				return array( 'message' => __( 'Marked as safe. It will not be reported again unless the file changes.', 'wpav' ) );
			case 'reopen':
				WPAV_Findings::update(
					$id,
					array(
						'status'       => 'open',
						'action_taken' => '',
					)
				);
				return array( 'message' => __( 'Reopened.', 'wpav' ) );
			case 'undo':
				return self::undo( $f );
			case 'fix_option':
				return WPAV_DB_Scanner::fix_finding( $f );
		}
		return new WP_Error( 'wpav_action', __( 'Unknown action.', 'wpav' ) );
	}

	/**
	 * Moves the finding's file into quarantine.
	 *
	 * @param array $f    Finding.
	 * @param bool  $auto Automatic.
	 * @return array|WP_Error
	 */
	private static function quarantine( array $f, $auto ) {
		if ( ! $f['path'] || ! in_array( $f['type'], WPAV_Findings::FILE_TYPES, true ) ) {
			return new WP_Error( 'wpav_not_file', __( 'This finding is not a file.', 'wpav' ) );
		}
		$abs = WPAV_Utils::abs_path( $f['path'] );
		$qid = WPAV_Quarantine::quarantine_file(
			$abs,
			array(
				'finding_id' => (int) $f['id'],
				'reason'     => $f['title'],
				'mode'       => 'move',
			)
		);
		if ( is_wp_error( $qid ) ) {
			return $qid;
		}
		WPAV_Findings::update(
			(int) $f['id'],
			array(
				'status'       => 'quarantined',
				'action_taken' => $auto ? 'auto_quarantined' : 'quarantined',
				'details'      => array_merge(
					WPAV_Utils::unjson( $f['details'] ),
					array(
						'quarantine_id' => $qid,
						'action_time'   => time(),
						'action_by'     => $auto ? 0 : get_current_user_id(),
					)
				),
			)
		);
		WPAV_Logger::log(
			$auto ? 'auto_quarantine' : 'quarantine',
			/* translators: %s: path */
			sprintf( __( 'Quarantined %s', 'wpav' ), $f['path'] ),
			'medium',
			array(
				'finding'    => (int) $f['id'],
				'quarantine' => $qid,
			)
		);
		return array(
			'message'       => __( 'The file was moved to the quarantine.', 'wpav' ),
			'quarantine_id' => $qid,
		);
	}

	/**
	 * Replaces a modified official file with the verified original.
	 *
	 * @param array $f    Finding.
	 * @param bool  $auto Automatic.
	 * @return array|WP_Error
	 */
	private static function restore_original( array $f, $auto ) {
		$original = WPAV_Integrity::original_for_finding( $f );
		if ( is_wp_error( $original ) ) {
			return $original;
		}
		$abs    = WPAV_Utils::abs_path( $f['path'] );
		$backup = 0;
		if ( is_file( $abs ) ) {
			$backup = WPAV_Quarantine::quarantine_file(
				$abs,
				array(
					'finding_id' => (int) $f['id'],
					/* translators: %s: title */
					'reason'     => sprintf( __( 'Backup before restoring the official file: %s', 'wpav' ), $f['title'] ),
					'mode'       => 'backup',
				)
			);
			if ( is_wp_error( $backup ) ) {
				return $backup;
			}
		} elseif ( ! is_dir( dirname( $abs ) ) ) {
			wp_mkdir_p( dirname( $abs ) );
		}
		if ( false === @file_put_contents( $abs, $original ) ) { // phpcs:ignore
			return new WP_Error( 'wpav_write', __( 'The official file could not be written (file permissions).', 'wpav' ) );
		}
		WPAV_Scanner::fim_refresh( $abs );
		WPAV_Findings::update(
			(int) $f['id'],
			array(
				'status'       => 'restored',
				'action_taken' => $auto ? 'auto_restored' : 'restored',
				'details'      => array_merge(
					WPAV_Utils::unjson( $f['details'] ),
					array(
						'quarantine_id' => $backup,
						'action_time'   => time(),
						'action_by'     => $auto ? 0 : get_current_user_id(),
					)
				),
			)
		);
		WPAV_Logger::log(
			$auto ? 'auto_restore' : 'restore',
			/* translators: %s: path */
			sprintf( __( 'Restored the official version of %s', 'wpav' ), $f['path'] ),
			'medium',
			array( 'finding' => (int) $f['id'] )
		);
		return array( 'message' => __( 'The official, verified version of the file was restored. The previous file is kept in the quarantine.', 'wpav' ) );
	}

	/**
	 * Restores missing core files.
	 *
	 * @param array $f Finding.
	 * @return array|WP_Error
	 */
	private static function restore_missing( array $f ) {
		$d       = WPAV_Utils::unjson( $f['details'] );
		$sums    = WPAV_Integrity::core_checksums( true );
		$version = get_bloginfo( 'version' );
		$done    = 0;
		$failed  = array();
		foreach ( isset( $d['files'] ) ? array_slice( (array) $d['files'], 0, 200 ) : array() as $file ) {
			$abs = WPAV_Utils::abspath() . $file;
			if ( file_exists( $abs ) || ! isset( $sums[ $file ] ) ) {
				continue;
			}
			$content = WPAV_Integrity::original_content( 'core', '', $version, $file, $sums[ $file ] );
			if ( is_wp_error( $content ) ) {
				$failed[] = $file;
				continue;
			}
			wp_mkdir_p( dirname( $abs ) );
			if ( false === @file_put_contents( $abs, $content ) ) { // phpcs:ignore
				$failed[] = $file;
				continue;
			}
			WPAV_Scanner::fim_refresh( $abs );
			$done++;
		}
		if ( ! $failed ) {
			WPAV_Findings::update(
				(int) $f['id'],
				array(
					'status'       => 'resolved',
					'action_taken' => 'restored',
				)
			);
		}
		WPAV_Logger::log( 'restore_missing', sprintf( /* translators: %d: count */ __( 'Restored %d missing core files.', 'wpav' ), $done ), 'medium' );
		/* translators: 1: restored count, 2: failed count */
		return array( 'message' => sprintf( __( '%1$d files restored, %2$d could not be restored.', 'wpav' ), $done, count( $failed ) ) );
	}

	/**
	 * Removes the lines Claude identified as injected code (validated first).
	 *
	 * @param array $f    Finding.
	 * @param bool  $auto Automatic.
	 * @return array|WP_Error
	 */
	private static function clean( array $f, $auto ) {
		$ai = WPAV_Utils::unjson( $f['ai_result'] );
		if ( empty( $ai['injected_lines'] ) ) {
			return new WP_Error( 'wpav_clean_none', __( 'Claude did not identify injected lines for this file.', 'wpav' ) );
		}
		$abs = WPAV_Utils::abs_path( $f['path'] );
		if ( ! is_file( $abs ) ) {
			return new WP_Error( 'wpav_clean_missing', __( 'The file no longer exists.', 'wpav' ) );
		}
		$content = (string) file_get_contents( $abs ); // phpcs:ignore
		if ( ! empty( $ai['sha256'] ) && ! hash_equals( $ai['sha256'], hash( 'sha256', $content ) ) ) {
			return new WP_Error( 'wpav_clean_changed', __( 'The file changed after Claude analysed it. Analyse it again first.', 'wpav' ) );
		}
		$cleaned = self::remove_lines( $content, $ai['injected_lines'] );
		if ( is_wp_error( $cleaned ) ) {
			return $cleaned;
		}
		$backup = WPAV_Quarantine::quarantine_file(
			$abs,
			array(
				'finding_id' => (int) $f['id'],
				/* translators: %s: title */
				'reason'     => sprintf( __( 'Backup before removing injected code: %s', 'wpav' ), $f['title'] ),
				'mode'       => 'backup',
			)
		);
		if ( is_wp_error( $backup ) ) {
			return $backup;
		}
		if ( false === @file_put_contents( $abs, $cleaned ) ) { // phpcs:ignore
			return new WP_Error( 'wpav_write', __( 'The cleaned file could not be written (file permissions).', 'wpav' ) );
		}
		WPAV_Scanner::fim_refresh( $abs );
		WPAV_Findings::update(
			(int) $f['id'],
			array(
				'status'       => 'cleaned',
				'action_taken' => $auto ? 'auto_cleaned' : 'cleaned',
				'details'      => array_merge(
					WPAV_Utils::unjson( $f['details'] ),
					array(
						'quarantine_id' => $backup,
						'action_time'   => time(),
						'action_by'     => $auto ? 0 : get_current_user_id(),
					)
				),
			)
		);
		WPAV_Logger::log( $auto ? 'auto_clean' : 'clean', sprintf( /* translators: %s: path */ __( 'Removed injected code from %s', 'wpav' ), $f['path'] ), 'medium', array( 'finding' => (int) $f['id'] ) );
		return array( 'message' => __( 'The injected code was removed. The original file is kept in the quarantine.', 'wpav' ) );
	}

	/**
	 * Removes line ranges and validates the result.
	 *
	 * @param string  $content Content.
	 * @param array[] $ranges  { start, end } (1-based, inclusive).
	 * @return string|WP_Error
	 */
	public static function remove_lines( $content, array $ranges ) {
		$eol    = false !== strpos( $content, "\r\n" ) ? "\r\n" : "\n";
		$lines  = explode( "\n", $content );
		$total  = count( $lines );
		$remove = array();
		foreach ( $ranges as $r ) {
			for ( $i = (int) $r['start']; $i <= (int) $r['end']; $i++ ) {
				if ( $i >= 1 && $i <= $total ) {
					$remove[ $i - 1 ] = true;
				}
			}
		}
		if ( ! $remove ) {
			return new WP_Error( 'wpav_clean_range', __( 'The suggested lines do not exist in the file.', 'wpav' ) );
		}
		if ( $total > 10 && count( $remove ) > 0.6 * $total ) {
			return new WP_Error( 'wpav_clean_too_much', __( 'Most of the file would be removed. Quarantine the whole file instead.', 'wpav' ) );
		}
		$kept = array();
		foreach ( $lines as $i => $line ) {
			if ( empty( $remove[ $i ] ) ) {
				$kept[] = rtrim( $line, "\r" );
			}
		}
		$new = implode( $eol, $kept );
		// An injected block before the real opening tag can leave an empty PHP block behind.
		$new = preg_replace( '/^<\?php\s*\?>\s*(?=<\?php)/', '', $new );

		if ( WPAV_Code_Analyzer::contains_php( $new ) && function_exists( 'token_get_all' ) && defined( 'TOKEN_PARSE' ) ) {
			try {
				token_get_all( $new, TOKEN_PARSE );
			} catch ( Throwable $e ) {
				/* translators: %s: parser message */
				return new WP_Error( 'wpav_clean_syntax', sprintf( __( 'Removing these lines would break the PHP code (%s). Nothing was changed.', 'wpav' ), $e->getMessage() ) );
			}
		}
		foreach ( WPAV_Signatures::match( $new, array( 'php', 'js', 'html' ) ) as $hit ) {
			if ( $hit['score'] >= 60 ) {
				return new WP_Error( 'wpav_clean_remaining', __( 'Malicious code would still remain after removing these lines. Nothing was changed.', 'wpav' ) );
			}
		}
		return $new;
	}

	/**
	 * Reverses the last action on a finding (quarantine, restore or clean).
	 *
	 * @param array $f      Finding.
	 * @param bool  $by_wpav Undo by the automatic safety net.
	 * @return array|WP_Error
	 */
	public static function undo( array $f, $by_wpav = false ) {
		$d   = WPAV_Utils::unjson( $f['details'] );
		$qid = isset( $d['quarantine_id'] ) ? (int) $d['quarantine_id'] : 0;
		if ( ! in_array( $f['status'], array( 'quarantined', 'restored', 'cleaned' ), true ) ) {
			return new WP_Error( 'wpav_undo', __( 'There is nothing to undo.', 'wpav' ) );
		}
		$q     = $qid ? WPAV_Quarantine::get( $qid ) : null;
		$is_db = $q && 'db' === $q['kind'];
		if ( $qid ) {
			$res = $is_db ? WPAV_DB_Scanner::restore_record( $qid ) : WPAV_Quarantine::restore( $qid, 'quarantined' !== $f['status'] );
			if ( is_wp_error( $res ) ) {
				return $res;
			}
		} elseif ( 'restored' === $f['status'] ) {
			return new WP_Error( 'wpav_undo', __( 'No backup exists for this file.', 'wpav' ) );
		}
		$d['undone']       = time();
		$d['auto_reverted'] = $by_wpav ? true : ( isset( $d['auto_reverted'] ) ? $d['auto_reverted'] : false );
		WPAV_Findings::update(
			(int) $f['id'],
			array(
				'status'       => 'open',
				'action_taken' => $by_wpav ? 'auto_reverted' : 'undone',
				'details'      => $d,
			)
		);
		WPAV_Logger::log( $by_wpav ? 'auto_revert' : 'undo', sprintf( /* translators: %s: path */ __( 'Undid the action on %s', 'wpav' ), $f['path'] ), $by_wpav ? 'high' : 'low', array( 'finding' => (int) $f['id'] ) );
		return array( 'message' => $is_db ? __( 'The previous database content was put back.', 'wpav' ) : __( 'The previous file was put back.', 'wpav' ) );
	}

	/* ------------------------------------------------------------------
	 * Automatic decisions
	 * ------------------------------------------------------------------ */

	/**
	 * What to do automatically with a finding.
	 *
	 * @param array $f   Finding.
	 * @param array $ctx { core_mismatch, cmp }.
	 * @return array { action: none|quarantine|restore|clean, reason }
	 */
	public static function decide( array $f, array $ctx = array() ) {
		$none = function ( $reason ) {
			return array(
				'action' => 'none',
				'reason' => $reason,
			);
		};
		$act  = function ( $action, $reason ) {
			return array(
				'action' => $action,
				'reason' => $reason,
			);
		};
		$mode = WPAV_Settings::get( 'remediation_mode' );
		if ( 'monitor' === $mode ) {
			return $none( 'monitor' );
		}
		$type = $f['type'];
		if ( ! $f['path'] || ! in_array( $type, WPAV_Findings::FILE_TYPES, true ) || 'self_modified' === $type ) {
			return $none( 'not_file' );
		}
		$abs = WPAV_Utils::abs_path( $f['path'] );
		if ( ! is_file( $abs ) ) {
			return $none( 'gone' );
		}
		$d          = WPAV_Utils::unjson( $f['details'] );
		$ai         = WPAV_Utils::unjson( $f['ai_result'] );
		$aggressive = 'aggressive' === $mode;
		$min        = (int) WPAV_Settings::get( 'ai_min_confidence' );
		$conf       = (int) $f['ai_confidence'];
		$verdict    = 'done' === $f['ai_status'] ? $f['ai_verdict'] : '';
		$ai_bad     = 'malicious' === $verdict && $conf >= $min;
		$ai_unsure  = 'suspicious' === $verdict || ( 'malicious' === $verdict && $conf < $min );
		$ai_clean   = 'clean' === $verdict && $conf >= $min;
		$score      = isset( $d['score'] ) ? (int) $d['score'] : 0;
		$sig_auto   = ! empty( $d['auto'] );
		$protected  = WPAV_Utils::is_protected_path( $f['path'] ) || WPAV_Utils::is_absolute( $f['path'] );
		$area       = isset( $d['area'] ) ? $d['area'] : '';

		if ( ! empty( $d['auto_reverted'] ) ) {
			return $none( 'reverted_before' );
		}

		// 1. Official files: restore the verified original.
		if ( 'core_modified' === $type ) {
			if ( ! WPAV_Settings::get( 'auto_restore_core' ) ) {
				return $none( 'setting' );
			}
			if ( isset( $ctx['core_mismatch'] ) && $ctx['core_mismatch'] > 40 ) {
				return $none( 'mass_mismatch' );
			}
			return $act( 'restore', 'official_core' );
		}
		if ( 'plugin_modified' === $type || 'theme_modified' === $type ) {
			if ( ! WPAV_Settings::get( 'auto_restore_plugins' ) ) {
				return $none( 'setting' );
			}
			$key = $area . ':' . ( isset( $d['component'] ) ? $d['component'] : '' );
			if ( isset( $ctx['cmp'][ $key ] ) ) {
				$st = $ctx['cmp'][ $key ];
				if ( $st['bad'] >= 10 && $st['bad'] > 0.3 * max( 1, $st['files'] ) ) {
					return $none( 'custom_build' ); // Many differences: a custom or different build, not tampering.
				}
			}
			return $act( 'restore', 'official_component' );
		}

		// 2. Claude's verdict.
		if ( $ai_clean ) {
			return $none( 'ai_clean' );
		}
		if ( $ai_bad ) {
			if ( isset( $ai['recommended_action'] ) && 'remove_injected_code' === $ai['recommended_action'] && ! empty( $ai['injected_lines'] ) ) {
				return $act( 'clean', 'ai_injected' );
			}
			return $protected ? $none( 'protected' ) : $act( 'quarantine', 'ai_malicious' );
		}

		if ( $protected ) {
			return $none( 'protected' );
		}

		// 3. Precise signatures.
		if ( $sig_auto && in_array( $f['severity'], array( 'critical', 'high' ), true ) ) {
			return $act( 'quarantine', 'signature' );
		}

		// 4. By type and risk score.
		switch ( $type ) {
			case 'hidden_php':
				return ( $score >= 60 || $aggressive || $ai_unsure ) ? $act( 'quarantine', 'hidden_php' ) : $none( 'review' );
			case 'php_in_uploads':
				$no_ai = in_array( $f['ai_status'], array( 'none', 'failed', 'refused', 'skipped' ), true );
				return ( $score >= 60 || $aggressive || ( $ai_unsure && $score >= 35 ) || ( $no_ai && $score >= 35 ) ) ? $act( 'quarantine', 'php_in_uploads' ) : $none( 'review' );
			case 'core_unknown':
				if ( 'core' === $area ) {
					return $act( 'quarantine', 'unknown_core' ); // Never part of WordPress; harmless to remove.
				}
				return ( $score >= 60 || ( $aggressive && ( $ai_unsure || $score >= 35 ) ) ) ? $act( 'quarantine', 'unknown_root' ) : $none( 'review' );
			case 'plugin_unknown':
			case 'theme_unknown':
				return ( $score >= 60 || ( $aggressive && ! $ai_clean ) ) ? $act( 'quarantine', 'unknown_component' ) : $none( 'review' );
			case 'malware':
				return ( $score >= 85 || $aggressive || ( $ai_unsure && $score >= 60 ) ) ? $act( 'quarantine', 'malware' ) : $none( 'review' );
			case 'htaccess':
				return $sig_auto ? $act( 'quarantine', 'htaccess' ) : $none( 'review' );
			default:
				return ( $score >= 85 || ( $aggressive && ( $score >= 60 || $ai_unsure ) ) ) ? $act( 'quarantine', 'score' ) : $none( 'review' );
		}
	}

	/**
	 * Runs automatic remediation for a scan (resumable).
	 *
	 * @param array $state    Scan state (by reference).
	 * @param float $deadline Step deadline.
	 * @return bool Whether finished.
	 */
	public static function run_auto( array &$state, $deadline ) {
		global $wpdb;
		if ( 'monitor' === WPAV_Settings::get( 'remediation_mode' ) ) {
			$state['remediation'] = array(
				'mode'    => 'monitor',
				'actions' => array(),
			);
			return true;
		}
		if ( ! isset( $state['remediation']['cursor'] ) ) {
			$state['remediation'] = array(
				'mode'     => WPAV_Settings::get( 'remediation_mode' ),
				'cursor'   => 0,
				'actions'  => array(),
				'failed'   => array(),
				'reverted' => array(),
				'baseline' => null,
				'checked'  => false,
			);
		}
		$r   = &$state['remediation'];
		$ctx = array(
			'core_mismatch' => isset( $state['mismatch'] ) ? (int) $state['mismatch'] : 0,
			'cmp'           => isset( $state['cmp'] ) ? $state['cmp'] : array(),
		);

		$table = WPAV_Findings::table();
		$types = "'" . implode( "','", array_map( 'esc_sql', WPAV_Findings::FILE_TYPES ) ) . "'";
		while ( microtime( true ) < $deadline ) {
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE status = 'open' AND action_taken = '' AND ai_status NOT IN ('queued','running') AND type IN ({$types}) AND id > %d ORDER BY id ASC LIMIT 25", $r['cursor'] ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			if ( ! $rows ) {
				break;
			}
			foreach ( $rows as $row ) {
				$r['cursor'] = (int) $row['id'];
				$decision    = self::decide( $row, $ctx );
				if ( 'none' === $decision['action'] ) {
					continue;
				}
				if ( null === $r['baseline'] ) {
					$r['baseline'] = self::site_healthy(); // Before the first change.
				}
				$res = self::apply( (int) $row['id'], $decision['action'], true );
				if ( is_wp_error( $res ) ) {
					$r['failed'][] = array(
						'id'      => (int) $row['id'],
						'path'    => $row['path'],
						'message' => $res->get_error_message(),
					);
					WPAV_Findings::add_details( (int) $row['id'], array( 'auto_error' => $res->get_error_message() ) );
				} else {
					$r['actions'][] = array(
						'id'     => (int) $row['id'],
						'action' => $decision['action'],
						'reason' => $decision['reason'],
						'path'   => $row['path'],
					);
					$state['counts']['actions']++;
				}
				if ( microtime( true ) >= $deadline ) {
					return false;
				}
			}
		}
		if ( microtime( true ) >= $deadline ) {
			return false;
		}

		// Safety net: if the site worked before and broke after our changes, roll back.
		if ( $r['actions'] && ! $r['checked'] ) {
			$r['checked'] = true;
			if ( true === $r['baseline'] && false === self::site_healthy() ) {
				$r['reverted'] = self::rollback( $r['actions'], array( 'quarantine', 'clean' ) );
				if ( false === self::site_healthy() ) {
					$r['reverted'] = array_merge( $r['reverted'], self::rollback( $r['actions'], array( 'restore' ) ) );
				}
				WPAV_Logger::log( 'auto_rollback', sprintf( /* translators: %d: count */ __( 'The site stopped responding after automatic fixes; %d changes were rolled back.', 'wpav' ), count( $r['reverted'] ) ), 'critical' );
				WPAV_Notifier::rollback_alert( $r['reverted'] );
			}
		}
		return true;
	}

	/**
	 * Undoes automatic actions (newest first).
	 *
	 * @param array    $actions Actions.
	 * @param string[] $kinds   Action kinds to undo.
	 * @return int[] Finding IDs reverted.
	 */
	private static function rollback( array $actions, array $kinds ) {
		$ids = array();
		foreach ( array_reverse( $actions ) as $a ) {
			if ( ! in_array( $a['action'], $kinds, true ) ) {
				continue;
			}
			$f = WPAV_Findings::get( $a['id'] );
			if ( $f && ! is_wp_error( self::undo( $f, true ) ) ) {
				$ids[] = (int) $a['id'];
				// Ask Claude how to clean it instead (if available and not done yet).
				if ( WPAV_AI::is_ready() && 'done' !== $f['ai_status'] ) {
					WPAV_Findings::update( (int) $a['id'], array( 'ai_status' => 'queued' ) );
				}
			}
		}
		return $ids;
	}

	/**
	 * Loopback check of the front end and of a WordPress request that loads
	 * all plugins and the theme.
	 *
	 * @return bool|null True healthy, false broken, null cannot check.
	 */
	public static function site_healthy() {
		$urls = array(
			add_query_arg( 'wpav_health', wp_generate_password( 8, false, false ), home_url( '/' ) ),
			add_query_arg( 'action', 'wpav_ping', admin_url( 'admin-ajax.php' ) ),
		);
		$args = array(
			'timeout'     => 20,
			'redirection' => 5,
			'sslverify'   => apply_filters( 'https_local_ssl_verify', false ),
			'headers'     => array( 'Cache-Control' => 'no-cache' ),
			'user-agent'  => 'WPAV site health check',
		);
		foreach ( $urls as $url ) {
			$resp = wp_remote_get( $url, $args );
			if ( is_wp_error( $resp ) ) {
				return null;
			}
			$code = (int) wp_remote_retrieve_response_code( $resp );
			$body = (string) wp_remote_retrieve_body( $resp );
			if ( $code >= 500 ) {
				return false;
			}
			if ( false !== stripos( $body, 'There has been a critical error' ) || preg_match( '#(?:Fatal|Parse) error</b>:|(?:PHP )?(?:Fatal|Parse) error: .{0,400} on line \d+#i', $body ) ) {
				return false;
			}
		}
		return true;
	}
}

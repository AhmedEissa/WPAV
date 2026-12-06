<?php
/**
 * Detail panel of a finding (loaded by Ajax). Expects $f (finding row).
 *
 * Everything shown here comes from the site itself and may have been written
 * by an attacker: every value is escaped, file contents included.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

$wpav_d      = WPAV_Utils::unjson( $f['details'] );
$wpav_ai     = WPAV_Utils::unjson( $f['ai_result'] );
$wpav_type   = $f['type'];
$wpav_is_usr = in_array( $wpav_type, array( 'user_unapproved', 'user_violation', 'user_hidden', 'user_tamper', 'app_password', 'admin_username' ), true );
$wpav_is_db  = in_array( $wpav_type, array( 'db_injection', 'malware_option', 'option_risk', 'option_tamper' ), true );
$wpav_is_fil = in_array( $wpav_type, WPAV_Findings::FILE_TYPES, true ) && '' !== (string) $f['path'];

/**
 * Value as text (lists joined, booleans as yes/no).
 *
 * @param mixed $v Value.
 * @return string
 */
$wpav_text = static function ( $v ) {
	if ( is_bool( $v ) ) {
		return $v ? __( 'yes', 'wpav' ) : __( 'no', 'wpav' );
	}
	if ( is_array( $v ) ) {
		$flat = array();
		foreach ( $v as $item ) {
			$flat[] = is_scalar( $item ) ? (string) $item : wp_json_encode( $item );
		}
		return implode( ', ', $flat );
	}
	return (string) $v;
};

// ------------------------------------------------------------------ Facts.
$wpav_facts = array(
	__( 'Type', 'wpav' )       => WPAV_Findings::type_label( $wpav_type ),
	__( 'First seen', 'wpav' ) => WPAV_Utils::local_time( $f['first_seen'] ),
	__( 'Last seen', 'wpav' )  => WPAV_Utils::local_time( $f['last_seen'] ),
);
if ( $f['action_taken'] ) {
	$wpav_facts[ __( 'Action taken', 'wpav' ) ] = WPAV_Notifier::action_label( $f['action_taken'] ) . ( 0 === strpos( $f['action_taken'], 'auto_' ) ? ' (' . __( 'automatically', 'wpav' ) . ')' : '' );
}
if ( '' !== (string) $f['path'] ) {
	$wpav_facts[ __( 'File', 'wpav' ) ] = $f['path'];
}
if ( ! empty( $wpav_d['component'] ) ) {
	$wpav_facts[ __( 'Belongs to', 'wpav' ) ] = $wpav_d['component'] . ( ! empty( $wpav_d['version'] ) ? ' ' . $wpav_d['version'] : '' );
}
if ( isset( $wpav_d['size'] ) ) {
	$wpav_facts[ __( 'Size', 'wpav' ) ] = WPAV_Utils::bytes( (int) $wpav_d['size'] );
}
if ( ! empty( $wpav_d['mtime'] ) ) {
	$wpav_facts[ __( 'File date', 'wpav' ) ] = WPAV_Utils::local_ts( (int) $wpav_d['mtime'] ) . ' ' . __( '(can be faked)', 'wpav' );
}
if ( isset( $wpav_d['score'] ) && ! $wpav_is_usr ) {
	/* translators: %d: score */
	$wpav_facts[ __( 'Risk score', 'wpav' ) ] = sprintf( __( '%d of 100', 'wpav' ), (int) $wpav_d['score'] );
}
if ( $wpav_is_fil && preg_match( '/^[a-f0-9]{64}$/', (string) $f['file_hash'] ) ) {
	$wpav_facts['SHA-256'] = $f['file_hash'];
}

// ------------------------------------------------------------------ Explanations.
$wpav_notes = array();
foreach ( array( 'blocked', 'why', 'reason', 'note' ) as $wpav_k ) {
	if ( ! empty( $wpav_d[ $wpav_k ] ) && is_string( $wpav_d[ $wpav_k ] ) ) {
		$wpav_notes[] = $wpav_d[ $wpav_k ];
	}
}
if ( ! empty( $wpav_d['reappeared'] ) || ! empty( $wpav_d['reinfected'] ) ) {
	$wpav_notes[] = __( 'This came back after it had been fixed. Something on the site (a hidden backdoor, a stolen password or an infected plugin) is putting it back. Check the other open issues and the accounts list.', 'wpav' );
}
$wpav_advice = isset( $wpav_d['advice'] ) ? array_filter( (array) $wpav_d['advice'], 'is_string' ) : array();

// ------------------------------------------------------------------ Lines worth showing.
$wpav_marks = array();
foreach ( array( 'signatures', 'reasons' ) as $wpav_k ) {
	foreach ( isset( $wpav_d[ $wpav_k ] ) ? (array) $wpav_d[ $wpav_k ] : array() as $wpav_item ) {
		if ( is_array( $wpav_item ) && ! empty( $wpav_item['line'] ) ) {
			$wpav_marks[ (int) $wpav_item['line'] ] = true;
		}
	}
}
foreach ( isset( $wpav_ai['evidence'] ) ? (array) $wpav_ai['evidence'] : array() as $wpav_item ) {
	if ( ! empty( $wpav_item['line'] ) ) {
		$wpav_marks[ (int) $wpav_item['line'] ] = true;
	}
}
foreach ( isset( $wpav_ai['injected_lines'] ) ? (array) $wpav_ai['injected_lines'] : array() as $wpav_range ) {
	$wpav_start = isset( $wpav_range['start'] ) ? (int) $wpav_range['start'] : 0;
	$wpav_end   = isset( $wpav_range['end'] ) ? (int) $wpav_range['end'] : $wpav_start;
	for ( $wpav_i = max( 1, $wpav_start ); $wpav_i <= min( $wpav_end, $wpav_start + 200 ); $wpav_i++ ) {
		$wpav_marks[ $wpav_i ] = true;
	}
}

// ------------------------------------------------------------------ File contents / diff.
$wpav_code      = null;
$wpav_code_note = '';
$wpav_diff      = null;
if ( $wpav_is_fil ) {
	$wpav_abs = WPAV_Utils::abs_path( $f['path'] );
	if ( ! @is_file( $wpav_abs ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$wpav_code_note = 'quarantined' === $f['status']
			? __( 'The file is in the quarantine (encrypted). You can view it in WPAV → Quarantine.', 'wpav' )
			: __( 'The file is no longer on the server.', 'wpav' );
	} elseif ( ! WPAV_Utils::is_within_roots( $wpav_abs ) ) {
		$wpav_code_note = __( 'The file is outside the folders WPAV is allowed to read.', 'wpav' );
	} elseif ( @filesize( $wpav_abs ) > 400 * KB_IN_BYTES ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$wpav_code_note = __( 'The file is too large to display here.', 'wpav' );
	} else {
		$wpav_code = @file_get_contents( $wpav_abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( false === $wpav_code ) {
			$wpav_code      = null;
			$wpav_code_note = __( 'The file could not be read.', 'wpav' );
		} elseif ( in_array( $wpav_type, array( 'core_modified', 'plugin_modified', 'theme_modified' ), true ) ) {
			$wpav_orig = WPAV_Integrity::original_for_finding( $f );
			if ( is_wp_error( $wpav_orig ) ) {
				$wpav_code_note = $wpav_orig->get_error_message();
			} else {
				$wpav_diff = WPAV_Diff::rows( $wpav_orig, $wpav_code, 4, 500 );
			}
		}
	}
}

/**
 * Excerpt windows: array of [first, last] line numbers.
 */
$wpav_windows = array();
$wpav_lines   = array();
if ( null !== $wpav_code && null === $wpav_diff ) {
	$wpav_lines = explode( "\n", str_replace( array( "\r\n", "\r" ), "\n", $wpav_code ) );
	$wpav_total = count( $wpav_lines );
	$wpav_keys  = array_keys( $wpav_marks );
	sort( $wpav_keys );
	if ( ! $wpav_keys ) {
		$wpav_windows[] = array( 1, min( $wpav_total, 60 ) );
	} else {
		foreach ( $wpav_keys as $wpav_ln ) {
			if ( $wpav_ln > $wpav_total ) {
				continue;
			}
			$wpav_a = max( 1, $wpav_ln - 6 );
			$wpav_b = min( $wpav_total, $wpav_ln + 6 );
			$wpav_n = count( $wpav_windows );
			if ( $wpav_n && $wpav_a <= $wpav_windows[ $wpav_n - 1 ][1] + 1 ) {
				$wpav_windows[ $wpav_n - 1 ][1] = max( $wpav_windows[ $wpav_n - 1 ][1], $wpav_b );
			} else {
				$wpav_windows[] = array( $wpav_a, $wpav_b );
			}
		}
		if ( ! $wpav_windows ) {
			$wpav_windows[] = array( 1, min( $wpav_total, 60 ) );
		}
	}
}

$wpav_verdicts = array(
	'malicious'  => __( 'Malicious', 'wpav' ),
	'suspicious' => __( 'Suspicious', 'wpav' ),
	'clean'      => __( 'Harmless', 'wpav' ),
);
$wpav_threats  = array(
	'webshell'              => __( 'Web shell (remote control of the site)', 'wpav' ),
	'backdoor'              => __( 'Backdoor', 'wpav' ),
	'malware_loader'        => __( 'Malware loader', 'wpav' ),
	'admin_creator'         => __( 'Creates administrator accounts', 'wpav' ),
	'spam_injection'        => __( 'Spam injection', 'wpav' ),
	'seo_spam'              => __( 'SEO spam', 'wpav' ),
	'redirect'              => __( 'Visitor redirect', 'wpav' ),
	'credential_theft'      => __( 'Password theft', 'wpav' ),
	'card_skimmer'          => __( 'Payment card skimmer', 'wpav' ),
	'cryptominer'           => __( 'Crypto miner', 'wpav' ),
	'phishing'              => __( 'Phishing page', 'wpav' ),
	'mailer'                => __( 'Spam mailer', 'wpav' ),
	'defacement'            => __( 'Defacement', 'wpav' ),
	'obfuscated_code'       => __( 'Hidden (obfuscated) code', 'wpav' ),
	'vulnerable_code'       => __( 'Vulnerable code', 'wpav' ),
	'unwanted_modification' => __( 'Unwanted modification', 'wpav' ),
	'other'                 => __( 'Other', 'wpav' ),
	'none'                  => __( 'None', 'wpav' ),
);
$wpav_actions  = array(
	'quarantine'           => __( 'Quarantine the file', 'wpav' ),
	'restore_original'     => __( 'Restore the official original', 'wpav' ),
	'remove_injected_code' => __( 'Remove the injected code', 'wpav' ),
	'keep'                 => __( 'Keep it, it is harmless', 'wpav' ),
	'review'               => __( 'Have a developer look at it', 'wpav' ),
);
?>
<div class="wpav-detail" data-id="<?php echo (int) $f['id']; ?>">

	<?php if ( $wpav_notes || $wpav_advice ) : ?>
		<div class="wpav-detail-explain">
			<?php foreach ( $wpav_notes as $wpav_note ) : ?>
				<p><?php echo esc_html( $wpav_note ); ?></p>
			<?php endforeach; ?>
			<?php foreach ( $wpav_advice as $wpav_tip ) : ?>
				<p class="wpav-advice"><span class="dashicons dashicons-lightbulb" aria-hidden="true"></span> <?php echo esc_html( $wpav_tip ); ?></p>
			<?php endforeach; ?>
		</div>
	<?php endif; ?>

	<div class="wpav-detail-grid">
		<dl class="wpav-facts">
			<?php foreach ( $wpav_facts as $wpav_label => $wpav_value ) : ?>
				<dt><?php echo esc_html( $wpav_label ); ?></dt>
				<dd><?php echo esc_html( $wpav_value ); ?></dd>
			<?php endforeach; ?>
		</dl>

		<?php // ------------------------------------------------------------ Claude. ?>
		<div class="wpav-claude">
			<h4><img src="<?php echo esc_url( WPAV_URL . 'assets/images/shield-64.png' ); ?>" alt="" width="18" height="18"> <?php esc_html_e( 'Claude\'s analysis', 'wpav' ); ?></h4>
			<?php if ( 'done' === $f['ai_status'] && $wpav_ai ) : ?>
				<p class="wpav-claude-verdict">
					<?php echo WPAV_Admin::ai_badge( $f ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
					<?php if ( ! empty( $wpav_ai['threat_type'] ) && 'none' !== $wpav_ai['threat_type'] ) : ?>
						<span class="wpav-muted"><?php echo esc_html( isset( $wpav_threats[ $wpav_ai['threat_type'] ] ) ? $wpav_threats[ $wpav_ai['threat_type'] ] : $wpav_ai['threat_type'] ); ?></span>
					<?php endif; ?>
				</p>
				<?php if ( ! empty( $wpav_ai['summary'] ) ) : ?>
					<p><?php echo nl2br( esc_html( $wpav_ai['summary'] ) ); ?></p>
				<?php endif; ?>
				<?php if ( ! empty( $wpav_ai['evidence'] ) ) : ?>
					<ul class="wpav-evidence">
						<?php foreach ( (array) $wpav_ai['evidence'] as $wpav_e ) : ?>
							<li>
								<?php if ( ! empty( $wpav_e['line'] ) ) : ?>
									<span class="wpav-line-ref">
										<?php
										/* translators: %d: line number */
										echo esc_html( sprintf( __( 'Line %d', 'wpav' ), (int) $wpav_e['line'] ) );
										?>
									</span>
								<?php endif; ?>
								<?php echo esc_html( isset( $wpav_e['explanation'] ) ? $wpav_e['explanation'] : '' ); ?>
							</li>
						<?php endforeach; ?>
					</ul>
				<?php endif; ?>
				<?php if ( ! empty( $wpav_ai['recommended_action'] ) ) : ?>
					<p><strong><?php esc_html_e( 'Claude recommends:', 'wpav' ); ?></strong> <?php echo esc_html( isset( $wpav_actions[ $wpav_ai['recommended_action'] ] ) ? $wpav_actions[ $wpav_ai['recommended_action'] ] : $wpav_ai['recommended_action'] ); ?></p>
				<?php endif; ?>
				<p class="wpav-muted wpav-small">
					<?php
					$wpav_meta = array();
					if ( ! empty( $wpav_ai['model'] ) ) {
						$wpav_meta[] = $wpav_ai['model'] . ( ! empty( $wpav_ai['fallback'] ) ? ' (' . __( 'fallback model', 'wpav' ) . ')' : '' );
					}
					if ( ! empty( $wpav_ai['time'] ) ) {
						$wpav_meta[] = WPAV_Utils::local_ts( (int) $wpav_ai['time'] );
					}
					if ( ! empty( $wpav_ai['cached'] ) ) {
						$wpav_meta[] = __( 'same file was analysed before, no new cost', 'wpav' );
					} elseif ( isset( $wpav_ai['cost'] ) ) {
						/* translators: %s: cost in USD */
						$wpav_meta[] = sprintf( __( 'cost $%s', 'wpav' ), number_format( (float) $wpav_ai['cost'], 4 ) );
					}
					echo esc_html( implode( ' · ', $wpav_meta ) );
					?>
				</p>
			<?php elseif ( 'refused' === $f['ai_status'] ) : ?>
				<p><?php esc_html_e( 'Claude did not analyse this file.', 'wpav' ); ?> <?php echo esc_html( isset( $wpav_ai['summary'] ) ? $wpav_ai['summary'] : '' ); ?></p>
			<?php elseif ( 'failed' === $f['ai_status'] ) : ?>
				<p><?php esc_html_e( 'The analysis failed:', 'wpav' ); ?> <?php echo esc_html( isset( $wpav_ai['error'] ) ? $wpav_ai['error'] : __( 'unknown error', 'wpav' ) ); ?></p>
			<?php elseif ( in_array( $f['ai_status'], array( 'queued', 'running' ), true ) ) : ?>
				<p><?php esc_html_e( 'Waiting in line. Claude analyses suspicious files in the background, a few at a time.', 'wpav' ); ?></p>
			<?php elseif ( 'skipped' === $f['ai_status'] ) : ?>
				<p><?php esc_html_e( 'Skipped because the monthly budget or the per-scan limit was reached. You can still start the analysis by hand.', 'wpav' ); ?></p>
			<?php elseif ( ! WPAV_AI::has_key() ) : ?>
				<p>
					<?php esc_html_e( 'Claude can read this code and explain what it does.', 'wpav' ); ?>
					<a href="<?php echo esc_url( WPAV_Utils::admin_url( 'settings', array( 'tab' => 'ai' ) ) ); ?>"><?php esc_html_e( 'Add your Anthropic API key', 'wpav' ); ?></a>
				</p>
			<?php elseif ( $wpav_is_fil ) : ?>
				<p><?php esc_html_e( 'Not analysed yet.', 'wpav' ); ?></p>
			<?php else : ?>
				<p class="wpav-muted"><?php esc_html_e( 'Database content and account data are never sent to Claude. WPAV decides these on its own.', 'wpav' ); ?></p>
			<?php endif; ?>
		</div>
	</div>

	<?php // ------------------------------------------------------------ Signature hits. ?>
	<?php if ( ! empty( $wpav_d['signatures'] ) && is_array( $wpav_d['signatures'] ) ) : ?>
		<h4><?php esc_html_e( 'Matched malware patterns', 'wpav' ); ?></h4>
		<table class="widefat striped wpav-mini">
			<thead><tr><th><?php esc_html_e( 'Pattern', 'wpav' ); ?></th><th><?php esc_html_e( 'Severity', 'wpav' ); ?></th><th><?php esc_html_e( 'Line', 'wpav' ); ?></th><th><?php esc_html_e( 'Code', 'wpav' ); ?></th></tr></thead>
			<tbody>
				<?php foreach ( array_slice( $wpav_d['signatures'], 0, 12 ) as $wpav_hit ) : ?>
					<tr>
						<td><?php echo esc_html( isset( $wpav_hit['name'] ) ? $wpav_hit['name'] : '' ); ?></td>
						<td><?php echo WPAV_Admin::severity_badge( isset( $wpav_hit['sev'] ) ? $wpav_hit['sev'] : 'medium' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></td>
						<td><?php echo ! empty( $wpav_hit['line'] ) ? (int) $wpav_hit['line'] : '—'; ?></td>
						<td><code class="wpav-snippet"><?php echo esc_html( WPAV_Utils::utf8( isset( $wpav_hit['snippet'] ) ? $wpav_hit['snippet'] : '' ) ); ?></code></td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
	<?php endif; ?>

	<?php // ------------------------------------------------------------ Analyzer reasons. ?>
	<?php if ( ! empty( $wpav_d['reasons'] ) && is_array( $wpav_d['reasons'] ) ) : ?>
		<h4><?php esc_html_e( 'Why the code looks suspicious', 'wpav' ); ?></h4>
		<ul class="wpav-reasons">
			<?php foreach ( array_slice( $wpav_d['reasons'], 0, 12 ) as $wpav_r ) : ?>
				<li>
					<?php if ( ! empty( $wpav_r['line'] ) ) : ?>
						<span class="wpav-line-ref">
							<?php
							/* translators: %d: line number */
							echo esc_html( sprintf( __( 'Line %d', 'wpav' ), (int) $wpav_r['line'] ) );
							?>
						</span>
					<?php endif; ?>
					<?php echo esc_html( isset( $wpav_r['text'] ) ? $wpav_r['text'] : '' ); ?>
				</li>
			<?php endforeach; ?>
		</ul>
	<?php endif; ?>

	<?php // ------------------------------------------------------------ Diff against the original. ?>
	<?php if ( $wpav_diff ) : ?>
		<h4><?php esc_html_e( 'Changes compared with the official original', 'wpav' ); ?></h4>
		<p class="wpav-muted wpav-small"><?php esc_html_e( 'Red lines were removed from the original, green lines were added on this site.', 'wpav' ); ?></p>
		<div class="wpav-code">
			<table>
				<?php foreach ( $wpav_diff as $wpav_row ) : ?>
					<?php if ( '~' === $wpav_row['t'] ) : ?>
						<tr class="wpav-gap"><td colspan="3">⋯ <?php echo esc_html( $wpav_row['s'] ); ?></td></tr>
					<?php else : ?>
						<tr class="<?php echo '+' === $wpav_row['t'] ? 'wpav-add' : ( '-' === $wpav_row['t'] ? 'wpav-del' : '' ); ?>">
							<td class="wpav-ln"><?php echo $wpav_row['a'] && '+' !== $wpav_row['t'] ? (int) $wpav_row['a'] : ''; ?></td>
							<td class="wpav-ln"><?php echo $wpav_row['b'] && '-' !== $wpav_row['t'] ? (int) $wpav_row['b'] : ''; ?></td>
							<td class="wpav-src"><span class="wpav-sign"><?php echo esc_html( ' ' === $wpav_row['t'] ? ' ' : $wpav_row['t'] ); ?></span><?php echo esc_html( WPAV_Utils::utf8( $wpav_row['s'] ) ); ?></td>
						</tr>
					<?php endif; ?>
				<?php endforeach; ?>
			</table>
		</div>
	<?php elseif ( $wpav_windows ) : ?>
		<h4><?php esc_html_e( 'Code', 'wpav' ); ?></h4>
		<?php if ( $wpav_marks ) : ?>
			<p class="wpav-muted wpav-small"><?php esc_html_e( 'Highlighted lines are the ones WPAV or Claude pointed out.', 'wpav' ); ?></p>
		<?php endif; ?>
		<div class="wpav-code">
			<table>
				<?php
				$wpav_shown = 0;
				foreach ( $wpav_windows as $wpav_w => $wpav_win ) :
					if ( $wpav_win[0] > 1 || $wpav_w > 0 ) :
						?>
						<tr class="wpav-gap"><td colspan="2">⋯</td></tr>
						<?php
					endif;
					for ( $wpav_ln = $wpav_win[0]; $wpav_ln <= $wpav_win[1] && $wpav_shown < 400; $wpav_ln++, $wpav_shown++ ) :
						$wpav_src = WPAV_Utils::utf8( $wpav_lines[ $wpav_ln - 1 ] );
						if ( strlen( $wpav_src ) > 600 ) {
							$wpav_src = substr( $wpav_src, 0, 600 ) . ' … [' . sprintf( /* translators: %s: size */ __( 'line continues, %s in total', 'wpav' ), WPAV_Utils::bytes( strlen( $wpav_lines[ $wpav_ln - 1 ] ) ) ) . ']';
							$wpav_src = WPAV_Utils::utf8( $wpav_src );
						}
						?>
						<tr<?php echo isset( $wpav_marks[ $wpav_ln ] ) ? ' class="wpav-hl"' : ''; ?>>
							<td class="wpav-ln"><?php echo (int) $wpav_ln; ?></td>
							<td class="wpav-src"><?php echo esc_html( $wpav_src ); ?></td>
						</tr>
						<?php
					endfor;
				endforeach;
				if ( end( $wpav_windows )[1] < count( $wpav_lines ) ) :
					?>
					<tr class="wpav-gap"><td colspan="2">⋯
						<?php
						/* translators: %d: number of lines */
						echo esc_html( sprintf( __( '%d lines in total', 'wpav' ), count( $wpav_lines ) ) );
						?>
					</td></tr>
				<?php endif; ?>
			</table>
		</div>
	<?php endif; ?>
	<?php if ( $wpav_code_note ) : ?>
		<p class="wpav-muted"><span class="dashicons dashicons-info-outline" aria-hidden="true"></span> <?php echo esc_html( $wpav_code_note ); ?></p>
	<?php endif; ?>

	<?php // ------------------------------------------------------------ File lists (missing core files etc.). ?>
	<?php if ( ! empty( $wpav_d['files'] ) && is_array( $wpav_d['files'] ) ) : ?>
		<h4><?php esc_html_e( 'Files', 'wpav' ); ?></h4>
		<ul class="wpav-file-list">
			<?php foreach ( array_slice( $wpav_d['files'], 0, 50 ) as $wpav_file ) : ?>
				<li><code><?php echo esc_html( is_array( $wpav_file ) ? $wpav_text( $wpav_file ) : $wpav_file ); ?></code></li>
			<?php endforeach; ?>
			<?php if ( count( $wpav_d['files'] ) > 50 ) : ?>
				<li class="wpav-muted">
					<?php
					/* translators: %d: count */
					echo esc_html( sprintf( __( '… and %d more', 'wpav' ), count( $wpav_d['files'] ) - 50 ) );
					?>
				</li>
			<?php endif; ?>
		</ul>
	<?php endif; ?>

	<?php // ------------------------------------------------------------ Account. ?>
	<?php
	if ( $wpav_is_usr && ! empty( $wpav_d['user_id'] ) ) :
		$wpav_uid  = (int) $wpav_d['user_id'];
		$wpav_live = get_userdata( $wpav_uid ) ? WPAV_User_Guard::describe( $wpav_uid ) : null;
		$wpav_info = $wpav_live ? $wpav_live : $wpav_d;
		$wpav_orig = ! empty( $wpav_d['origin'] ) && is_array( $wpav_d['origin'] ) ? $wpav_d['origin'] : ( $wpav_live && ! empty( $wpav_live['origin'] ) ? $wpav_live['origin'] : null );
		?>
		<h4><?php esc_html_e( 'Account', 'wpav' ); ?></h4>
		<dl class="wpav-facts">
			<dt><?php esc_html_e( 'Username', 'wpav' ); ?></dt>
			<dd><?php echo esc_html( isset( $wpav_info['login'] ) ? $wpav_info['login'] : '' ); ?> <span class="wpav-muted">#<?php echo (int) $wpav_uid; ?></span></dd>
			<?php if ( ! empty( $wpav_info['email'] ) ) : ?>
				<dt><?php esc_html_e( 'E-mail', 'wpav' ); ?></dt>
				<dd><?php echo esc_html( $wpav_info['email'] ); ?></dd>
			<?php endif; ?>
			<?php if ( ! empty( $wpav_info['role_names'] ) ) : ?>
				<dt><?php esc_html_e( 'Role', 'wpav' ); ?></dt>
				<dd><?php echo esc_html( implode( ', ', (array) $wpav_info['role_names'] ) ); ?></dd>
			<?php endif; ?>
			<?php if ( ! empty( $wpav_info['registered'] ) ) : ?>
				<dt><?php esc_html_e( 'Created', 'wpav' ); ?></dt>
				<dd><?php echo esc_html( WPAV_Utils::local_time( $wpav_info['registered'] ) ); ?></dd>
			<?php endif; ?>
			<?php if ( $wpav_orig ) : ?>
				<dt><?php esc_html_e( 'Created from', 'wpav' ); ?></dt>
				<dd><?php echo esc_html( WPAV_User_Guard::creator_label( $wpav_orig ) ); ?></dd>
			<?php endif; ?>
			<?php if ( ! empty( $wpav_info['last_login'] ) && is_array( $wpav_info['last_login'] ) ) : ?>
				<dt><?php esc_html_e( 'Last sign-in', 'wpav' ); ?></dt>
				<dd>
					<?php
					$wpav_ll = $wpav_info['last_login'];
					echo esc_html( trim( ( ! empty( $wpav_ll['time'] ) ? WPAV_Utils::local_ts( (int) $wpav_ll['time'] ) : '' ) . ( ! empty( $wpav_ll['ip'] ) ? ' · IP ' . $wpav_ll['ip'] : '' ) ) );
					?>
				</dd>
			<?php endif; ?>
			<?php if ( isset( $wpav_info['content'] ) ) : ?>
				<dt><?php esc_html_e( 'Posts and pages', 'wpav' ); ?></dt>
				<dd><?php echo esc_html( number_format_i18n( (int) $wpav_info['content'] ) ); ?></dd>
			<?php endif; ?>
			<?php if ( ! $wpav_live ) : ?>
				<dt><?php esc_html_e( 'State', 'wpav' ); ?></dt>
				<dd><?php esc_html_e( 'The account no longer exists.', 'wpav' ); ?></dd>
			<?php endif; ?>
		</dl>
	<?php endif; ?>

	<?php // ------------------------------------------------------------ Database location. ?>
	<?php if ( $wpav_is_db ) : ?>
		<h4><?php esc_html_e( 'Where in the database', 'wpav' ); ?></h4>
		<dl class="wpav-facts">
			<?php if ( ! empty( $wpav_d['where'] ) ) : ?>
				<dt><?php esc_html_e( 'Location', 'wpav' ); ?></dt>
				<dd><?php echo esc_html( $wpav_d['where'] ); ?></dd>
			<?php endif; ?>
			<?php if ( ! empty( $wpav_d['option'] ) ) : ?>
				<dt><?php esc_html_e( 'Setting', 'wpav' ); ?></dt>
				<dd><code><?php echo esc_html( $wpav_d['option'] ); ?></code></dd>
			<?php endif; ?>
			<?php if ( isset( $wpav_d['attempted'] ) && '' !== $wpav_d['attempted'] ) : ?>
				<dt><?php esc_html_e( 'Attempted change', 'wpav' ); ?></dt>
				<dd><?php echo esc_html( $wpav_text( $wpav_d['attempted'] ) ); ?></dd>
			<?php endif; ?>
			<?php if ( isset( $wpav_d['old'], $wpav_d['new'] ) ) : ?>
				<dt><?php esc_html_e( 'Before', 'wpav' ); ?></dt>
				<dd><code><?php echo esc_html( $wpav_text( $wpav_d['old'] ) ); ?></code></dd>
				<dt><?php esc_html_e( 'Now', 'wpav' ); ?></dt>
				<dd><code><?php echo esc_html( $wpav_text( $wpav_d['new'] ) ); ?></code></dd>
			<?php endif; ?>
			<?php if ( ! empty( $wpav_d['post_id'] ) && get_post( (int) $wpav_d['post_id'] ) ) : ?>
				<dt><?php esc_html_e( 'Content', 'wpav' ); ?></dt>
				<dd>
					<a href="<?php echo esc_url( (string) get_edit_post_link( (int) $wpav_d['post_id'], 'raw' ) ); ?>"><?php echo esc_html( get_the_title( (int) $wpav_d['post_id'] ) ? get_the_title( (int) $wpav_d['post_id'] ) : __( '(no title)', 'wpav' ) ); ?></a>
				</dd>
			<?php endif; ?>
		</dl>
	<?php endif; ?>

	<?php // ------------------------------------------------------------ Request that triggered it. ?>
	<?php if ( ! empty( $wpav_d['request'] ) && is_array( $wpav_d['request'] ) ) : ?>
		<?php $wpav_req = $wpav_d['request']; ?>
		<h4><?php esc_html_e( 'The request that did it', 'wpav' ); ?></h4>
		<dl class="wpav-facts">
			<?php
			$wpav_req_facts = array(
				__( 'Time', 'wpav' )       => isset( $wpav_req['time'] ) ? $wpav_req['time'] : '',
				__( 'IP address', 'wpav' ) => isset( $wpav_req['ip'] ) ? $wpav_req['ip'] : '',
				__( 'Request', 'wpav' )    => trim( ( isset( $wpav_req['method'] ) ? $wpav_req['method'] : '' ) . ' ' . ( isset( $wpav_req['uri'] ) ? $wpav_req['uri'] : '' ) ),
				__( 'Script', 'wpav' )     => isset( $wpav_req['script'] ) ? $wpav_req['script'] : '',
				__( 'Context', 'wpav' )    => isset( $wpav_req['context'] ) ? $wpav_req['context'] : '',
				__( 'Signed in as', 'wpav' ) => ! empty( $wpav_req['user_login'] ) ? $wpav_req['user_login'] : '',
				__( 'Browser', 'wpav' )    => isset( $wpav_req['user_agent'] ) ? $wpav_req['user_agent'] : '',
				__( 'Came from', 'wpav' )  => isset( $wpav_req['referer'] ) ? $wpav_req['referer'] : '',
				__( 'Form fields', 'wpav' ) => ! empty( $wpav_req['post_fields'] ) ? implode( ', ', (array) $wpav_req['post_fields'] ) : '',
			);
			foreach ( $wpav_req_facts as $wpav_label => $wpav_value ) :
				if ( '' === (string) $wpav_value ) {
					continue;
				}
				?>
				<dt><?php echo esc_html( $wpav_label ); ?></dt>
				<dd><?php echo esc_html( $wpav_value ); ?></dd>
			<?php endforeach; ?>
		</dl>
	<?php endif; ?>

	<?php if ( ! empty( $wpav_d['stack'] ) && is_array( $wpav_d['stack'] ) ) : ?>
		<h4><?php esc_html_e( 'Code involved', 'wpav' ); ?></h4>
		<p class="wpav-muted wpav-small"><?php esc_html_e( 'Files that were running when it happened. A file here that does not belong to a plugin you know is the likely backdoor.', 'wpav' ); ?></p>
		<ul class="wpav-file-list">
			<?php foreach ( array_slice( $wpav_d['stack'], 0, 10 ) as $wpav_frame ) : ?>
				<li><code><?php echo esc_html( is_array( $wpav_frame ) ? ( isset( $wpav_frame['file'] ) ? $wpav_frame['file'] . ( ! empty( $wpav_frame['line'] ) ? ':' . (int) $wpav_frame['line'] : '' ) : '' ) : $wpav_frame ); ?></code></li>
			<?php endforeach; ?>
		</ul>
	<?php endif; ?>

	<?php // ------------------------------------------------------------ Actions. ?>
	<div class="wpav-detail-actions">
		<?php echo WPAV_Admin::finding_buttons( $f ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
		<?php if ( ! empty( $wpav_d['quarantine_id'] ) ) : ?>
			<a class="button-link" href="<?php echo esc_url( WPAV_Utils::admin_url( 'quarantine', array( 'qid' => (int) $wpav_d['quarantine_id'] ) ) ); ?>"><?php esc_html_e( 'Open the backup in the quarantine', 'wpav' ); ?></a>
		<?php endif; ?>
	</div>

	<details class="wpav-tech">
		<summary><?php esc_html_e( 'Technical details', 'wpav' ); ?></summary>
		<?php
		$wpav_tech = $wpav_d;
		unset( $wpav_tech['advice'], $wpav_tech['signatures'], $wpav_tech['reasons'], $wpav_tech['request'], $wpav_tech['stack'] );
		$wpav_tech = array_merge(
			array(
				'id'          => (int) $f['id'],
				'type'        => $wpav_type,
				'fingerprint' => $f['fingerprint'],
				'scan'        => (int) $f['scan_id'],
				'ai_status'   => $f['ai_status'],
			),
			$wpav_tech
		);
		?>
		<pre><?php echo esc_html( WPAV_Utils::utf8( (string) wp_json_encode( $wpav_tech, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR ) ) ); ?></pre>
	</details>
</div>

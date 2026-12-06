<?php
/**
 * Dashboard.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

$health   = WPAV_Health::score();
$open     = WPAV_Findings::open_counts();
$last     = get_option( WPAV_Scanner::LAST );
$progress = WPAV_Scanner::progress();
$ai       = WPAV_AI::status();
$usage    = WPAV_AI::usage();
$budget   = (float) WPAV_Settings::get( 'ai_monthly_budget' );
$users    = WPAV_User_Guard::overview();
$can_edit = WPAV_Admin::can_edit();
$recent   = WPAV_Logger::query( array( 'per_page' => 8 ) );
$fixed    = 0;
$statuses = WPAV_Findings::status_counts();
foreach ( array( 'quarantined', 'restored', 'cleaned', 'deleted' ) as $wpav_s ) {
	$fixed += isset( $statuses[ $wpav_s ] ) ? $statuses[ $wpav_s ] : 0;
}
$approved_n = 0;
$other_n    = 0;
foreach ( $users['privileged'] as $wpav_u ) {
	if ( 'approved' === $wpav_u['state'] ) {
		$approved_n++;
	} else {
		$other_n++;
	}
}
$lockouts = WPAV_Logger::count_since( 'login_lockout', gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS ) );
$hard     = WPAV_Hardening::status();
?>
<div class="wpav-grid">

	<section class="wpav-card wpav-span-2 wpav-scan-card">
		<div class="wpav-health-ring wpav-grade-<?php echo esc_attr( $health['grade'] ); ?>" style="--wpav-score: <?php echo (int) $health['score']; ?>;">
			<div><strong><?php echo (int) $health['score']; ?></strong><span><?php echo esc_html( $health['label'] ); ?></span></div>
		</div>
		<div class="wpav-scan-info">
			<h2><?php esc_html_e( 'Website health', 'wpav' ); ?></h2>
			<p class="wpav-last-scan">
				<?php
				if ( is_array( $last ) ) {
					/* translators: 1: time ago, 2: files, 3: duration */
					printf( esc_html__( 'Last full scan %1$s ago: %2$s files checked in %3$s.', 'wpav' ), esc_html( human_time_diff( (int) $last['finished'], time() ) ), esc_html( number_format_i18n( $last['counts']['files'] ) ), esc_html( human_time_diff( 0, max( 1, (int) $last['duration'] ) ) ) );
				} else {
					esc_html_e( 'No full scan has finished yet.', 'wpav' );
				}
				?>
			</p>
			<?php if ( is_array( $last ) && ! empty( $last['notes'] ) ) : ?>
				<ul class="wpav-scan-notes">
					<?php foreach ( array_slice( (array) $last['notes'], 0, 5 ) as $wpav_note ) : ?>
						<li><?php echo esc_html( $wpav_note ); ?></li>
					<?php endforeach; ?>
				</ul>
			<?php endif; ?>
			<p>
				<button type="button" class="button button-primary button-hero wpav-scan-start" <?php disabled( ! $can_edit || $progress['running'] ); ?>><?php esc_html_e( 'Run full scan', 'wpav' ); ?></button>
				<button type="button" class="button wpav-scan-cancel" <?php echo $progress['running'] ? '' : 'hidden'; ?> <?php disabled( ! $can_edit ); ?>><?php esc_html_e( 'Cancel', 'wpav' ); ?></button>
			</p>
			<div class="wpav-progress" <?php echo $progress['running'] ? '' : 'hidden'; ?>>
				<div class="wpav-progress-bar"><span style="width: <?php echo (int) ( $progress['running'] ? $progress['percent'] : 0 ); ?>%"></span></div>
				<p class="wpav-progress-label"><span class="wpav-progress-phase"><?php echo esc_html( $progress['running'] ? $progress['label'] : '' ); ?></span> <span class="wpav-progress-pct"></span></p>
				<p class="wpav-progress-file"><code></code></p>
				<p class="wpav-progress-counts"></p>
				<p class="description"><?php esc_html_e( 'You can leave this page: the scan continues in the background and you get an e-mail if it finds something.', 'wpav' ); ?></p>
			</div>
			<div class="wpav-scan-result" hidden></div>
		</div>
	</section>

	<section class="wpav-card">
		<h2><?php esc_html_e( 'Open issues', 'wpav' ); ?></h2>
		<div class="wpav-tiles">
			<?php foreach ( array( 'critical', 'high', 'medium', 'low' ) as $wpav_sev ) : ?>
				<a class="wpav-tile wpav-tile-<?php echo esc_attr( $wpav_sev ); ?><?php echo $open[ $wpav_sev ] ? '' : ' wpav-tile-zero'; ?>" href="<?php echo esc_url( WPAV_Utils::admin_url( 'findings', array( 'severity' => $wpav_sev ) ) ); ?>">
					<strong><?php echo esc_html( number_format_i18n( $open[ $wpav_sev ] ) ); ?></strong>
					<span><?php echo esc_html( WPAV_Notifier::severity_label( $wpav_sev ) ); ?></span>
				</a>
			<?php endforeach; ?>
		</div>
		<p class="wpav-muted">
			<?php
			/* translators: %s: count */
			printf( esc_html__( 'Threats dealt with so far: %s', 'wpav' ), '<strong>' . esc_html( number_format_i18n( $fixed ) ) . '</strong>' );
			?>
			· <a href="<?php echo esc_url( WPAV_Utils::admin_url( 'findings' ) ); ?>"><?php esc_html_e( 'All findings', 'wpav' ); ?></a>
		</p>
	</section>

	<section class="wpav-card">
		<h2><?php esc_html_e( 'Claude AI', 'wpav' ); ?></h2>
		<p class="wpav-state wpav-state-<?php echo esc_attr( 'ready' === $ai['state'] ? 'ok' : ( 'off' === $ai['state'] ? 'off' : 'warn' ) ); ?>"><?php echo esc_html( $ai['message'] ); ?></p>
		<?php if ( WPAV_AI::has_key() ) : ?>
			<p>
				<?php
				/* translators: 1: cost, 2: requests */
				printf( esc_html__( 'This month: about $%1$s for %2$s analyses.', 'wpav' ), esc_html( number_format_i18n( (float) $usage['cost'], 2 ) ), esc_html( number_format_i18n( (int) $usage['requests'] ) ) );
				?>
			</p>
			<?php if ( $budget > 0 ) : ?>
				<div class="wpav-meter" title="<?php esc_attr_e( 'Monthly budget used', 'wpav' ); ?>"><span style="width: <?php echo (int) min( 100, round( 100 * (float) $usage['cost'] / $budget ) ); ?>%"></span></div>
				<p class="wpav-muted">
					<?php
					/* translators: %s: budget */
					printf( esc_html__( 'Budget: $%s per month', 'wpav' ), esc_html( number_format_i18n( $budget, 2 ) ) );
					?>
				</p>
			<?php endif; ?>
		<?php endif; ?>
		<p><a class="button" href="<?php echo esc_url( WPAV_Utils::admin_url( 'settings', array( 'tab' => 'ai' ) ) ); ?>"><?php echo esc_html( WPAV_AI::has_key() ? __( 'Claude settings', 'wpav' ) : __( 'Add API key', 'wpav' ) ); ?></a></p>
	</section>

	<section class="wpav-card">
		<h2><?php esc_html_e( 'Administrator accounts', 'wpav' ); ?></h2>
		<p class="wpav-big-number"><?php echo esc_html( number_format_i18n( $approved_n ) ); ?> <span><?php esc_html_e( 'approved', 'wpav' ); ?></span></p>
		<?php if ( 'ok' !== $users['status'] ) : ?>
			<p class="wpav-state wpav-state-warn"><?php esc_html_e( 'The list of approved administrators needs to be confirmed.', 'wpav' ); ?></p>
		<?php elseif ( $other_n ) : ?>
			<p class="wpav-state wpav-state-warn">
				<?php
				/* translators: %d: count */
				echo esc_html( sprintf( _n( '%d account with administrator rights is not approved.', '%d accounts with administrator rights are not approved.', $other_n, 'wpav' ), $other_n ) );
				?>
			</p>
		<?php else : ?>
			<p class="wpav-state wpav-state-ok"><?php echo esc_html( $users['enforcing'] ? __( 'Protected: unapproved administrators are stopped immediately.', 'wpav' ) : __( 'All administrator accounts are approved.', 'wpav' ) ); ?></p>
		<?php endif; ?>
		<?php if ( $users['locked'] ) : ?>
			<p class="wpav-muted">
				<?php
				/* translators: %d: count */
				echo esc_html( sprintf( _n( '%d locked account', '%d locked accounts', count( $users['locked'] ), 'wpav' ), count( $users['locked'] ) ) );
				?>
			</p>
		<?php endif; ?>
		<p><a class="button" href="<?php echo esc_url( WPAV_Utils::admin_url( 'users' ) ); ?>"><?php esc_html_e( 'Manage accounts', 'wpav' ); ?></a></p>
	</section>

	<section class="wpav-card">
		<h2><?php esc_html_e( 'Protection', 'wpav' ); ?></h2>
		<ul class="wpav-checks">
			<?php
			$wpav_checks = array(
				array( WPAV_Settings::get( 'harden_option_guard' ), __( 'Important settings protected', 'wpav' ) ),
				array( $hard['uploads_php']['on'], __( 'PHP blocked in uploads', 'wpav' ) ),
				array( $hard['file_editor']['on'], __( 'File editor off', 'wpav' ) ),
				array( WPAV_Settings::get( 'harden_xmlrpc' ), __( 'XML-RPC off', 'wpav' ) ),
				array( WPAV_Settings::get( 'login_protection' ), __( 'Login lockouts on', 'wpav' ) ),
				array( 'monitor' !== WPAV_Settings::get( 'remediation_mode' ), __( 'Automatic fixes on', 'wpav' ) ),
			);
			foreach ( $wpav_checks as $wpav_c ) {
				echo '<li class="' . ( $wpav_c[0] ? 'wpav-on' : 'wpav-off' ) . '"><span class="dashicons dashicons-' . ( $wpav_c[0] ? 'yes' : 'no-alt' ) . '"></span> ' . esc_html( $wpav_c[1] ) . '</li>';
			}
			?>
		</ul>
		<p class="wpav-muted">
			<?php
			/* translators: %d: count */
			echo esc_html( sprintf( _n( '%d login lockout in the last 24 hours', '%d login lockouts in the last 24 hours', $lockouts, 'wpav' ), $lockouts ) );
			?>
			· <a href="<?php echo esc_url( WPAV_Utils::admin_url( 'settings', array( 'tab' => 'hardening' ) ) ); ?>"><?php esc_html_e( 'Hardening', 'wpav' ); ?></a>
		</p>
	</section>

	<?php if ( $health['factors'] ) : ?>
		<section class="wpav-card wpav-span-2">
			<h2><?php esc_html_e( 'What lowers the score', 'wpav' ); ?></h2>
			<ul class="wpav-factors">
				<?php foreach ( array_slice( $health['factors'], 0, 10 ) as $wpav_f ) : ?>
					<li>
						<span class="wpav-impact"><?php echo (int) $wpav_f['impact']; ?></span>
						<div>
							<strong><?php echo $wpav_f['link'] ? '<a href="' . esc_url( $wpav_f['link'] ) . '">' . esc_html( $wpav_f['label'] ) . '</a>' : esc_html( $wpav_f['label'] ); ?></strong>
							<?php if ( $wpav_f['advice'] ) : ?>
								<span class="wpav-muted"><?php echo esc_html( $wpav_f['advice'] ); ?></span>
							<?php endif; ?>
						</div>
					</li>
				<?php endforeach; ?>
			</ul>
		</section>
	<?php endif; ?>

	<?php if ( ! get_user_meta( get_current_user_id(), 'wpav_hide_checklist', true ) ) : ?>
		<?php
		$wpav_steps = WPAV_Admin::checklist();
		$wpav_done  = count( wp_list_filter( $wpav_steps, array( 'done' => true ) ) );
		?>
		<section class="wpav-card wpav-span-2 wpav-checklist">
			<h2>
				<?php esc_html_e( 'After a hack: recovery checklist', 'wpav' ); ?>
				<span class="wpav-muted">
					<?php
					/* translators: 1: done, 2: total */
					printf( esc_html__( '%1$d of %2$d done', 'wpav' ), (int) $wpav_done, count( $wpav_steps ) );
					?>
				</span>
				<button type="button" class="button-link wpav-dismiss-checklist" data-wpav-dismiss="checklist"><?php esc_html_e( 'Hide', 'wpav' ); ?></button>
			</h2>
			<ol>
				<?php foreach ( $wpav_steps as $wpav_step ) : ?>
					<li class="<?php echo $wpav_step['done'] ? 'wpav-done' : ''; ?>">
						<label>
							<input type="checkbox" class="wpav-check-item" data-item="<?php echo esc_attr( $wpav_step['key'] ); ?>" <?php checked( $wpav_step['done'] ); ?> <?php disabled( $wpav_step['auto'] || ! $can_edit ); ?>>
							<?php echo $wpav_step['link'] ? '<a href="' . esc_url( $wpav_step['link'] ) . '">' . esc_html( $wpav_step['label'] ) . '</a>' : esc_html( $wpav_step['label'] ); ?>
						</label>
						<?php if ( $wpav_step['help'] ) : ?>
							<span class="wpav-muted"><?php echo esc_html( $wpav_step['help'] ); ?></span>
						<?php endif; ?>
					</li>
				<?php endforeach; ?>
			</ol>
		</section>
	<?php endif; ?>

	<section class="wpav-card wpav-span-2">
		<h2><?php esc_html_e( 'Recent activity', 'wpav' ); ?> <a class="wpav-h-link" href="<?php echo esc_url( WPAV_Utils::admin_url( 'log' ) ); ?>"><?php esc_html_e( 'Full log', 'wpav' ); ?></a></h2>
		<?php if ( $recent['items'] ) : ?>
			<table class="widefat striped wpav-compact">
				<tbody>
					<?php foreach ( $recent['items'] as $wpav_row ) : ?>
						<tr>
							<td class="wpav-nowrap"><?php echo WPAV_Admin::ago( $wpav_row['created_at'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in ago(). ?></td>
							<td><?php echo WPAV_Admin::severity_badge( $wpav_row['severity'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in severity_badge(). ?></td>
							<td><?php echo esc_html( $wpav_row['message'] ); ?></td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>
		<?php else : ?>
			<p class="wpav-muted"><?php esc_html_e( 'Nothing yet.', 'wpav' ); ?></p>
		<?php endif; ?>
	</section>
</div>

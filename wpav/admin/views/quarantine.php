<?php
/**
 * Quarantine: encrypted copies of removed files, accounts and database values.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only filters.
$wpav_status = isset( $_GET['status'] ) ? sanitize_key( wp_unslash( $_GET['status'] ) ) : 'active';
$wpav_kind   = isset( $_GET['kind'] ) ? sanitize_key( wp_unslash( $_GET['kind'] ) ) : '';
$wpav_paged  = isset( $_GET['paged'] ) ? max( 1, (int) $_GET['paged'] ) : 1;
$wpav_focus  = isset( $_GET['qid'] ) ? (int) $_GET['qid'] : 0;
// phpcs:enable

$wpav_per_page = 50;
$wpav_result   = WPAV_Quarantine::query(
	array(
		'status'   => in_array( $wpav_status, array( 'active', 'restored', 'purged', 'all' ), true ) ? $wpav_status : 'active',
		'kind'     => in_array( $wpav_kind, array( 'file', 'user', 'db' ), true ) ? $wpav_kind : '',
		'per_page' => $wpav_per_page,
		'page'     => $wpav_paged,
	)
);
$wpav_stats    = WPAV_Quarantine::stats();
$wpav_days     = (int) WPAV_Settings::get( 'quarantine_retention_days' );
$wpav_kinds    = array(
	'file' => __( 'File', 'wpav' ),
	'user' => __( 'Account', 'wpav' ),
	'db'   => __( 'Database', 'wpav' ),
);
$wpav_states   = array(
	'quarantined' => __( 'In quarantine', 'wpav' ),
	'backup'      => __( 'Backup', 'wpav' ),
	'restored'    => __( 'Restored', 'wpav' ),
	'failed'      => __( 'Could not be removed', 'wpav' ),
	'purged'      => __( 'Deleted', 'wpav' ),
);
$wpav_views    = array(
	'active'   => __( 'Kept', 'wpav' ),
	'restored' => __( 'Restored', 'wpav' ),
	'purged'   => __( 'Deleted', 'wpav' ),
	'all'      => __( 'All', 'wpav' ),
);
?>
<div class="wpav-card wpav-intro">
	<p>
		<?php esc_html_e( 'Everything WPAV removes is kept here first, encrypted so it can never run. Files that were replaced with their official original are kept as backups.', 'wpav' ); ?>
		<?php
		if ( $wpav_days > 0 ) {
			/* translators: %d: days */
			echo esc_html( sprintf( _n( 'Copies are deleted automatically after %d day.', 'Copies are deleted automatically after %d days.', $wpav_days, 'wpav' ), $wpav_days ) );
		} else {
			esc_html_e( 'Copies are kept until you delete them.', 'wpav' );
		}
		?>
	</p>
	<p class="wpav-muted">
		<?php
		/* translators: 1: count, 2: size */
		echo esc_html( sprintf( __( '%1$s items, %2$s in total.', 'wpav' ), number_format_i18n( $wpav_stats['count'] ), WPAV_Utils::bytes( $wpav_stats['bytes'] ) ) );
		?>
	</p>
</div>

<ul class="subsubsub">
	<?php
	$wpav_links = array();
	foreach ( $wpav_views as $wpav_key => $wpav_label ) {
		$wpav_links[] = '<li><a href="' . esc_url( WPAV_Utils::admin_url( 'quarantine', array_filter( array( 'status' => $wpav_key, 'kind' => $wpav_kind ) ) ) ) . '"' . ( $wpav_key === $wpav_status ? ' class="current"' : '' ) . '>' . esc_html( $wpav_label ) . '</a>';
	}
	echo implode( ' |</li>', $wpav_links ) . '</li>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped above.
	?>
</ul>

<form method="get" class="wpav-filters">
	<input type="hidden" name="page" value="wpav-quarantine">
	<input type="hidden" name="status" value="<?php echo esc_attr( $wpav_status ); ?>">
	<select name="kind">
		<option value=""><?php esc_html_e( 'Everything', 'wpav' ); ?></option>
		<?php foreach ( $wpav_kinds as $wpav_k => $wpav_label ) : ?>
			<option value="<?php echo esc_attr( $wpav_k ); ?>" <?php selected( $wpav_kind, $wpav_k ); ?>><?php echo esc_html( $wpav_label ); ?></option>
		<?php endforeach; ?>
	</select>
	<button class="button"><?php esc_html_e( 'Filter', 'wpav' ); ?></button>
</form>

<?php if ( ! $wpav_result['items'] ) : ?>
	<div class="wpav-card wpav-empty">
		<span class="dashicons dashicons-archive" aria-hidden="true"></span>
		<p><?php esc_html_e( 'The quarantine is empty.', 'wpav' ); ?></p>
	</div>
<?php else : ?>
	<table class="widefat striped wpav-quarantine">
		<thead>
			<tr>
				<th><?php esc_html_e( 'What', 'wpav' ); ?></th>
				<th><?php esc_html_e( 'Why', 'wpav' ); ?></th>
				<th><?php esc_html_e( 'Size', 'wpav' ); ?></th>
				<th><?php esc_html_e( 'When', 'wpav' ); ?></th>
				<th><?php esc_html_e( 'State', 'wpav' ); ?></th>
				<th><?php esc_html_e( 'Actions', 'wpav' ); ?></th>
			</tr>
		</thead>
		<tbody>
			<?php foreach ( $wpav_result['items'] as $wpav_q ) : ?>
				<?php
				$wpav_qid    = (int) $wpav_q['id'];
				$wpav_active = in_array( $wpav_q['status'], array( 'quarantined', 'backup', 'failed' ), true );
				$wpav_by     = (int) $wpav_q['created_by'] ? get_userdata( (int) $wpav_q['created_by'] ) : false;
				?>
				<tr class="<?php echo $wpav_focus === $wpav_qid ? 'wpav-focus' : ''; ?>" id="wpav-q-<?php echo (int) $wpav_qid; ?>">
					<td>
						<span class="wpav-kind wpav-kind-<?php echo esc_attr( $wpav_q['kind'] ); ?>"><?php echo esc_html( isset( $wpav_kinds[ $wpav_q['kind'] ] ) ? $wpav_kinds[ $wpav_q['kind'] ] : $wpav_q['kind'] ); ?></span>
						<code class="wpav-path"><?php echo esc_html( $wpav_q['original_path'] ); ?></code>
						<?php if ( $wpav_q['finding_id'] ) : ?>
							<br><a class="wpav-small" href="<?php echo esc_url( WPAV_Utils::admin_url( 'findings', array( 'status' => 'all', 's' => '#' . (int) $wpav_q['finding_id'] ) ) ); ?>">
								<?php
								/* translators: %d: finding ID */
								echo esc_html( sprintf( __( 'Issue #%d', 'wpav' ), (int) $wpav_q['finding_id'] ) );
								?>
							</a>
						<?php endif; ?>
					</td>
					<td><?php echo esc_html( (string) $wpav_q['reason'] ); ?></td>
					<td><?php echo 'file' === $wpav_q['kind'] ? esc_html( WPAV_Utils::bytes( (int) $wpav_q['size'] ) ) : '—'; ?></td>
					<td>
						<?php echo WPAV_Admin::ago( $wpav_q['created_at'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
						<br><span class="wpav-muted wpav-small"><?php echo esc_html( $wpav_by ? $wpav_by->user_login : __( 'automatically', 'wpav' ) ); ?></span>
					</td>
					<td><span class="wpav-status wpav-status-<?php echo esc_attr( $wpav_q['status'] ); ?>"><?php echo esc_html( isset( $wpav_states[ $wpav_q['status'] ] ) ? $wpav_states[ $wpav_q['status'] ] : $wpav_q['status'] ); ?></span></td>
					<td class="wpav-actions">
						<?php if ( 'purged' !== $wpav_q['status'] ) : ?>
							<button type="button" class="button button-small wpav-q-view" data-qid="<?php echo (int) $wpav_qid; ?>"><?php esc_html_e( 'View', 'wpav' ); ?></button>
						<?php endif; ?>
						<?php if ( $wpav_active && 'failed' !== $wpav_q['status'] ) : ?>
							<button type="button" class="button button-small wpav-q-act" data-qid="<?php echo (int) $wpav_qid; ?>" data-act="restore" data-confirm="confirm" <?php disabled( ! WPAV_Admin::can_edit() ); ?>><?php echo 'backup' === $wpav_q['status'] ? esc_html__( 'Put this version back', 'wpav' ) : esc_html__( 'Restore', 'wpav' ); ?></button>
						<?php endif; ?>
						<?php if ( 'purged' !== $wpav_q['status'] ) : ?>
							<button type="button" class="button button-small wpav-danger wpav-q-act" data-qid="<?php echo (int) $wpav_qid; ?>" data-act="delete" data-confirm="delete" <?php disabled( ! WPAV_Admin::can_edit() ); ?>><?php esc_html_e( 'Delete', 'wpav' ); ?></button>
						<?php endif; ?>
					</td>
				</tr>
			<?php endforeach; ?>
		</tbody>
	</table>
	<?php echo WPAV_Admin::pagination( $wpav_result['total'], $wpav_per_page, $wpav_paged ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
<?php endif; ?>

<p class="wpav-muted wpav-small"><?php esc_html_e( 'Restoring puts the item back exactly as it was. Only restore something if you are sure it is yours: malware that is restored becomes active again.', 'wpav' ); ?></p>

<div class="wpav-modal" hidden>
	<div class="wpav-modal-box" role="dialog" aria-modal="true">
		<button type="button" class="wpav-modal-close" aria-label="<?php esc_attr_e( 'Close', 'wpav' ); ?>">×</button>
		<h2 class="wpav-modal-title"></h2>
		<div class="wpav-modal-body"></div>
	</div>
</div>

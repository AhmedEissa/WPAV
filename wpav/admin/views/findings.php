<?php
/**
 * Findings list.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only filters.
$wpav_status   = isset( $_GET['status'] ) ? sanitize_key( wp_unslash( $_GET['status'] ) ) : 'open';
$wpav_severity = isset( $_GET['severity'] ) ? sanitize_key( wp_unslash( $_GET['severity'] ) ) : '';
$wpav_type     = isset( $_GET['type'] ) ? sanitize_key( wp_unslash( $_GET['type'] ) ) : '';
$wpav_search   = isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : '';
$wpav_paged    = isset( $_GET['paged'] ) ? max( 1, (int) $_GET['paged'] ) : 1;
// phpcs:enable

$wpav_per_page = 50;
$wpav_result   = WPAV_Findings::query(
	array(
		'status'   => $wpav_status,
		'severity' => in_array( $wpav_severity, WPAV_Utils::SEVERITIES, true ) ? $wpav_severity : '',
		'type'     => $wpav_type,
		'search'   => $wpav_search,
		'per_page' => $wpav_per_page,
		'page'     => $wpav_paged,
	)
);
$wpav_counts   = WPAV_Findings::status_counts();
$wpav_views    = array(
	'open'        => __( 'Open', 'wpav' ),
	'quarantined' => __( 'Quarantined', 'wpav' ),
	'restored'    => __( 'Restored', 'wpav' ),
	'cleaned'     => __( 'Cleaned', 'wpav' ),
	'deleted'     => __( 'Removed', 'wpav' ),
	'ignored'     => __( 'Marked safe', 'wpav' ),
	'resolved'    => __( 'Resolved', 'wpav' ),
	'all'         => __( 'All', 'wpav' ),
);
$wpav_counts['all'] = array_sum( $wpav_counts );
?>
<ul class="subsubsub">
	<?php
	$wpav_links = array();
	foreach ( $wpav_views as $wpav_key => $wpav_label ) {
		$wpav_n = isset( $wpav_counts[ $wpav_key ] ) ? (int) $wpav_counts[ $wpav_key ] : 0;
		if ( ! $wpav_n && ! in_array( $wpav_key, array( 'open', 'all' ), true ) ) {
			continue;
		}
		$wpav_links[] = '<li><a href="' . esc_url( WPAV_Utils::admin_url( 'findings', array( 'status' => $wpav_key ) ) ) . '"' . ( $wpav_key === $wpav_status ? ' class="current"' : '' ) . '>' . esc_html( $wpav_label ) . ' <span class="count">(' . esc_html( number_format_i18n( $wpav_n ) ) . ')</span></a>';
	}
	echo implode( ' |</li>', $wpav_links ) . '</li>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped above.
	?>
</ul>

<form method="get" class="wpav-filters">
	<input type="hidden" name="page" value="wpav-findings">
	<input type="hidden" name="status" value="<?php echo esc_attr( $wpav_status ); ?>">
	<select name="severity">
		<option value=""><?php esc_html_e( 'All severities', 'wpav' ); ?></option>
		<?php foreach ( array_reverse( WPAV_Utils::SEVERITIES ) as $wpav_sev ) : ?>
			<option value="<?php echo esc_attr( $wpav_sev ); ?>" <?php selected( $wpav_severity, $wpav_sev ); ?>><?php echo esc_html( WPAV_Notifier::severity_label( $wpav_sev ) ); ?></option>
		<?php endforeach; ?>
	</select>
	<select name="type">
		<option value=""><?php esc_html_e( 'All types', 'wpav' ); ?></option>
		<?php
		global $wpdb;
		$wpav_types = $wpdb->get_col( 'SELECT DISTINCT type FROM ' . WPAV_Findings::table() . ' ORDER BY type' ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
		foreach ( (array) $wpav_types as $wpav_t ) {
			echo '<option value="' . esc_attr( $wpav_t ) . '"' . selected( $wpav_type, $wpav_t, false ) . '>' . esc_html( WPAV_Findings::type_label( $wpav_t ) ) . '</option>';
		}
		?>
	</select>
	<input type="search" name="s" value="<?php echo esc_attr( $wpav_search ); ?>" placeholder="<?php esc_attr_e( 'File or title…', 'wpav' ); ?>">
	<button class="button"><?php esc_html_e( 'Filter', 'wpav' ); ?></button>
	<a class="button-link wpav-export" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=wpav_export&what=findings' ), 'wpav_export' ) ); ?>"><?php esc_html_e( 'Export CSV', 'wpav' ); ?></a>
</form>

<?php if ( ! $wpav_result['items'] ) : ?>
	<div class="wpav-card wpav-empty">
		<span class="dashicons dashicons-shield-alt"></span>
		<p><?php echo 'open' === $wpav_status ? esc_html__( 'No open issues. WPAV keeps watching.', 'wpav' ) : esc_html__( 'Nothing here.', 'wpav' ); ?></p>
	</div>
<?php else : ?>
	<div class="wpav-bulk">
		<select class="wpav-bulk-action">
			<option value=""><?php esc_html_e( 'Bulk actions', 'wpav' ); ?></option>
			<option value="quarantine"><?php esc_html_e( 'Quarantine', 'wpav' ); ?></option>
			<option value="restore"><?php esc_html_e( 'Restore original', 'wpav' ); ?></option>
			<?php if ( WPAV_AI::is_ready() ) : ?>
				<option value="analyze"><?php esc_html_e( 'Analyse with Claude', 'wpav' ); ?></option>
			<?php endif; ?>
			<option value="ignore"><?php esc_html_e( 'Mark as safe', 'wpav' ); ?></option>
			<option value="reopen"><?php esc_html_e( 'Reopen', 'wpav' ); ?></option>
		</select>
		<button type="button" class="button wpav-bulk-apply" <?php disabled( ! WPAV_Admin::can_edit() ); ?>><?php esc_html_e( 'Apply', 'wpav' ); ?></button>
		<span class="wpav-muted">
			<?php
			/* translators: %s: count */
			printf( esc_html( _n( '%s item', '%s items', $wpav_result['total'], 'wpav' ) ), esc_html( number_format_i18n( $wpav_result['total'] ) ) );
			?>
		</span>
	</div>
	<table class="widefat wpav-findings">
		<thead>
			<tr>
				<td class="check-column"><input type="checkbox" class="wpav-check-all" aria-label="<?php esc_attr_e( 'Select all', 'wpav' ); ?>"></td>
				<th class="wpav-col-sev"><?php esc_html_e( 'Severity', 'wpav' ); ?></th>
				<th><?php esc_html_e( 'Issue', 'wpav' ); ?></th>
				<th class="wpav-col-ai"><?php esc_html_e( 'Claude', 'wpav' ); ?></th>
				<th class="wpav-col-status"><?php esc_html_e( 'Status', 'wpav' ); ?></th>
				<th class="wpav-col-seen"><?php esc_html_e( 'Last seen', 'wpav' ); ?></th>
				<th class="wpav-col-actions"><?php esc_html_e( 'Actions', 'wpav' ); ?></th>
			</tr>
		</thead>
		<tbody>
			<?php
			foreach ( $wpav_result['items'] as $f ) {
				include __DIR__ . '/finding-row.php';
			}
			?>
		</tbody>
	</table>
	<?php echo WPAV_Admin::pagination( $wpav_result['total'], $wpav_per_page, $wpav_paged ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- paginate_links() output. ?>
<?php endif; ?>

<div class="wpav-modal" hidden>
	<div class="wpav-modal-box" role="dialog" aria-modal="true">
		<button type="button" class="wpav-modal-close" aria-label="<?php esc_attr_e( 'Close', 'wpav' ); ?>">×</button>
		<h2 class="wpav-modal-title"></h2>
		<div class="wpav-modal-body"></div>
	</div>
</div>

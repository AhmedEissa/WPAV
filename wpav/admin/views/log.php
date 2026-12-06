<?php
/**
 * Activity log.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only filters.
$wpav_severity = isset( $_GET['severity'] ) ? sanitize_key( wp_unslash( $_GET['severity'] ) ) : '';
$wpav_event    = isset( $_GET['event'] ) ? sanitize_key( wp_unslash( $_GET['event'] ) ) : '';
$wpav_search   = isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : '';
$wpav_paged    = isset( $_GET['paged'] ) ? max( 1, (int) $_GET['paged'] ) : 1;
// phpcs:enable

$wpav_per_page = 100;
$wpav_result   = WPAV_Logger::query(
	array(
		'severity' => in_array( $wpav_severity, WPAV_Utils::SEVERITIES, true ) ? $wpav_severity : '',
		'event'    => $wpav_event,
		'search'   => $wpav_search,
		'per_page' => $wpav_per_page,
		'page'     => $wpav_paged,
	)
);

/**
 * Readable event name.
 *
 * @param string $event Event key.
 * @return string
 */
$wpav_event_label = static function ( $event ) {
	$labels = array(
		'scan_started'      => __( 'Scan started', 'wpav' ),
		'scan_completed'    => __( 'Scan finished', 'wpav' ),
		'scan_cancelled'    => __( 'Scan stopped', 'wpav' ),
		'login_lockout'     => __( 'Sign-in blocked', 'wpav' ),
		'login_unlock'      => __( 'Sign-in unblocked', 'wpav' ),
		'admin_login_new_ip' => __( 'Administrator signed in from a new address', 'wpav' ),
		'ai_test'           => __( 'Claude connection test', 'wpav' ),
		'ai_key_saved'      => __( 'API key saved', 'wpav' ),
		'ai_key_removed'    => __( 'API key removed', 'wpav' ),
		'ai_error'          => __( 'Claude error', 'wpav' ),
		'user_created'      => __( 'Account created', 'wpav' ),
		'user_deleted'      => __( 'Account deleted', 'wpav' ),
		'user_locked'       => __( 'Account locked', 'wpav' ),
		'user_unlocked'     => __( 'Account unlocked', 'wpav' ),
		'user_approved'     => __( 'Account approved', 'wpav' ),
		'user_unapproved'   => __( 'Approval removed', 'wpav' ),
		'user_tamper'       => __( 'Account tampering', 'wpav' ),
		'option_blocked'    => __( 'Settings change blocked', 'wpav' ),
		'tool_salts'        => __( 'Security keys changed', 'wpav' ),
		'tool_logout_all'   => __( 'Everyone signed out', 'wpav' ),
		'report_sent'       => __( 'Report sent', 'wpav' ),
		'mail_failed'       => __( 'E-mail failed', 'wpav' ),
	);
	return isset( $labels[ $event ] ) ? $labels[ $event ] : ucfirst( str_replace( '_', ' ', $event ) );
};
?>
<form method="get" class="wpav-filters">
	<input type="hidden" name="page" value="wpav-log">
	<select name="severity">
		<option value=""><?php esc_html_e( 'All levels', 'wpav' ); ?></option>
		<?php foreach ( array_reverse( WPAV_Utils::SEVERITIES ) as $wpav_sev ) : ?>
			<option value="<?php echo esc_attr( $wpav_sev ); ?>" <?php selected( $wpav_severity, $wpav_sev ); ?>><?php echo esc_html( WPAV_Notifier::severity_label( $wpav_sev ) ); ?></option>
		<?php endforeach; ?>
	</select>
	<select name="event">
		<option value=""><?php esc_html_e( 'All events', 'wpav' ); ?></option>
		<?php foreach ( WPAV_Logger::events() as $wpav_e ) : ?>
			<option value="<?php echo esc_attr( $wpav_e ); ?>" <?php selected( $wpav_event, $wpav_e ); ?>><?php echo esc_html( $wpav_event_label( $wpav_e ) ); ?></option>
		<?php endforeach; ?>
	</select>
	<input type="search" name="s" value="<?php echo esc_attr( $wpav_search ); ?>" placeholder="<?php esc_attr_e( 'Text or IP address…', 'wpav' ); ?>">
	<button class="button"><?php esc_html_e( 'Filter', 'wpav' ); ?></button>
	<a class="button-link wpav-export" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=wpav_export&what=log' ), 'wpav_export' ) ); ?>"><?php esc_html_e( 'Export CSV', 'wpav' ); ?></a>
	<?php if ( WPAV_Admin::can_edit() ) : ?>
		<button type="button" class="button-link wpav-danger-link wpav-log-clear"><?php esc_html_e( 'Clear log', 'wpav' ); ?></button>
	<?php endif; ?>
</form>

<?php if ( ! $wpav_result['items'] ) : ?>
	<div class="wpav-card wpav-empty">
		<span class="dashicons dashicons-list-view" aria-hidden="true"></span>
		<p><?php esc_html_e( 'Nothing logged yet.', 'wpav' ); ?></p>
	</div>
<?php else : ?>
	<table class="widefat striped wpav-log">
		<thead>
			<tr>
				<th class="wpav-col-time"><?php esc_html_e( 'Time', 'wpav' ); ?></th>
				<th class="wpav-col-sev"><?php esc_html_e( 'Level', 'wpav' ); ?></th>
				<th><?php esc_html_e( 'Event', 'wpav' ); ?></th>
				<th><?php esc_html_e( 'What happened', 'wpav' ); ?></th>
				<th><?php esc_html_e( 'By', 'wpav' ); ?></th>
			</tr>
		</thead>
		<tbody>
			<?php foreach ( $wpav_result['items'] as $wpav_row ) : ?>
				<?php
				$wpav_ctx  = WPAV_Utils::unjson( $wpav_row['context'] );
				$wpav_user = (int) $wpav_row['user_id'] ? get_userdata( (int) $wpav_row['user_id'] ) : false;
				?>
				<tr>
					<td class="wpav-col-time"><?php echo esc_html( WPAV_Utils::local_time( $wpav_row['created_at'] ) ); ?></td>
					<td class="wpav-col-sev"><?php echo WPAV_Admin::severity_badge( $wpav_row['severity'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></td>
					<td><?php echo esc_html( $wpav_event_label( $wpav_row['event'] ) ); ?></td>
					<td>
						<?php echo esc_html( (string) $wpav_row['message'] ); ?>
						<?php if ( $wpav_ctx ) : ?>
							<details class="wpav-ctx">
								<summary><?php esc_html_e( 'Details', 'wpav' ); ?></summary>
								<pre><?php echo esc_html( WPAV_Utils::utf8( (string) wp_json_encode( $wpav_ctx, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR ) ) ); ?></pre>
							</details>
						<?php endif; ?>
					</td>
					<td>
						<?php
						if ( $wpav_user ) {
							echo esc_html( $wpav_user->user_login );
						} elseif ( (int) $wpav_row['user_id'] ) {
							/* translators: %d: user ID */
							echo esc_html( sprintf( __( 'deleted user #%d', 'wpav' ), (int) $wpav_row['user_id'] ) );
						} else {
							echo '<span class="wpav-muted">' . esc_html__( 'system', 'wpav' ) . '</span>';
						}
						if ( $wpav_row['ip'] ) {
							echo '<br><span class="wpav-muted wpav-small">' . esc_html( $wpav_row['ip'] ) . '</span>';
						}
						?>
					</td>
				</tr>
			<?php endforeach; ?>
		</tbody>
	</table>
	<?php echo WPAV_Admin::pagination( $wpav_result['total'], $wpav_per_page, $wpav_paged ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
<?php endif; ?>
<p class="wpav-muted wpav-small">
	<?php
	/* translators: %d: days */
	echo esc_html( sprintf( __( 'Entries older than %d days are removed automatically.', 'wpav' ), 90 ) );
	?>
</p>

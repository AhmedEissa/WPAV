<?php
/**
 * One row of the findings table. Expects $f (finding row).
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

$wpav_d     = WPAV_Utils::unjson( $f['details'] );
$wpav_where = ! empty( $f['path'] ) ? $f['path'] : ( isset( $wpav_d['where'] ) ? $wpav_d['where'] : '' );
$wpav_label = WPAV_Findings::type_label( $f['type'] );
$wpav_note  = '';
if ( ! empty( $wpav_d['reappeared'] ) || ! empty( $wpav_d['reinfected'] ) ) {
	$wpav_note = __( 'Came back after it was fixed', 'wpav' );
}
?>
<tr class="wpav-row wpav-row-<?php echo esc_attr( $f['severity'] ); ?>" data-id="<?php echo (int) $f['id']; ?>">
	<th class="check-column"><input type="checkbox" class="wpav-check" value="<?php echo (int) $f['id']; ?>"></th>
	<td class="wpav-col-sev"><?php echo WPAV_Admin::severity_badge( $f['severity'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></td>
	<td class="wpav-col-issue">
		<button type="button" class="button-link wpav-toggle-detail" data-id="<?php echo (int) $f['id']; ?>" aria-expanded="false"><strong><?php echo esc_html( $f['title'] ? $f['title'] : $wpav_label ); ?></strong></button>
		<?php if ( $wpav_where && false === strpos( (string) $f['title'], $wpav_where ) ) : ?>
			<br><code class="wpav-path"><?php echo esc_html( $wpav_where ); ?></code>
		<?php endif; ?>
		<br><span class="wpav-type"><?php echo esc_html( $wpav_label ); ?></span>
		<?php if ( $wpav_note ) : ?>
			<span class="wpav-flag"><?php echo esc_html( $wpav_note ); ?></span>
		<?php endif; ?>
	</td>
	<td class="wpav-col-ai"><?php echo WPAV_Admin::ai_badge( $f ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></td>
	<td class="wpav-col-status"><?php echo WPAV_Admin::status_badge( $f['status'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
		<?php if ( 0 === strpos( (string) $f['action_taken'], 'auto_' ) ) : ?>
			<br><span class="wpav-muted"><?php esc_html_e( 'automatically', 'wpav' ); ?></span>
		<?php endif; ?>
	</td>
	<td class="wpav-col-seen"><?php echo WPAV_Admin::ago( $f['last_seen'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></td>
	<td class="wpav-col-actions"><?php echo WPAV_Admin::finding_buttons( $f ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></td>
</tr>

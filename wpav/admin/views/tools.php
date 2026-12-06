<?php
/**
 * Tools: clean-up after a hack, tests and exports.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

$wpav_edit  = WPAV_Admin::can_edit();
$wpav_salts = WPAV_Tools::can_rotate_salts();

/**
 * Tool button.
 *
 * @param string $tool    Tool key.
 * @param string $label   Label.
 * @param array  $opts    { style, confirm, text, disabled }.
 * @return string
 */
$wpav_tool = static function ( $tool, $label, array $opts = array() ) use ( $wpav_edit ) {
	$opts = wp_parse_args(
		$opts,
		array(
			'style'    => '',
			'confirm'  => '',
			'text'     => '',
			'disabled' => false,
		)
	);
	return sprintf(
		'<button type="button" class="button wpav-tool%1$s" data-tool="%2$s"%3$s%4$s%5$s>%6$s</button>',
		'primary' === $opts['style'] ? ' button-primary' : ( 'danger' === $opts['style'] ? ' wpav-danger' : '' ),
		esc_attr( $tool ),
		$opts['confirm'] ? ' data-confirm="' . esc_attr( $opts['confirm'] ) . '"' : '',
		$opts['text'] ? ' data-confirm-text="' . esc_attr( $opts['text'] ) . '"' : '',
		( ! $wpav_edit || $opts['disabled'] ) ? ' disabled' : '',
		esc_html( $label )
	);
};
?>
<?php if ( ! $wpav_edit ) : ?>
	<div class="notice notice-warning inline"><p><?php esc_html_e( 'Only an approved administrator can use these tools.', 'wpav' ); ?></p></div>
<?php endif; ?>

<h2 class="wpav-section-title"><?php esc_html_e( 'After a hack', 'wpav' ); ?></h2>
<div class="wpav-grid wpav-grid-2">
	<div class="wpav-card wpav-tool-card">
		<h3><span class="dashicons dashicons-admin-network" aria-hidden="true"></span> <?php esc_html_e( 'Change the WordPress security keys', 'wpav' ); ?></h3>
		<p><?php esc_html_e( 'Attackers who stole a login cookie or the keys in wp-config.php stay signed in even after passwords are changed. New keys make every existing login invalid. Everybody, including you, must sign in again.', 'wpav' ); ?></p>
		<p class="wpav-muted wpav-small"><?php esc_html_e( 'A backup of wp-config.php is kept in the quarantine. If the site does not respond after the change, WPAV puts the old file back automatically.', 'wpav' ); ?></p>
		<?php if ( ! $wpav_salts['ok'] ) : ?>
			<p class="wpav-warn-text"><?php echo esc_html( $wpav_salts['message'] ); ?></p>
		<?php endif; ?>
		<p><?php echo $wpav_tool( 'salts', __( 'Change the keys and sign everyone out', 'wpav' ), array( 'style' => 'primary', 'confirm' => 'salts', 'disabled' => ! $wpav_salts['ok'] ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></p>
		<div class="wpav-tool-result" data-for="salts" aria-live="polite"></div>
	</div>

	<div class="wpav-card wpav-tool-card">
		<h3><span class="dashicons dashicons-exit" aria-hidden="true"></span> <?php esc_html_e( 'Sign everyone out', 'wpav' ); ?></h3>
		<p><?php esc_html_e( 'Ends every open session on every device, except yours. Use it right after you changed passwords.', 'wpav' ); ?></p>
		<p><?php echo $wpav_tool( 'logout', __( 'Sign everyone out', 'wpav' ), array( 'confirm' => 'confirm' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></p>
		<div class="wpav-tool-result" data-for="logout" aria-live="polite"></div>
	</div>

	<div class="wpav-card wpav-tool-card">
		<h3><span class="dashicons dashicons-smartphone" aria-hidden="true"></span> <?php esc_html_e( 'Remove all application passwords', 'wpav' ); ?></h3>
		<p><?php esc_html_e( 'Application passwords let apps and scripts sign in without the normal password and keep working after a password change. Attackers like to add one as a hidden way back in.', 'wpav' ); ?></p>
		<p><?php echo $wpav_tool( 'app_passwords', __( 'Remove all application passwords', 'wpav' ), array( 'style' => 'danger', 'confirm' => 'confirm', 'text' => __( 'Remove the application passwords of every account? Apps that use them (for example the WordPress mobile app or a backup service) have to be connected again.', 'wpav' ) ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></p>
		<div class="wpav-tool-result" data-for="app_passwords" aria-live="polite"></div>
	</div>

	<div class="wpav-card wpav-tool-card">
		<h3><span class="dashicons dashicons-backup" aria-hidden="true"></span> <?php esc_html_e( 'Accept the current files as normal', 'wpav' ); ?></h3>
		<p><?php esc_html_e( 'WPAV reports new and changed files by comparing them with the last scan. After a planned big change (a new theme, a redesign), reset this so the next scan records the current state as the new normal.', 'wpav' ); ?></p>
		<p class="wpav-muted wpav-small"><?php esc_html_e( 'Malware checks and the comparison with the official WordPress files always run; only the "new or changed file" reports start fresh.', 'wpav' ); ?></p>
		<p><?php echo $wpav_tool( 'baseline', __( 'Reset the file baseline', 'wpav' ), array( 'confirm' => 'confirm' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></p>
		<div class="wpav-tool-result" data-for="baseline" aria-live="polite"></div>
	</div>
</div>

<h2 class="wpav-section-title"><?php esc_html_e( 'Tests', 'wpav' ); ?></h2>
<div class="wpav-grid wpav-grid-2">
	<div class="wpav-card wpav-tool-card">
		<h3><span class="dashicons dashicons-yes-alt" aria-hidden="true"></span> <?php esc_html_e( 'Check this server', 'wpav' ); ?></h3>
		<p><?php esc_html_e( 'Checks that everything WPAV needs works here: background tasks, connections to WordPress.org and Anthropic, the quarantine folder, e-mail and more.', 'wpav' ); ?></p>
		<p><?php echo $wpav_tool( 'self_test', __( 'Run the self-test', 'wpav' ), array( 'style' => 'primary' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></p>
		<div class="wpav-tool-result" data-for="self_test" aria-live="polite"></div>
	</div>

	<div class="wpav-card wpav-tool-card">
		<h3><span class="dashicons dashicons-search" aria-hidden="true"></span> <?php esc_html_e( 'Test the malware detection', 'wpav' ); ?></h3>
		<p><?php esc_html_e( 'Creates a harmless file in the uploads folder that looks like malware to scanners (it contains only a test marker and does nothing). Run a scan afterwards: WPAV should report it and move it to the quarantine.', 'wpav' ); ?></p>
		<p>
			<?php echo $wpav_tool( 'test_file', __( 'Create the test file', 'wpav' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
			<?php echo $wpav_tool( 'delete_test_file', __( 'Delete it', 'wpav' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
		</p>
		<div class="wpav-tool-result" data-for="test_file delete_test_file" aria-live="polite"></div>
	</div>

	<div class="wpav-card wpav-tool-card">
		<h3><span class="dashicons dashicons-email-alt" aria-hidden="true"></span> <?php esc_html_e( 'E-mails', 'wpav' ); ?></h3>
		<p>
			<?php
			/* translators: %s: e-mail addresses */
			echo esc_html( sprintf( __( 'Alerts and reports go to: %s', 'wpav' ), implode( ', ', WPAV_Settings::notify_emails() ) ) );
			?>
			<a href="<?php echo esc_url( WPAV_Utils::admin_url( 'settings', array( 'tab' => 'notifications' ) ) ); ?>"><?php esc_html_e( 'Change', 'wpav' ); ?></a>
		</p>
		<p>
			<?php echo $wpav_tool( 'test_email', __( 'Send a test e-mail', 'wpav' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
			<?php echo $wpav_tool( 'send_report', __( 'Send the health report now', 'wpav' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
		</p>
		<div class="wpav-tool-result" data-for="test_email send_report" aria-live="polite"></div>
	</div>

	<div class="wpav-card wpav-tool-card">
		<h3><span class="dashicons dashicons-media-spreadsheet" aria-hidden="true"></span> <?php esc_html_e( 'Export', 'wpav' ); ?></h3>
		<p><?php esc_html_e( 'Download the issues or the activity log as a spreadsheet (CSV), for example for your host or an insurance claim.', 'wpav' ); ?></p>
		<p>
			<a class="button" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=wpav_export&what=findings' ), 'wpav_export' ) ); ?>"><?php esc_html_e( 'Issues (CSV)', 'wpav' ); ?></a>
			<a class="button" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=wpav_export&what=log' ), 'wpav_export' ) ); ?>"><?php esc_html_e( 'Activity log (CSV)', 'wpav' ); ?></a>
		</p>
	</div>
</div>

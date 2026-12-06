<?php
/**
 * Settings screen (one form per tab).
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

$wpav_tabs   = WPAV_Admin::tabs();
$wpav_fields = WPAV_Admin::fields();
// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Tab switch only.
$wpav_tab  = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'scanning';
$wpav_tab  = isset( $wpav_tabs[ $wpav_tab ] ) ? $wpav_tab : 'scanning';
$wpav_edit = WPAV_Admin::can_edit();
?>
<nav class="nav-tab-wrapper wpav-tabs" aria-label="<?php esc_attr_e( 'Settings sections', 'wpav' ); ?>">
	<?php foreach ( $wpav_tabs as $wpav_key => $wpav_label ) : ?>
		<a href="<?php echo esc_url( WPAV_Utils::admin_url( 'settings', array( 'tab' => $wpav_key ) ) ); ?>" class="nav-tab<?php echo $wpav_key === $wpav_tab ? ' nav-tab-active' : ''; ?>">
			<?php if ( 'ai' === $wpav_key ) : ?>
				<img src="<?php echo esc_url( WPAV_URL . 'assets/images/shield-64.png' ); ?>" alt="" width="16" height="16" class="wpav-tab-icon">
			<?php endif; ?>
			<?php echo esc_html( $wpav_label ); ?>
		</a>
	<?php endforeach; ?>
</nav>

<?php if ( ! $wpav_edit ) : ?>
	<div class="notice notice-warning inline"><p><?php esc_html_e( 'Only an approved administrator can change these settings.', 'wpav' ); ?></p></div>
<?php endif; ?>

<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="wpav-settings" autocomplete="off">
	<input type="hidden" name="action" value="wpav_save_settings">
	<input type="hidden" name="tab" value="<?php echo esc_attr( $wpav_tab ); ?>">
	<?php wp_nonce_field( 'wpav_settings' ); ?>

	<?php
	// ================================================================== Claude AI.
	if ( 'ai' === $wpav_tab ) :
		$wpav_source = WPAV_AI::key_source();
		$wpav_status = WPAV_AI::status();
		$wpav_usage  = WPAV_AI::usage();
		$wpav_budget = (float) WPAV_Settings::get( 'ai_monthly_budget' );
		$wpav_masked = WPAV_AI::masked_key();
		$wpav_class  = array(
			'ready'      => 'ok',
			'error'      => 'bad',
			'unreadable' => 'bad',
			'budget'     => 'warn',
			'no_key'     => 'warn',
			'off'        => 'muted',
		);
		?>
		<div class="wpav-card wpav-ai-card">
			<div class="wpav-ai-head">
				<img src="<?php echo esc_url( WPAV_URL . 'assets/images/shield-64.png' ); ?>" alt="" width="40" height="40">
				<div>
					<h2><?php esc_html_e( 'Your Anthropic API key', 'wpav' ); ?></h2>
					<p class="wpav-muted"><?php esc_html_e( 'WPAV uses your own key to ask Claude about suspicious code. Anthropic bills the owner of the key directly; WPAV adds no fees.', 'wpav' ); ?></p>
				</div>
			</div>

			<p class="wpav-banner wpav-banner-<?php echo esc_attr( isset( $wpav_class[ $wpav_status['state'] ] ) ? $wpav_class[ $wpav_status['state'] ] : 'muted' ); ?>" role="status">
				<?php echo esc_html( $wpav_status['message'] ); ?>
			</p>

			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><label for="wpav-api-key"><?php esc_html_e( 'API key', 'wpav' ); ?></label></th>
					<td>
						<?php if ( 'constant' === $wpav_source ) : ?>
							<p>
								<code><?php echo esc_html( $wpav_masked ); ?></code>
								<span class="wpav-pill"><?php esc_html_e( 'set in wp-config.php', 'wpav' ); ?></span>
							</p>
							<p class="description"><?php esc_html_e( 'The key comes from the WPAV_ANTHROPIC_API_KEY constant in wp-config.php. To change or remove it, edit that file.', 'wpav' ); ?></p>
						<?php else : ?>
							<div class="wpav-key-field">
								<input type="password" id="wpav-api-key" name="wpav_api_key" value="" class="regular-text code" autocomplete="new-password" spellcheck="false" autocapitalize="off" autocorrect="off" data-lpignore="true" data-1p-ignore="true"
									placeholder="<?php echo esc_attr( $wpav_masked ? $wpav_masked : 'sk-ant-api03-…' ); ?>" <?php disabled( ! $wpav_edit ); ?>>
								<button type="button" class="button wpav-key-toggle" aria-controls="wpav-api-key" aria-pressed="false"><?php esc_html_e( 'Show', 'wpav' ); ?></button>
							</div>
							<?php if ( $wpav_masked ) : ?>
								<p class="description">
									<?php
									/* translators: %s: masked key such as sk-ant-…a1b2 */
									echo esc_html( sprintf( __( 'A key is saved (%s), encrypted in the database. Leave the field empty to keep it, or paste a new key to replace it.', 'wpav' ), $wpav_masked ) );
									?>
								</p>
							<?php elseif ( WPAV_AI::key_unreadable() ) : ?>
								<p class="description wpav-bad-text"><?php esc_html_e( 'The saved key can no longer be decrypted because the site\'s security keys in wp-config.php changed. Paste the key again.', 'wpav' ); ?></p>
							<?php else : ?>
								<p class="description"><?php esc_html_e( 'Paste the key from the Claude Console (it starts with sk-ant-). It is stored encrypted and never shown again.', 'wpav' ); ?></p>
							<?php endif; ?>
						<?php endif; ?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Check', 'wpav' ); ?></th>
					<td>
						<button type="button" class="button wpav-ai-test" data-kind="connection" <?php disabled( ! $wpav_edit || ! WPAV_AI::has_key() ); ?>><?php esc_html_e( 'Test connection', 'wpav' ); ?></button>
						<button type="button" class="button wpav-ai-test" data-kind="analysis" <?php disabled( ! $wpav_edit || ! WPAV_AI::has_key() ); ?>><?php esc_html_e( 'Test an analysis', 'wpav' ); ?></button>
						<?php if ( 'option' === $wpav_source && $wpav_edit ) : ?>
							<button type="button" class="button-link wpav-danger-link wpav-ai-remove"><?php esc_html_e( 'Remove key', 'wpav' ); ?></button>
						<?php endif; ?>
						<p class="description"><?php esc_html_e( '"Test connection" checks the key and the model for free. "Test an analysis" sends a small harmless sample to Claude and costs about one US cent.', 'wpav' ); ?></p>
						<div class="wpav-ai-result" aria-live="polite"></div>
					</td>
				</tr>
			</table>

			<details class="wpav-howto" <?php echo WPAV_AI::has_key() ? '' : 'open'; ?>>
				<summary><?php esc_html_e( 'How to get an API key', 'wpav' ); ?></summary>
				<ol>
					<li>
						<?php
						printf(
							/* translators: %s: link to the Claude Console */
							esc_html__( 'Sign in to the Claude Console at %s (or create a free account). This is separate from a Claude.ai chat subscription: a Pro or Max plan does not include API use.', 'wpav' ),
							'<a href="https://platform.claude.com/" target="_blank" rel="noopener noreferrer">platform.claude.com</a>'
						);
						?>
					</li>
					<li><?php esc_html_e( 'Under Settings → Billing, add a payment method and buy some credit. A few dollars are enough for many scans; you can turn on auto-reload or set a spending limit there too.', 'wpav' ); ?></li>
					<li>
						<?php
						printf(
							/* translators: %s: link to the API keys page */
							esc_html__( 'Open %s, click "Create Key", give it a name such as "WPAV – your site" and copy it. The Console shows the key only once.', 'wpav' ),
							'<a href="https://platform.claude.com/settings/keys" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Settings → API keys', 'wpav' ) . '</a>'
						);
						?>
					</li>
					<li><?php esc_html_e( 'Paste it into the field above, click "Save changes", then "Test connection".', 'wpav' ); ?></li>
				</ol>
				<p><strong><?php esc_html_e( 'For developers:', 'wpav' ); ?></strong> <?php esc_html_e( 'instead of saving the key here you can define it in wp-config.php, above the line "That\'s all, stop editing!". It then never touches the database:', 'wpav' ); ?></p>
				<pre class="wpav-code-plain">define( 'WPAV_ANTHROPIC_API_KEY', 'sk-ant-…' );</pre>
				<p class="wpav-muted"><?php esc_html_e( 'Use a key only for this site, so you can see its cost on its own and revoke it in the Console at any time without affecting anything else.', 'wpav' ); ?></p>
			</details>

			<details class="wpav-howto">
				<summary><?php esc_html_e( 'What is sent to Anthropic?', 'wpav' ); ?></summary>
				<ul class="wpav-list">
					<li><?php esc_html_e( 'Only the contents of files WPAV flagged as suspicious (for modified WordPress, plugin or theme files: only the changes compared with the original), the file path relative to the WordPress folder and WPAV\'s own findings about the file.', 'wpav' ); ?></li>
					<li><?php esc_html_e( 'Passwords and keys in the code (for example in wp-config.php) are replaced with "[redacted by WPAV]" before sending.', 'wpav' ); ?></li>
					<li><?php esc_html_e( 'Never sent: posts, pages, comments, other database content, user accounts, e-mail or IP addresses, or your server\'s folder names.', 'wpav' ); ?></li>
					<li><?php esc_html_e( 'If the plain-language report summary is on, the report e-mail facts are sent: counts, issue types and file paths only.', 'wpav' ); ?></li>
				</ul>
				<p class="wpav-muted"><?php esc_html_e( 'Anthropic does not use API data to train its models by default. Mention this processing in your privacy policy if you are required to.', 'wpav' ); ?></p>
			</details>
		</div>

		<div class="wpav-card">
			<h2><?php esc_html_e( 'Usage this month', 'wpav' ); ?></h2>
			<div class="wpav-usage">
				<div class="wpav-usage-big">
					<span class="wpav-usage-cost">$<?php echo esc_html( number_format_i18n( (float) $wpav_usage['cost'], 2 ) ); ?></span>
					<span class="wpav-muted">
						<?php
						echo $wpav_budget > 0
							/* translators: %s: budget */
							? esc_html( sprintf( __( 'of $%s budget', 'wpav' ), number_format_i18n( $wpav_budget, 2 ) ) )
							: esc_html__( 'no budget limit', 'wpav' );
						?>
					</span>
					<?php if ( $wpav_budget > 0 ) : ?>
						<?php $wpav_pct = min( 100, round( (float) $wpav_usage['cost'] / $wpav_budget * 100 ) ); ?>
						<span class="wpav-meter <?php echo $wpav_pct >= 90 ? 'wpav-meter-bad' : ( $wpav_pct >= 70 ? 'wpav-meter-warn' : '' ); ?>" role="progressbar" aria-valuenow="<?php echo (int) $wpav_pct; ?>" aria-valuemin="0" aria-valuemax="100"><span style="width:<?php echo (int) $wpav_pct; ?>%"></span></span>
					<?php endif; ?>
				</div>
				<dl class="wpav-facts">
					<dt><?php esc_html_e( 'Analyses', 'wpav' ); ?></dt>
					<dd><?php echo esc_html( number_format_i18n( (int) $wpav_usage['requests'] ) ); ?></dd>
					<dt><?php esc_html_e( 'Tokens read / written', 'wpav' ); ?></dt>
					<dd><?php echo esc_html( number_format_i18n( (int) $wpav_usage['input'] + (int) $wpav_usage['cache_read'] + (int) $wpav_usage['cache_write'] ) . ' / ' . number_format_i18n( (int) $wpav_usage['output'] ) ); ?></dd>
					<?php if ( $wpav_usage['refusals'] || $wpav_usage['errors'] ) : ?>
						<dt><?php esc_html_e( 'Declined / failed', 'wpav' ); ?></dt>
						<dd><?php echo esc_html( number_format_i18n( (int) $wpav_usage['refusals'] ) . ' / ' . number_format_i18n( (int) $wpav_usage['errors'] ) ); ?></dd>
					<?php endif; ?>
				</dl>
			</div>
			<?php if ( ! empty( $wpav_usage['history'] ) ) : ?>
				<table class="widefat striped wpav-mini wpav-history">
					<thead><tr><th><?php esc_html_e( 'Month', 'wpav' ); ?></th><th><?php esc_html_e( 'Estimated cost', 'wpav' ); ?></th></tr></thead>
					<tbody>
						<?php foreach ( array_reverse( $wpav_usage['history'], true ) as $wpav_month => $wpav_cost ) : ?>
							<tr><td><?php echo esc_html( $wpav_month ); ?></td><td>$<?php echo esc_html( number_format_i18n( (float) $wpav_cost, 2 ) ); ?></td></tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			<?php endif; ?>
			<p class="wpav-muted wpav-small"><?php esc_html_e( 'Estimated from token counts and list prices. The Claude Console shows the exact amount billed.', 'wpav' ); ?></p>
		</div>
	<?php endif; ?>

	<?php
	// ================================================================== Hardening status.
	if ( 'hardening' === $wpav_tab ) :
		$wpav_h = WPAV_Hardening::status();
		?>
		<div class="wpav-card wpav-intro">
			<p><?php esc_html_e( 'These settings close the doors attackers use most. They are safe for nearly every site; each one can be turned off if something you use needs it.', 'wpav' ); ?></p>
			<ul class="wpav-checks">
				<li class="<?php echo $wpav_h['uploads_php']['on'] ? 'is-ok' : 'is-warn'; ?>">
					<?php echo $wpav_h['uploads_php']['on'] ? esc_html__( 'PHP cannot run in the uploads folder.', 'wpav' ) : esc_html__( 'PHP can still run in the uploads folder.', 'wpav' ); ?>
					<?php if ( $wpav_h['uploads_php']['note'] ) : ?>
						<span class="wpav-muted"><?php echo esc_html( $wpav_h['uploads_php']['note'] ); ?></span>
					<?php endif; ?>
					<button type="button" class="button button-small wpav-tool" data-tool="uploads_test" <?php disabled( ! $wpav_edit || ! WPAV_Settings::get( 'harden_uploads_php' ) ); ?>><?php esc_html_e( 'Test now', 'wpav' ); ?></button>
					<div class="wpav-tool-result" data-for="uploads_test" aria-live="polite"></div>
				</li>
				<li class="<?php echo $wpav_h['file_editor']['on'] ? 'is-ok' : 'is-warn'; ?>">
					<?php echo $wpav_h['file_editor']['on'] ? esc_html__( 'The file editor is turned off.', 'wpav' ) : esc_html__( 'The file editor is on.', 'wpav' ); ?>
					<?php if ( $wpav_h['file_editor']['note'] ) : ?>
						<span class="wpav-muted"><?php echo esc_html( $wpav_h['file_editor']['note'] ); ?></span>
					<?php endif; ?>
				</li>
				<li class="<?php echo $wpav_h['xmlrpc']['on'] ? 'is-ok' : 'is-warn'; ?>">
					<?php echo $wpav_h['xmlrpc']['on'] ? esc_html__( 'XML-RPC attacks are blocked.', 'wpav' ) : esc_html__( 'XML-RPC is open.', 'wpav' ); ?>
					<?php if ( $wpav_h['xmlrpc']['note'] ) : ?>
						<span class="wpav-muted"><?php echo esc_html( $wpav_h['xmlrpc']['note'] ); ?></span>
					<?php endif; ?>
				</li>
			</ul>
			<p class="wpav-muted wpav-small"><?php esc_html_e( 'On nginx servers .htaccess rules have no effect: ask your host to deny PHP in wp-content/uploads (see the plugin\'s README for the rule).', 'wpav' ); ?></p>
		</div>
	<?php endif; ?>

	<?php
	// ================================================================== Login lockouts.
	if ( 'login' === $wpav_tab ) :
		$wpav_locks = WPAV_Login_Guard::active_lockouts();
		?>
		<div class="wpav-card">
			<h2><?php esc_html_e( 'Addresses locked out right now', 'wpav' ); ?></h2>
			<?php if ( ! $wpav_locks ) : ?>
				<p class="wpav-muted"><?php esc_html_e( 'None.', 'wpav' ); ?></p>
			<?php else : ?>
				<table class="widefat striped wpav-mini">
					<thead><tr><th><?php esc_html_e( 'IP address', 'wpav' ); ?></th><th><?php esc_html_e( 'Usernames tried', 'wpav' ); ?></th><th><?php esc_html_e( 'Locked until', 'wpav' ); ?></th><th></th></tr></thead>
					<tbody>
						<?php foreach ( $wpav_locks as $wpav_lock ) : ?>
							<tr>
								<td><code><?php echo esc_html( $wpav_lock['ip'] ); ?></code></td>
								<td><?php echo esc_html( implode( ', ', array_slice( $wpav_lock['usernames'], 0, 8 ) ) ); ?></td>
								<td><?php echo esc_html( WPAV_Utils::local_ts( (int) $wpav_lock['until'] ) ); ?></td>
								<td><button type="button" class="button button-small wpav-unlock-ip" data-ip="<?php echo esc_attr( $wpav_lock['ip'] ); ?>" <?php disabled( ! $wpav_edit ); ?>><?php esc_html_e( 'Unlock', 'wpav' ); ?></button></td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			<?php endif; ?>
		</div>
	<?php endif; ?>

	<div class="wpav-card">
		<table class="form-table" role="presentation">
			<?php
			foreach ( $wpav_fields[ $wpav_tab ] as $wpav_key => $wpav_field ) {
				WPAV_Admin::field( $wpav_key, $wpav_field );
			}
			?>
		</table>
	</div>

	<?php if ( 'notifications' === $wpav_tab ) : ?>
		<div class="wpav-card">
			<h2><?php esc_html_e( 'Try it', 'wpav' ); ?></h2>
			<p class="wpav-muted"><?php esc_html_e( 'Save first if you changed the addresses.', 'wpav' ); ?></p>
			<p>
				<button type="button" class="button wpav-tool" data-tool="test_email" <?php disabled( ! $wpav_edit ); ?>><?php esc_html_e( 'Send a test e-mail', 'wpav' ); ?></button>
				<button type="button" class="button wpav-tool" data-tool="send_report" <?php disabled( ! $wpav_edit ); ?>><?php esc_html_e( 'Send the health report now', 'wpav' ); ?></button>
			</p>
			<div class="wpav-tool-result" data-for="test_email send_report" aria-live="polite"></div>
			<p class="wpav-muted wpav-small"><?php esc_html_e( 'E-mails are sent with the site\'s own mail settings. If they do not arrive, check the spam folder or install an SMTP plugin; many hosts block or junk mail sent directly by PHP.', 'wpav' ); ?></p>
		</div>
	<?php endif; ?>

	<?php if ( 'advanced' === $wpav_tab ) : ?>
		<div class="wpav-card">
			<h2><?php esc_html_e( 'About this installation', 'wpav' ); ?></h2>
			<dl class="wpav-facts">
				<dt><?php esc_html_e( 'WPAV version', 'wpav' ); ?></dt>
				<dd><?php echo esc_html( WPAV_VERSION ); ?></dd>
				<dt><?php esc_html_e( 'Malware signatures', 'wpav' ); ?></dt>
				<dd><?php echo esc_html( WPAV_Signatures::version() ); ?></dd>
				<dt><?php esc_html_e( 'Quarantine folder', 'wpav' ); ?></dt>
				<dd><code><?php echo esc_html( WPAV_Utils::rel_path( WPAV_Quarantine::dir() ) ); ?></code></dd>
				<dt><?php esc_html_e( 'Background tasks', 'wpav' ); ?></dt>
				<dd><?php echo defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ? esc_html__( 'Server cron (WP-Cron disabled)', 'wpav' ) : esc_html__( 'WP-Cron (runs when the site has visitors)', 'wpav' ); ?></dd>
			</dl>
		</div>
	<?php endif; ?>

	<?php submit_button( __( 'Save changes', 'wpav' ), 'primary', 'submit', true, $wpav_edit ? array() : array( 'disabled' => 'disabled' ) ); ?>
</form>

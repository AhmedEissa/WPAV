<?php
/**
 * Accounts screen: approved administrators, locked accounts, new accounts.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

$wpav_o       = WPAV_User_Guard::overview();
$wpav_decide  = WPAV_User_Guard::current_user_can_decide();
$wpav_me      = get_current_user_id();
$wpav_actions = array(
	'delete' => __( 'Accounts nobody approved are deleted (a copy is kept in the quarantine).', 'wpav' ),
	'block'  => __( 'Accounts nobody approved are locked: no rights, signed out.', 'wpav' ),
	'notify' => __( 'Accounts nobody approved are only reported.', 'wpav' ),
);
$wpav_states  = array(
	'approved'   => array( __( 'Approved', 'wpav' ), 'ok' ),
	'review'     => array( __( 'Needs your decision', 'wpav' ), 'warn' ),
	'unapproved' => array( __( 'Not approved', 'wpav' ), 'bad' ),
);

/**
 * Account action button.
 *
 * @param int    $uid     User ID.
 * @param string $act     Action.
 * @param string $label   Label.
 * @param string $style   primary|danger|''.
 * @param string $confirm Confirmation key or ''.
 * @return string
 */
$wpav_btn = static function ( $uid, $act, $label, $style = '', $confirm = '' ) use ( $wpav_decide ) {
	return sprintf(
		'<button type="button" class="button button-small wpav-user-act%1$s" data-uid="%2$d" data-act="%3$s"%4$s%5$s>%6$s</button>',
		'primary' === $style ? ' button-primary' : ( 'danger' === $style ? ' wpav-danger' : '' ),
		(int) $uid,
		esc_attr( $act ),
		$confirm ? ' data-confirm="' . esc_attr( $confirm ) . '"' : '',
		$wpav_decide ? '' : ' disabled',
		esc_html( $label )
	);
};

/**
 * Who/when created label.
 *
 * @param array $u Account facts.
 * @return string
 */
$wpav_created = static function ( array $u ) {
	$out = $u['registered'] ? WPAV_Utils::local_time( $u['registered'] ) : '—';
	if ( ! empty( $u['origin'] ) && is_array( $u['origin'] ) ) {
		$out .= "\n" . WPAV_User_Guard::creator_label( $u['origin'] );
	}
	return $out;
};

/**
 * Last sign-in label.
 *
 * @param array $u Account facts.
 * @return string
 */
$wpav_last = static function ( array $u ) {
	if ( empty( $u['last_login']['time'] ) ) {
		return __( 'not since WPAV was installed', 'wpav' );
	}
	return WPAV_Utils::local_ts( (int) $u['last_login']['time'] ) . ( ! empty( $u['last_login']['ip'] ) ? "\nIP " . $u['last_login']['ip'] : '' );
};
?>

<?php if ( ! $wpav_decide ) : ?>
	<div class="notice notice-warning inline"><p><?php esc_html_e( 'You can look at this page, but only an approved administrator can change who is approved.', 'wpav' ); ?></p></div>
<?php endif; ?>

<?php if ( 'ok' !== $wpav_o['status'] ) : ?>
	<div class="wpav-card wpav-confirm-panel">
		<h2>
			<span class="dashicons dashicons-groups" aria-hidden="true"></span>
			<?php
			echo 'invalid' === $wpav_o['status']
				? esc_html__( 'Confirm your administrator accounts again', 'wpav' )
				: esc_html__( 'Which administrator accounts are yours?', 'wpav' );
			?>
		</h2>
		<?php if ( 'invalid' === $wpav_o['status'] ) : ?>
			<p class="wpav-bad-text"><?php esc_html_e( 'The stored list of approved administrators was changed outside WPAV, or the WordPress security keys were changed by hand. Someone with database access may have tried to add an account to it. Until you confirm the list again, WPAV only reports new administrator accounts and does not remove them.', 'wpav' ); ?></p>
		<?php else : ?>
			<p><?php esc_html_e( 'Tick the accounts that belong to you and the people you trust. Every other account with administrator-level rights, now or later, will be treated as unauthorized.', 'wpav' ); ?></p>
		<?php endif; ?>
		<p class="wpav-muted"><?php esc_html_e( 'Not sure about an account? Leave it unticked: it is not deleted now, it stays listed below as "Not approved" so you can decide later.', 'wpav' ); ?></p>
		<table class="widefat striped wpav-mini">
			<thead>
				<tr>
					<td class="check-column"></td>
					<th><?php esc_html_e( 'Account', 'wpav' ); ?></th>
					<th><?php esc_html_e( 'Role', 'wpav' ); ?></th>
					<th><?php esc_html_e( 'Created', 'wpav' ); ?></th>
					<th><?php esc_html_e( 'Last sign-in', 'wpav' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( $wpav_o['privileged'] as $wpav_u ) : ?>
					<tr>
						<th class="check-column">
							<input type="checkbox" class="wpav-confirm-user" value="<?php echo (int) $wpav_u['user_id']; ?>" <?php checked( $wpav_u['current'] ); ?> <?php disabled( $wpav_u['current'] ); ?> aria-label="<?php echo esc_attr( $wpav_u['login'] ); ?>">
						</th>
						<td>
							<strong><?php echo esc_html( $wpav_u['login'] ); ?></strong>
							<?php if ( $wpav_u['current'] ) : ?>
								<span class="wpav-pill"><?php esc_html_e( 'you', 'wpav' ); ?></span>
							<?php endif; ?>
							<br><span class="wpav-muted"><?php echo esc_html( $wpav_u['email'] ); ?></span>
						</td>
						<td><?php echo esc_html( $wpav_u['role_names'] ? implode( ', ', $wpav_u['role_names'] ) : __( 'custom rights', 'wpav' ) ); ?></td>
						<td><?php echo nl2br( esc_html( $wpav_created( $wpav_u ) ) ); ?></td>
						<td><?php echo nl2br( esc_html( $wpav_last( $wpav_u ) ) ); ?></td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
		<p>
			<button type="button" class="button button-primary wpav-users-confirm" <?php disabled( ! current_user_can( 'promote_users' ) ); ?>><?php esc_html_e( 'Confirm the ticked accounts', 'wpav' ); ?></button>
		</p>
	</div>
<?php endif; ?>

<div class="wpav-card">
	<div class="wpav-card-head">
		<h2><?php esc_html_e( 'Accounts with administrator rights', 'wpav' ); ?></h2>
		<span class="wpav-muted">
			<?php
			if ( $wpav_o['audited'] ) {
				/* translators: %s: time ago */
				printf( esc_html__( 'Last check: %s', 'wpav' ), WPAV_Admin::ago( gmdate( 'Y-m-d H:i:s', $wpav_o['audited'] ) ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			}
			?>
		</span>
	</div>
	<p>
		<?php if ( $wpav_o['enforcing'] ) : ?>
			<span class="wpav-dot wpav-dot-ok" aria-hidden="true"></span>
			<?php echo esc_html( $wpav_actions[ $wpav_o['action'] ] ); ?>
		<?php else : ?>
			<span class="wpav-dot wpav-dot-warn" aria-hidden="true"></span>
			<?php esc_html_e( 'Not enforced yet: confirm your accounts above first.', 'wpav' ); ?>
		<?php endif; ?>
		<a href="<?php echo esc_url( WPAV_Utils::admin_url( 'settings', array( 'tab' => 'scanning' ) ) . '#wpav-user-action-row' ); ?>"><?php esc_html_e( 'Change', 'wpav' ); ?></a>
	</p>
	<table class="widefat striped wpav-users">
		<thead>
			<tr>
				<th><?php esc_html_e( 'Account', 'wpav' ); ?></th>
				<th><?php esc_html_e( 'Role', 'wpav' ); ?></th>
				<th><?php esc_html_e( 'Created', 'wpav' ); ?></th>
				<th><?php esc_html_e( 'Last sign-in', 'wpav' ); ?></th>
				<th><?php esc_html_e( 'State', 'wpav' ); ?></th>
				<th><?php esc_html_e( 'Actions', 'wpav' ); ?></th>
			</tr>
		</thead>
		<tbody>
			<?php foreach ( $wpav_o['privileged'] as $wpav_u ) : ?>
				<?php $wpav_state = $wpav_states[ $wpav_u['state'] ]; ?>
				<tr class="wpav-user-<?php echo esc_attr( $wpav_u['state'] ); ?>">
					<td>
						<strong><?php echo esc_html( $wpav_u['login'] ); ?></strong>
						<?php if ( $wpav_u['current'] ) : ?>
							<span class="wpav-pill"><?php esc_html_e( 'you', 'wpav' ); ?></span>
						<?php endif; ?>
						<br><span class="wpav-muted"><?php echo esc_html( trim( $wpav_u['name'] . ' · ' . $wpav_u['email'], ' ·' ) ); ?></span>
						<?php if ( $wpav_u['apps'] ) : ?>
							<br><span class="wpav-flag">
								<?php
								/* translators: %d: count */
								echo esc_html( sprintf( _n( '%d application password', '%d application passwords', $wpav_u['apps'], 'wpav' ), $wpav_u['apps'] ) );
								?>
							</span>
						<?php endif; ?>
					</td>
					<td><?php echo esc_html( $wpav_u['role_names'] ? implode( ', ', $wpav_u['role_names'] ) : __( 'custom rights', 'wpav' ) ); ?></td>
					<td><?php echo nl2br( esc_html( $wpav_created( $wpav_u ) ) ); ?></td>
					<td><?php echo nl2br( esc_html( $wpav_last( $wpav_u ) ) ); ?></td>
					<td>
						<span class="wpav-state wpav-state-<?php echo esc_attr( $wpav_state[1] ); ?>"><?php echo esc_html( $wpav_state[0] ); ?></span>
						<?php if ( 'approved' === $wpav_u['state'] && ! empty( $wpav_u['approval']['at'] ) ) : ?>
							<br><span class="wpav-muted wpav-small"><?php echo esc_html( WPAV_Utils::local_ts( (int) $wpav_u['approval']['at'] ) ); ?></span>
						<?php endif; ?>
					</td>
					<td class="wpav-actions">
						<?php
						if ( 'approved' === $wpav_u['state'] ) {
							if ( ! $wpav_u['current'] ) {
								echo $wpav_btn( $wpav_u['user_id'], 'unapprove', __( 'Remove approval', 'wpav' ), '', 'confirm' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
							}
						} elseif ( 'ok' === $wpav_o['status'] ) {
							echo $wpav_btn( $wpav_u['user_id'], 'approve', __( 'Approve', 'wpav' ), 'primary' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
							if ( ! $wpav_u['current'] ) {
								echo $wpav_btn( $wpav_u['user_id'], 'block', __( 'Lock', 'wpav' ), '', 'user' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
								echo $wpav_btn( $wpav_u['user_id'], 'delete', __( 'Delete', 'wpav' ), 'danger', 'user' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
							}
						} else {
							echo '<span class="wpav-muted">' . esc_html__( 'Confirm the list first', 'wpav' ) . '</span>';
						}
						?>
					</td>
				</tr>
			<?php endforeach; ?>
		</tbody>
	</table>
	<?php if ( array_filter( wp_list_pluck( $wpav_o['privileged'], 'apps' ) ) ) : ?>
		<p class="wpav-muted"><?php esc_html_e( 'Application passwords let programs sign in without the normal password. Remove those you do not recognise in the user\'s profile, or all at once in WPAV → Tools.', 'wpav' ); ?></p>
	<?php endif; ?>
</div>

<?php if ( $wpav_o['locked'] ) : ?>
	<div class="wpav-card">
		<h2><?php esc_html_e( 'Locked accounts', 'wpav' ); ?></h2>
		<p class="wpav-muted"><?php esc_html_e( 'These accounts have no rights and cannot sign in. Unlocking gives back their previous rights and approves them.', 'wpav' ); ?></p>
		<table class="widefat striped wpav-users">
			<thead>
				<tr>
					<th><?php esc_html_e( 'Account', 'wpav' ); ?></th>
					<th><?php esc_html_e( 'Created', 'wpav' ); ?></th>
					<th><?php esc_html_e( 'Locked', 'wpav' ); ?></th>
					<th><?php esc_html_e( 'Actions', 'wpav' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( $wpav_o['locked'] as $wpav_u ) : ?>
					<?php $wpav_lock = is_array( $wpav_u['lock'] ) ? $wpav_u['lock'] : array(); ?>
					<tr>
						<td>
							<strong><?php echo esc_html( $wpav_u['login'] ); ?></strong>
							<br><span class="wpav-muted"><?php echo esc_html( $wpav_u['email'] ); ?></span>
						</td>
						<td><?php echo nl2br( esc_html( $wpav_created( $wpav_u ) ) ); ?></td>
						<td>
							<?php echo esc_html( ! empty( $wpav_lock['time'] ) ? WPAV_Utils::local_ts( (int) $wpav_lock['time'] ) : '—' ); ?>
							<?php if ( ! empty( $wpav_lock['reason'] ) ) : ?>
								<br><span class="wpav-muted"><?php echo esc_html( $wpav_lock['reason'] ); ?></span>
							<?php endif; ?>
						</td>
						<td class="wpav-actions">
							<?php
							echo $wpav_btn( $wpav_u['user_id'], 'unblock', __( 'Unlock', 'wpav' ), '', 'confirm' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
							echo $wpav_btn( $wpav_u['user_id'], 'delete', __( 'Delete', 'wpav' ), 'danger', 'user' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
							?>
						</td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
	</div>
<?php endif; ?>

<div class="wpav-card">
	<h2><?php esc_html_e( 'Accounts created in the last 30 days', 'wpav' ); ?></h2>
	<?php if ( ! $wpav_o['recent'] ) : ?>
		<p class="wpav-muted"><?php esc_html_e( 'No new accounts.', 'wpav' ); ?></p>
	<?php else : ?>
		<table class="widefat striped wpav-users">
			<thead>
				<tr>
					<th><?php esc_html_e( 'Account', 'wpav' ); ?></th>
					<th><?php esc_html_e( 'Role', 'wpav' ); ?></th>
					<th><?php esc_html_e( 'Created', 'wpav' ); ?></th>
					<th><?php esc_html_e( 'Last sign-in', 'wpav' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( $wpav_o['recent'] as $wpav_u ) : ?>
					<tr>
						<td>
							<a href="<?php echo esc_url( get_edit_user_link( $wpav_u['user_id'] ) ); ?>"><strong><?php echo esc_html( $wpav_u['login'] ); ?></strong></a>
							<br><span class="wpav-muted"><?php echo esc_html( $wpav_u['email'] ); ?></span>
						</td>
						<td><?php echo esc_html( $wpav_u['role_names'] ? implode( ', ', $wpav_u['role_names'] ) : __( 'no role', 'wpav' ) ); ?></td>
						<td><?php echo nl2br( esc_html( $wpav_created( $wpav_u ) ) ); ?></td>
						<td><?php echo nl2br( esc_html( $wpav_last( $wpav_u ) ) ); ?></td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
		<p class="wpav-muted"><?php esc_html_e( 'If you do not run a shop or membership site, new accounts are often spam or attackers. Turn off "Anyone can register" in Settings → General unless you need it.', 'wpav' ); ?></p>
	<?php endif; ?>
</div>

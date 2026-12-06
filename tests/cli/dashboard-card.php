<?php
/**
 * The WPAV card on the WordPress Dashboard, and the publisher's copyright
 * notice (WPAV screens, e-mails, Plugins screen).
 *
 *   WPAV_TEST_ADMIN=1 php dashboard-card.php
 */

require __DIR__ . '/bootstrap.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once ABSPATH . 'wp-admin/includes/dashboard.php';

global $wp_meta_boxes;

const WPAV_T_COPYRIGHT = '©Copyright 2026, AppOne Microservices UK Limited.';
const WPAV_T_URL       = 'https://app-one.co.uk';

/**
 * The WPAV card as registered for the current user (null when absent).
 *
 * @return array|null
 */
function wpav_t_card() {
	global $wp_meta_boxes;
	$wp_meta_boxes = array(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited
	set_current_screen( 'dashboard' );
	do_action( 'wp_dashboard_setup' );
	return isset( $wp_meta_boxes['dashboard']['normal']['high'][ WPAV_Dashboard_Widget::ID ] ) ? $wp_meta_boxes['dashboard']['normal']['high'][ WPAV_Dashboard_Widget::ID ] : null;
}

echo "== 1. The card on the WordPress Dashboard\n";
$card = wpav_t_card();
wpav_check( 'administrators get the card, at the top', is_array( $card ) );
if ( ! $card ) {
	exit( 1 );
}
wpav_check( 'title', false !== strpos( $card['title'], 'WPAV' ), $card['title'] );

$warnings = array();
set_error_handler( // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler
	static function ( $no, $msg, $file, $line ) use ( &$warnings ) {
		$warnings[] = $msg . ' (' . basename( $file ) . ':' . $line . ')';
		return true;
	}
);
ob_start();
call_user_func( $card['callback'], '', $card );
$html = ob_get_clean();
restore_error_handler();
wpav_check( 'rendered without PHP warnings', ! $warnings, implode( '; ', $warnings ) );

$health = WPAV_Health::score();
wpav_check( 'health score and label', false !== strpos( $html, '<strong>' . (int) $health['score'] . '</strong><span>' . esc_html( $health['label'] ) . '</span>' ), $health['score'] . ' ' . $health['label'] );

$open = WPAV_Findings::open_counts();
$ok   = true;
$seen = array();
foreach ( array( 'critical', 'high', 'medium', 'low' ) as $sev ) {
	$ok     = $ok && preg_match( '#wpav-dw-' . $sev . '[^"]*" href="[^"]*severity=' . $sev . '[^"]*"><strong>' . (int) $open[ $sev ] . '</strong>#', $html );
	$seen[] = $sev . ' ' . (int) $open[ $sev ];
}
wpav_check( 'open issues per severity, linked to the findings', (bool) $ok, implode( ', ', $seen ) );

$last = get_option( WPAV_Scanner::LAST );
wpav_check( 'last scan', false !== strpos( $html, is_array( $last ) ? 'Last full scan' : 'No full scan has finished yet.' ) );
wpav_check( 'link to WPAV', false !== strpos( $html, 'href="' . esc_url( WPAV_Utils::admin_url() ) . '"' ) && false !== strpos( $html, 'Open WPAV' ) );
$todo = 0;
foreach ( $health['factors'] as $f ) {
	$todo += 0 !== strpos( $f['key'], 'open_' ) ? 1 : 0;
}
wpav_check( 'at most three to-dos', substr_count( $html, 'dashicons-warning' ) === min( 3, $todo ), substr_count( $html, 'dashicons-warning' ) . ' shown of ' . $todo );

WPAV_Dashboard_Widget::assets( 'edit.php' );
$elsewhere = wp_style_is( 'wpav-dashboard-widget', 'enqueued' );
WPAV_Dashboard_Widget::assets( 'index.php' );
wpav_check( 'stylesheet on the Dashboard only', ! $elsewhere && wp_style_is( 'wpav-dashboard-widget', 'enqueued' ) && is_readable( WPAV_DIR . 'assets/css/dashboard-widget.css' ) );

wp_set_current_user( 0 );
wpav_check( 'no card for users who are not administrators', null === wpav_t_card() );
wp_set_current_user( 1 );

echo "\n== 2. Copyright notice\n";
$data = get_plugin_data( WPAV_FILE, false, false );
wpav_check( 'Plugins screen: by AppOne, linked to its website', 'AppOne Microservices UK Limited' === $data['Author'] && WPAV_T_URL === $data['AuthorURI'], $data['Author'] . ', ' . $data['AuthorURI'] );

$_GET['page'] = 'wpav-findings';
$footer       = apply_filters( 'admin_footer_text', 'WordPress footer' );
wpav_check( 'footer of the WPAV screens', false !== strpos( $footer, 'href="' . WPAV_T_URL . '"' ) && WPAV_T_COPYRIGHT === html_entity_decode( wp_strip_all_tags( $footer ), ENT_QUOTES, 'UTF-8' ), html_entity_decode( wp_strip_all_tags( $footer ), ENT_QUOTES, 'UTF-8' ) );
unset( $_GET['page'] );
wpav_check( 'other screens keep the WordPress footer', 'WordPress footer' === apply_filters( 'admin_footer_text', 'WordPress footer' ) );

$mail = WPAV_Notifier::render( array( 'title' => 'Test' ) );
wpav_check( 'e-mail footer', false !== strpos( $mail, 'href="' . WPAV_T_URL . '"' ) && false !== strpos( html_entity_decode( $mail, ENT_QUOTES, 'UTF-8' ), WPAV_T_COPYRIGHT ) );

$readme = (string) file_get_contents( WPAV_DIR . 'readme.txt' );
wpav_check( 'readme', false !== strpos( $readme, '[' . WPAV_T_COPYRIGHT . '](' . WPAV_T_URL . ')' ) );

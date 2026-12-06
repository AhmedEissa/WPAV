<?php
/**
 * WPAV card on the WordPress Dashboard: a short health report.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Dashboard widget.
 */
class WPAV_Dashboard_Widget {

	const ID = 'wpav_dashboard_widget';

	/**
	 * Adds the card, at the top, for administrators only: it shows the
	 * site's weak spots.
	 */
	public static function register() {
		if ( ! current_user_can( WPAV_Admin::CAP ) ) {
			return;
		}
		wp_add_dashboard_widget( self::ID, __( 'WPAV – Website health', 'wpav' ), array( __CLASS__, 'render' ), null, null, 'normal', 'high' );
	}

	/**
	 * Its stylesheet, on the Dashboard only.
	 *
	 * @param string $hook Admin page.
	 */
	public static function assets( $hook ) {
		if ( 'index.php' === $hook && current_user_can( WPAV_Admin::CAP ) ) {
			wp_enqueue_style( 'wpav-dashboard-widget', WPAV_URL . 'assets/css/dashboard-widget.css', array(), WPAV_VERSION );
		}
	}

	/**
	 * The report: score, open issues, last scan and what to do next.
	 */
	public static function render() {
		$health   = WPAV_Health::score();
		$open     = WPAV_Findings::open_counts();
		$last     = get_option( WPAV_Scanner::LAST );
		$progress = WPAV_Scanner::progress();
		$statuses = WPAV_Findings::status_counts();
		$fixed    = 0;
		foreach ( array( 'quarantined', 'restored', 'cleaned', 'deleted' ) as $status ) {
			$fixed += isset( $statuses[ $status ] ) ? (int) $statuses[ $status ] : 0;
		}
		// What else lowers the score (open issues have their own tiles).
		$todo = array();
		foreach ( $health['factors'] as $factor ) {
			if ( 0 !== strpos( $factor['key'], 'open_' ) ) {
				$todo[] = $factor;
			}
		}

		echo '<div class="wpav-dw">';

		echo '<div class="wpav-dw-head">';
		echo '<a class="wpav-dw-score wpav-dw-grade-' . esc_attr( $health['grade'] ) . '" href="' . esc_url( WPAV_Utils::admin_url() ) . '" title="' . esc_attr__( 'Health score', 'wpav' ) . '"><strong>' . (int) $health['score'] . '</strong><span>' . esc_html( $health['label'] ) . '</span></a>';
		echo '<p class="wpav-dw-scan">';
		if ( ! empty( $progress['running'] ) ) {
			/* translators: 1: scan phase, 2: percent done */
			echo esc_html( sprintf( __( 'A full scan is running: %1$s (%2$d%%).', 'wpav' ), $progress['label'], (int) $progress['percent'] ) );
		} elseif ( is_array( $last ) ) {
			/* translators: 1: time ago, 2: files, 3: duration */
			echo esc_html( sprintf( __( 'Last full scan %1$s ago: %2$s files checked in %3$s.', 'wpav' ), human_time_diff( (int) $last['finished'], time() ), number_format_i18n( (int) $last['counts']['files'] ), human_time_diff( 0, max( 1, (int) $last['duration'] ) ) ) );
		} else {
			esc_html_e( 'No full scan has finished yet.', 'wpav' );
		}
		echo '</p></div>';

		echo '<h3>' . esc_html__( 'Open issues', 'wpav' ) . '</h3><div class="wpav-dw-tiles">';
		foreach ( array( 'critical', 'high', 'medium', 'low' ) as $sev ) {
			$n = (int) $open[ $sev ];
			echo '<a class="wpav-dw-tile wpav-dw-' . esc_attr( $sev ) . ( $n ? '' : ' wpav-dw-zero' ) . '" href="' . esc_url( WPAV_Utils::admin_url( 'findings', array( 'severity' => $sev ) ) ) . '"><strong>' . esc_html( number_format_i18n( $n ) ) . '</strong><span>' . esc_html( WPAV_Notifier::severity_label( $sev ) ) . '</span></a>';
		}
		echo '</div>';

		if ( $todo ) {
			echo '<h3>' . esc_html__( 'What to do', 'wpav' ) . '</h3><ul class="wpav-dw-todo">';
			foreach ( array_slice( $todo, 0, 3 ) as $factor ) {
				$label = esc_html( $factor['label'] );
				echo '<li title="' . esc_attr( $factor['advice'] ) . '"><span class="dashicons dashicons-warning" aria-hidden="true"></span>' . ( $factor['link'] ? '<a href="' . esc_url( $factor['link'] ) . '">' . $label . '</a>' : $label ) . '</li>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $label is escaped above.
			}
			echo '</ul>';
		}

		echo '<div class="wpav-dw-foot"><p>';
		/* translators: %s: count */
		printf( esc_html__( 'Threats dealt with so far: %s', 'wpav' ), '<strong>' . esc_html( number_format_i18n( $fixed ) ) . '</strong>' );
		echo ' · <a href="' . esc_url( WPAV_Utils::admin_url( 'findings' ) ) . '">' . esc_html__( 'All findings', 'wpav' ) . '</a></p>';
		echo '<a class="button button-primary" href="' . esc_url( WPAV_Utils::admin_url() ) . '">' . esc_html__( 'Open WPAV', 'wpav' ) . '</a>';
		echo '</div>';

		echo '</div>';
	}
}

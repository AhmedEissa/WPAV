<?php
/**
 * Plugin bootstrap: wires every module into WordPress.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Main plugin class (singleton).
 */
final class WPAV_Plugin {

	/**
	 * Instance.
	 *
	 * @var WPAV_Plugin|null
	 */
	private static $instance = null;

	/**
	 * Returns the single instance.
	 *
	 * @return WPAV_Plugin
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Registers all hooks. Guards that must see every request (login, user
	 * creation, option changes, hardening) are registered immediately.
	 */
	private function __construct() {
		add_action( 'plugins_loaded', array( 'WPAV_Install', 'maybe_upgrade' ), 5 );
		add_action( 'init', array( $this, 'load_textdomain' ) );

		WPAV_Hardening::init();
		WPAV_Login_Guard::init();
		WPAV_User_Guard::init();
		WPAV_Option_Guard::init();
		WPAV_Cron::init();
		WPAV_Ajax::init();

		if ( is_admin() ) {
			WPAV_Admin::init();
		}
	}

	/**
	 * Loads translations.
	 */
	public function load_textdomain() {
		load_plugin_textdomain( 'wpav', false, dirname( WPAV_BASENAME ) . '/languages' );
	}
}

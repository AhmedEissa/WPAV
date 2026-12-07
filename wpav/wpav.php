<?php
/**
 * Plugin Name:       AppOne Antivirus with AI Support for WordPress
 * Description:       AI-powered antivirus for WordPress. Verifies core, plugin and theme files against the official originals, analyses suspicious PHP code with Claude (Anthropic API), quarantines malware, blocks unauthorized administrator accounts, hardens the site and emails health reports.
 * Version:           1.0.1
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            AppOne Microservices UK Limited
 * Author URI:        https://app-one.co.uk
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       wpav
 * Domain Path:       /languages
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

if ( defined( 'WPAV_VERSION' ) ) {
	return; // Another copy of the plugin is already loaded.
}

define( 'WPAV_VERSION', '1.0.1' );
define( 'WPAV_DB_VERSION', 1 );
define( 'WPAV_FILE', __FILE__ );
define( 'WPAV_DIR', plugin_dir_path( __FILE__ ) );
define( 'WPAV_URL', plugin_dir_url( __FILE__ ) );
define( 'WPAV_BASENAME', plugin_basename( __FILE__ ) );

/*
 * Class autoloader: WPAV_Foo_Bar => includes/class-wpav-foo-bar.php (or admin/).
 * Only the classes a request actually uses are loaded, so the scanner and the
 * AI client never load on ordinary front-end page views.
 */
spl_autoload_register(
	static function ( $class ) {
		if ( 0 !== strpos( $class, 'WPAV_' ) ) {
			return;
		}
		$file = 'class-' . strtolower( str_replace( '_', '-', $class ) ) . '.php';
		foreach ( array( 'includes/', 'admin/' ) as $dir ) {
			$path = WPAV_DIR . $dir . $file;
			if ( is_readable( $path ) ) {
				require_once $path;
				return;
			}
		}
	}
);

register_activation_hook( __FILE__, array( 'WPAV_Install', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'WPAV_Install', 'deactivate' ) );

WPAV_Plugin::instance();

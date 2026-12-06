<?php
/**
 * Official checksums and verified originals from WordPress.org.
 *
 * Core:    api.wordpress.org/core/checksums (MD5 per file, per version+locale).
 * Plugins: downloads.wordpress.org/plugin-checksums (MD5 + SHA-256 per file).
 * Themes:  no checksum API exists, so the official theme ZIP is downloaded once
 *          per version and hashed locally.
 *
 * Originals used for "restore" are always verified against these hashes before
 * they are written to disk.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Integrity.
 */
class WPAV_Integrity {

	/**
	 * Core checksum entries under wp-content that are kept (they never change).
	 */
	const CORE_CONTENT_KEEP = array( 'wp-content/index.php', 'wp-content/plugins/index.php', 'wp-content/themes/index.php' );

	/**
	 * Locale of the installed WordPress package.
	 *
	 * @return string
	 */
	public static function locale() {
		global $wp_local_package;
		return ! empty( $wp_local_package ) ? (string) $wp_local_package : 'en_US';
	}

	/**
	 * Core checksums (path => md5) for the installed version, or false.
	 *
	 * @param bool $fetch Whether a network request is allowed.
	 * @return array|false
	 */
	public static function core_checksums( $fetch = true ) {
		$version = get_bloginfo( 'version' );
		$locale  = self::locale();
		$key     = 'core_' . md5( $version . '|' . $locale );
		$cached  = WPAV_Cache::get( $key );
		if ( is_array( $cached ) ) {
			return ! empty( $cached['files'] ) ? $cached['files'] : false;
		}
		if ( ! $fetch ) {
			return false;
		}
		$files = self::fetch_core_checksums( $version, $locale );
		if ( null === $files && 'en_US' !== $locale ) {
			$files = self::fetch_core_checksums( $version, 'en_US' );
		}
		if ( ! is_array( $files ) || ! $files ) {
			WPAV_Cache::set( $key, array( 'files' => array() ), HOUR_IN_SECONDS );
			return false;
		}
		WPAV_Cache::set( $key, array( 'files' => $files ), 14 * DAY_IN_SECONDS );
		return $files;
	}

	/**
	 * Downloads core checksums.
	 *
	 * @param string $version Version.
	 * @param string $locale  Locale.
	 * @return array|null
	 */
	private static function fetch_core_checksums( $version, $locale ) {
		$url  = add_query_arg(
			array(
				'version' => $version,
				'locale'  => $locale,
			),
			'https://api.wordpress.org/core/checksums/1.0/'
		);
		$resp = wp_remote_get( $url, array( 'timeout' => 30 ) );
		if ( is_wp_error( $resp ) || 200 !== (int) wp_remote_retrieve_response_code( $resp ) ) {
			return null;
		}
		$body = json_decode( wp_remote_retrieve_body( $resp ), true );
		if ( empty( $body['checksums'] ) || ! is_array( $body['checksums'] ) ) {
			return null;
		}
		$sums = $body['checksums'];
		if ( isset( $sums[ $version ] ) && is_array( $sums[ $version ] ) ) {
			$sums = $sums[ $version ];
		}
		$out = array();
		foreach ( $sums as $file => $md5 ) {
			// Bundled plugins/themes update on their own; they are verified with their own checksums.
			if ( 0 === strpos( $file, 'wp-content/' ) && ! in_array( $file, self::CORE_CONTENT_KEEP, true ) ) {
				continue;
			}
			$out[ $file ] = $md5;
		}
		return $out;
	}

	/**
	 * Plugin checksums from WordPress.org.
	 *
	 * @param string $slug    Plugin slug.
	 * @param string $version Version.
	 * @return array|false|null { files: path => {md5, sha256}, source } ; false = not on WordPress.org ; null = network error.
	 */
	public static function plugin_checksums( $slug, $version ) {
		$key    = 'plg_' . md5( $slug . '|' . $version );
		$cached = WPAV_Cache::get( $key );
		if ( is_array( $cached ) ) {
			return ! empty( $cached['files'] ) ? $cached : false;
		}
		if ( '' === (string) $version ) {
			return false;
		}
		$url  = sprintf( 'https://downloads.wordpress.org/plugin-checksums/%s/%s.json', rawurlencode( $slug ), rawurlencode( $version ) );
		$resp = wp_remote_get( $url, array( 'timeout' => 30 ) );
		if ( is_wp_error( $resp ) ) {
			return null;
		}
		$code = (int) wp_remote_retrieve_response_code( $resp );
		if ( 200 !== $code ) {
			if ( $code >= 500 ) {
				return null;
			}
			WPAV_Cache::set( $key, array( 'files' => array() ), 3 * DAY_IN_SECONDS );
			return false;
		}
		$body = json_decode( wp_remote_retrieve_body( $resp ), true );
		if ( empty( $body['files'] ) || ! is_array( $body['files'] ) ) {
			WPAV_Cache::set( $key, array( 'files' => array() ), DAY_IN_SECONDS );
			return false;
		}
		$files = array();
		foreach ( $body['files'] as $file => $hashes ) {
			$files[ $file ] = array(
				'md5'    => isset( $hashes['md5'] ) ? $hashes['md5'] : '',
				'sha256' => isset( $hashes['sha256'] ) ? $hashes['sha256'] : '',
			);
		}
		$data = array(
			'files'  => $files,
			'source' => isset( $body['source'] ) ? (string) $body['source'] : '',
		);
		WPAV_Cache::set( $key, $data, 30 * DAY_IN_SECONDS );
		return $data;
	}

	/**
	 * Theme checksums, computed from the official theme ZIP.
	 *
	 * @param string $slug    Theme slug (stylesheet).
	 * @param string $version Version.
	 * @return array|false|null Same shape as plugin_checksums().
	 */
	public static function theme_checksums( $slug, $version ) {
		$key    = 'thm_' . md5( $slug . '|' . $version );
		$cached = WPAV_Cache::get( $key );
		if ( is_array( $cached ) ) {
			return ! empty( $cached['files'] ) ? $cached : false;
		}
		if ( '' === (string) $version ) {
			return false;
		}
		$zip = self::download_theme_zip( $slug, $version );
		if ( is_wp_error( $zip ) ) {
			if ( 'wpav_not_found' === $zip->get_error_code() ) {
				WPAV_Cache::set( $key, array( 'files' => array() ), 3 * DAY_IN_SECONDS );
				return false;
			}
			return null;
		}
		$files = self::zip_hashes( $zip, $slug . '/' );
		wp_delete_file( $zip );
		if ( ! $files ) {
			WPAV_Cache::set( $key, array( 'files' => array() ), DAY_IN_SECONDS );
			return false;
		}
		$data = array(
			'files'  => $files,
			'source' => '',
		);
		WPAV_Cache::set( $key, $data, 30 * DAY_IN_SECONDS );
		return $data;
	}

	/**
	 * Downloads a theme ZIP from WordPress.org to a temp file.
	 *
	 * @param string $slug    Slug.
	 * @param string $version Version.
	 * @return string|WP_Error Temp file path.
	 */
	private static function download_theme_zip( $slug, $version ) {
		if ( ! function_exists( 'download_url' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		$url = sprintf( 'https://downloads.wordpress.org/theme/%s.%s.zip', rawurlencode( $slug ), rawurlencode( $version ) );
		$tmp = download_url( $url, 120 );
		if ( is_wp_error( $tmp ) ) {
			$code = $tmp->get_error_code();
			$data = $tmp->get_error_data();
			if ( 'http_404' === $code || ( is_array( $data ) && isset( $data['code'] ) && 404 === (int) $data['code'] ) ) {
				return new WP_Error( 'wpav_not_found', 'not found' );
			}
			return $tmp;
		}
		return $tmp;
	}

	/**
	 * Hashes every file in a ZIP below a prefix.
	 *
	 * @param string $zipfile ZIP path.
	 * @param string $prefix  Folder prefix inside the ZIP.
	 * @return array path => {md5, sha256}
	 */
	private static function zip_hashes( $zipfile, $prefix ) {
		$out = array();
		foreach ( self::zip_iterate( $zipfile ) as $name => $content ) {
			if ( 0 !== strpos( $name, $prefix ) ) {
				continue;
			}
			$out[ substr( $name, strlen( $prefix ) ) ] = array(
				'md5'    => md5( $content ),
				'sha256' => hash( 'sha256', $content ),
			);
		}
		return $out;
	}

	/**
	 * Iterates the files of a ZIP (ZipArchive, or WordPress' bundled PclZip).
	 *
	 * @param string $zipfile ZIP path.
	 * @return Generator name => content
	 */
	private static function zip_iterate( $zipfile ) {
		if ( class_exists( 'ZipArchive' ) ) {
			$zip = new ZipArchive();
			if ( true === $zip->open( $zipfile ) ) {
				for ( $i = 0; $i < $zip->numFiles; $i++ ) {
					$name = $zip->getNameIndex( $i );
					if ( false === $name || '/' === substr( $name, -1 ) ) {
						continue;
					}
					$content = $zip->getFromIndex( $i );
					if ( false !== $content ) {
						yield $name => $content;
					}
				}
				$zip->close();
				return;
			}
		}
		require_once ABSPATH . 'wp-admin/includes/class-pclzip.php';
		$archive = new PclZip( $zipfile );
		$list    = $archive->extract( PCLZIP_OPT_EXTRACT_AS_STRING );
		if ( is_array( $list ) ) {
			foreach ( $list as $entry ) {
				if ( ! empty( $entry['folder'] ) || ! isset( $entry['content'] ) ) {
					continue;
				}
				yield $entry['filename'] => $entry['content'];
			}
		}
	}

	/**
	 * The verified official content of a file.
	 *
	 * @param string       $area      core|plugin|theme.
	 * @param string       $component Plugin/theme slug ('' for core).
	 * @param string       $version   Version.
	 * @param string       $sub       Path inside the component (core: relative to root).
	 * @param array|string $expected  Expected hashes.
	 * @return string|WP_Error
	 */
	public static function original_content( $area, $component, $version, $sub, $expected ) {
		$cache_key = 'orig_' . md5( $area . '|' . $component . '|' . $version . '|' . $sub );
		$cached    = WPAV_Cache::get( $cache_key );
		if ( is_array( $cached ) && isset( $cached['b64'] ) ) {
			$content = base64_decode( $cached['b64'] );
			if ( self::hash_matches( $content, $expected ) ) {
				return $content;
			}
		}

		$urls = array();
		if ( 'core' === $area ) {
			$urls[] = 'https://core.svn.wordpress.org/tags/' . rawurlencode( $version ) . '/' . self::encode_path( $sub );
		} elseif ( 'plugin' === $area ) {
			$data = self::plugin_checksums( $component, $version );
			if ( is_array( $data ) && ! empty( $data['source'] ) ) {
				$urls[] = trailingslashit( $data['source'] ) . self::encode_path( $sub );
			}
			$urls[] = 'https://plugins.svn.wordpress.org/' . rawurlencode( $component ) . '/tags/' . rawurlencode( $version ) . '/' . self::encode_path( $sub );
			$urls[] = 'https://plugins.svn.wordpress.org/' . rawurlencode( $component ) . '/trunk/' . self::encode_path( $sub );
		} elseif ( 'theme' === $area ) {
			$content = self::original_from_theme_zip( $component, $version, $sub, $expected );
			if ( ! is_wp_error( $content ) ) {
				WPAV_Cache::set( $cache_key, array( 'b64' => base64_encode( $content ) ), DAY_IN_SECONDS );
			}
			return $content;
		}

		foreach ( array_unique( $urls ) as $url ) {
			$resp = wp_remote_get( $url, array( 'timeout' => 30 ) );
			if ( is_wp_error( $resp ) || 200 !== (int) wp_remote_retrieve_response_code( $resp ) ) {
				continue;
			}
			$body = wp_remote_retrieve_body( $resp );
			if ( self::hash_matches( $body, $expected ) ) {
				WPAV_Cache::set( $cache_key, array( 'b64' => base64_encode( $body ) ), DAY_IN_SECONDS );
				return $body;
			}
		}
		return new WP_Error( 'wpav_no_original', __( 'The official original of this file could not be downloaded and verified.', 'wpav' ) );
	}

	/**
	 * Original content for a finding (uses the context stored in its details).
	 *
	 * @param array $finding Finding row.
	 * @return string|WP_Error
	 */
	public static function original_for_finding( array $finding ) {
		$d = WPAV_Utils::unjson( $finding['details'] );
		if ( empty( $d['area'] ) || empty( $d['expected'] ) || ! in_array( $d['area'], array( 'core', 'plugin', 'theme' ), true ) ) {
			return new WP_Error( 'wpav_no_original', __( 'No official original is known for this file.', 'wpav' ) );
		}
		$sub = 'core' === $d['area'] ? $finding['path'] : ( isset( $d['sub'] ) ? $d['sub'] : '' );
		return self::original_content( $d['area'], isset( $d['component'] ) ? $d['component'] : '', isset( $d['version'] ) ? $d['version'] : '', $sub, $d['expected'] );
	}

	/**
	 * A single file from the official theme ZIP.
	 *
	 * @param string       $slug     Slug.
	 * @param string       $version  Version.
	 * @param string       $sub      Path inside the theme.
	 * @param array|string $expected Expected hashes.
	 * @return string|WP_Error
	 */
	private static function original_from_theme_zip( $slug, $version, $sub, $expected ) {
		$zip = self::download_theme_zip( $slug, $version );
		if ( is_wp_error( $zip ) ) {
			return $zip;
		}
		$want  = $slug . '/' . $sub;
		$found = null;
		foreach ( self::zip_iterate( $zip ) as $name => $content ) {
			if ( $name === $want ) {
				$found = $content;
				break;
			}
		}
		wp_delete_file( $zip );
		if ( null !== $found && self::hash_matches( $found, $expected ) ) {
			return $found;
		}
		return new WP_Error( 'wpav_no_original', __( 'The official original of this theme file could not be verified.', 'wpav' ) );
	}

	/**
	 * Whether content matches the expected hashes (sha256 preferred, else md5).
	 *
	 * @param string       $content  Content.
	 * @param array|string $expected { md5, sha256 } or md5 string.
	 * @return bool
	 */
	public static function hash_matches( $content, $expected ) {
		if ( is_string( $expected ) ) {
			$expected = array( 'md5' => $expected );
		}
		if ( ! empty( $expected['sha256'] ) ) {
			return self::in_hashes( hash( 'sha256', $content ), $expected['sha256'] );
		}
		if ( ! empty( $expected['md5'] ) ) {
			return self::in_hashes( md5( $content ), $expected['md5'] );
		}
		return false;
	}

	/**
	 * Whether a file on disk matches the expected hashes.
	 *
	 * @param string       $abs      Absolute path.
	 * @param array|string $expected Expected hashes.
	 * @return bool
	 */
	public static function file_matches( $abs, $expected ) {
		if ( is_string( $expected ) ) {
			$expected = array( 'md5' => $expected );
		}
		if ( ! empty( $expected['sha256'] ) ) {
			$hash = hash_file( 'sha256', $abs );
			return false !== $hash && self::in_hashes( $hash, $expected['sha256'] );
		}
		if ( ! empty( $expected['md5'] ) ) {
			$hash = md5_file( $abs );
			return false !== $hash && self::in_hashes( $hash, $expected['md5'] );
		}
		return false;
	}

	/**
	 * Compares a hash with one or several allowed hashes.
	 *
	 * @param string       $hash    Hash.
	 * @param array|string $allowed Allowed.
	 * @return bool
	 */
	public static function in_hashes( $hash, $allowed ) {
		foreach ( (array) $allowed as $candidate ) {
			if ( is_string( $candidate ) && hash_equals( strtolower( $candidate ), strtolower( $hash ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * URL-encodes each segment of a relative path.
	 *
	 * @param string $path Path.
	 * @return string
	 */
	private static function encode_path( $path ) {
		return implode( '/', array_map( 'rawurlencode', explode( '/', ltrim( $path, '/' ) ) ) );
	}

	/**
	 * WordPress.org status of a plugin (closed / last update), cached for a day.
	 *
	 * @param string $slug Slug.
	 * @return array|null { closed: bool, reason, last_updated, name } or null if unknown.
	 */
	public static function plugin_directory_status( $slug ) {
		$key    = 'pinfo_' . md5( $slug );
		$cached = WPAV_Cache::get( $key );
		if ( is_array( $cached ) ) {
			return $cached ? $cached : null;
		}
		$url  = add_query_arg(
			array(
				'action'                   => 'plugin_information',
				'request[slug]'            => $slug,
				'request[fields][closed]'  => 1,
				'request[fields][sections]' => 0,
			),
			'https://api.wordpress.org/plugins/info/1.2/'
		);
		$resp = wp_remote_get( $url, array( 'timeout' => 15 ) );
		if ( is_wp_error( $resp ) ) {
			return null;
		}
		$code = (int) wp_remote_retrieve_response_code( $resp );
		$body = json_decode( wp_remote_retrieve_body( $resp ), true );
		$out  = array();
		if ( is_array( $body ) ) {
			if ( ! empty( $body['error'] ) && 'closed' === $body['error'] ) {
				$out = array(
					'closed'       => true,
					'reason'       => isset( $body['reason_text'] ) ? $body['reason_text'] : ( isset( $body['reason'] ) ? $body['reason'] : '' ),
					'closed_date'  => isset( $body['closed_date'] ) ? $body['closed_date'] : '',
					'last_updated' => '',
				);
			} elseif ( 200 === $code && ! empty( $body['slug'] ) ) {
				$out = array(
					'closed'       => false,
					'reason'       => '',
					'last_updated' => isset( $body['last_updated'] ) ? $body['last_updated'] : '',
				);
			}
		}
		WPAV_Cache::set( $key, $out, DAY_IN_SECONDS );
		return $out ? $out : null;
	}
}

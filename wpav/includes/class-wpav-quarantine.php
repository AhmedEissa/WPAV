<?php
/**
 * Encrypted quarantine.
 *
 * Quarantined files are compressed and encrypted (AES-256 + HMAC) into a
 * protected folder, so they can never run, be downloaded or trigger the
 * hosting company's malware scanner, yet can be restored with one click.
 * Deleted user accounts and replaced files are kept the same way.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Quarantine.
 */
class WPAV_Quarantine {

	/**
	 * Table name.
	 *
	 * @return string
	 */
	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'wpav_quarantine';
	}

	/**
	 * Quarantine folder (normalised, no trailing slash). The name is random per site.
	 *
	 * @return string
	 */
	public static function dir() {
		$name = (string) get_option( 'wpav_qdir', '' );
		if ( ! preg_match( '/^wpav-quarantine-[a-z0-9]{12}$/', $name ) ) {
			$name = 'wpav-quarantine-' . strtolower( wp_generate_password( 12, false, false ) );
			update_option( 'wpav_qdir', $name, false );
		}
		$uploads = wp_upload_dir( null, false );
		return untrailingslashit( wp_normalize_path( $uploads['basedir'] ) ) . '/' . $name;
	}

	/**
	 * Creates the folder with deny-all protection files.
	 *
	 * @return bool
	 */
	public static function ensure_dir() {
		$dir = self::dir();
		if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
			return false;
		}
		$files = array(
			'.htaccess'  => "# WPAV quarantine: never serve these files.\n<IfModule mod_authz_core.c>\n  Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n  Order allow,deny\n  Deny from all\n</IfModule>\nOptions -Indexes\n",
			'index.php'  => "<?php\n// Silence is golden.\n",
			'web.config' => "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration><system.webServer><authorization><deny users=\"*\" /></authorization></system.webServer></configuration>\n",
		);
		foreach ( $files as $name => $content ) {
			if ( ! file_exists( $dir . '/' . $name ) ) {
				@file_put_contents( $dir . '/' . $name, $content ); // phpcs:ignore
			}
		}
		return is_writable( $dir );
	}

	/**
	 * Encryption key of the quarantine (random, per site).
	 *
	 * @return string Binary key.
	 */
	private static function key() {
		$raw = base64_decode( (string) get_option( 'wpav_qkey', '' ), true );
		if ( ! $raw || strlen( $raw ) < 32 ) {
			$raw = random_bytes( 32 );
			update_option( 'wpav_qkey', base64_encode( $raw ), false );
		}
		return $raw;
	}

	/**
	 * Encrypts bytes for storage.
	 *
	 * @param string $bytes Bytes.
	 * @return string
	 */
	private static function seal( $bytes ) {
		$packed = function_exists( 'gzdeflate' ) ? 'z' . gzdeflate( $bytes, 6 ) : 'r' . $bytes;
		return WPAV_Utils::encrypt( $packed, self::key() );
	}

	/**
	 * Decrypts stored bytes.
	 *
	 * @param string $sealed Stored value.
	 * @return string|false
	 */
	private static function unseal( $sealed ) {
		$packed = WPAV_Utils::decrypt( $sealed, self::key() );
		if ( '' === $packed ) {
			return false;
		}
		if ( 'z' === $packed[0] ) {
			$out = @gzinflate( substr( $packed, 1 ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			return false === $out ? false : $out;
		}
		return substr( $packed, 1 );
	}

	/**
	 * Moves (or copies) a file into quarantine.
	 *
	 * @param string $abs  Absolute path.
	 * @param array  $args { finding_id, reason, mode: move|backup }.
	 * @return int|WP_Error Quarantine ID.
	 */
	public static function quarantine_file( $abs, array $args = array() ) {
		global $wpdb;
		$args = wp_parse_args(
			$args,
			array(
				'finding_id' => 0,
				'reason'     => '',
				'mode'       => 'move',
			)
		);
		$abs  = wp_normalize_path( $abs );
		if ( ! is_file( $abs ) ) {
			return new WP_Error( 'wpav_q_missing', __( 'The file does not exist.', 'wpav' ) );
		}
		if ( ! WPAV_Utils::is_within_roots( $abs ) && ! self::is_wp_config_path( $abs ) ) {
			return new WP_Error( 'wpav_q_outside', __( 'The file is outside the WordPress folders.', 'wpav' ) );
		}
		if ( 'move' === $args['mode'] && WPAV_Utils::is_protected_path( WPAV_Utils::rel_path( $abs ) ) ) {
			return new WP_Error( 'wpav_q_protected', __( 'This file is essential for WordPress and cannot be removed. Restore the official version or clean it instead.', 'wpav' ) );
		}
		if ( ! self::ensure_dir() ) {
			return new WP_Error( 'wpav_q_dir', __( 'The quarantine folder could not be created. Check that wp-content/uploads is writable.', 'wpav' ) );
		}
		$content = @file_get_contents( $abs ); // phpcs:ignore
		if ( false === $content ) {
			return new WP_Error( 'wpav_q_read', __( 'The file could not be read.', 'wpav' ) );
		}
		$perms  = substr( sprintf( '%o', (int) @fileperms( $abs ) ), -4 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$now    = current_time( 'mysql', true );
		$stored = strtolower( wp_generate_password( 20, false, false ) ) . '.wpq';
		$ok     = @file_put_contents( self::dir() . '/' . $stored, self::seal( $content ) ); // phpcs:ignore
		if ( ! $ok ) {
			return new WP_Error( 'wpav_q_write', __( 'The file could not be written to the quarantine folder.', 'wpav' ) );
		}
		$wpdb->insert(
			self::table(),
			array(
				'kind'          => 'file',
				'original_path' => WPAV_Utils::rel_path( $abs ),
				'stored_file'   => $stored,
				'sha256'        => hash( 'sha256', $content ),
				'size'          => strlen( $content ),
				'perms'         => $perms,
				'finding_id'    => (int) $args['finding_id'],
				'reason'        => (string) $args['reason'],
				'status'        => 'move' === $args['mode'] ? 'quarantined' : 'backup',
				'created_by'    => get_current_user_id(),
				'created_at'    => $now,
				'updated_at'    => $now,
			)
		);
		$id = (int) $wpdb->insert_id;
		if ( ! $id ) {
			@unlink( self::dir() . '/' . $stored ); // phpcs:ignore
			return new WP_Error( 'wpav_q_db', __( 'The quarantine record could not be saved.', 'wpav' ) );
		}
		if ( 'move' === $args['mode'] ) {
			if ( ! self::remove_file( $abs ) ) {
				$wpdb->update( self::table(), array( 'status' => 'failed' ), array( 'id' => $id ) );
				return new WP_Error( 'wpav_q_delete', __( 'A copy was saved, but the original file could not be removed (file permissions). Ask your host to delete it.', 'wpav' ) );
			}
			WPAV_Scanner::fim_refresh( $abs );
		}
		return $id;
	}

	/**
	 * Deletes a file; if that is impossible, neutralises its content.
	 *
	 * @param string $abs Path.
	 * @return bool
	 */
	private static function remove_file( $abs ) {
		if ( ! is_writable( $abs ) ) {
			@chmod( $abs, 0644 ); // phpcs:ignore
		}
		@unlink( $abs ); // phpcs:ignore
		clearstatcache( true, $abs );
		if ( ! file_exists( $abs ) ) {
			return true;
		}
		// Could not delete (directory not writable): empty the file instead.
		$stub = WPAV_Scanner::is_php_ext( strtolower( pathinfo( $abs, PATHINFO_EXTENSION ) ) ) ? "<?php\n// Removed by WPAV (quarantined).\n" : '';
		return false !== @file_put_contents( $abs, $stub ); // phpcs:ignore
	}

	/**
	 * Whether a path is the wp-config.php one folder above WordPress.
	 *
	 * @param string $abs Path.
	 * @return bool
	 */
	private static function is_wp_config_path( $abs ) {
		return wp_normalize_path( dirname( ABSPATH ) ) . '/wp-config.php' === wp_normalize_path( $abs );
	}

	/**
	 * Stores a non-file record (deleted user, option value, config backup).
	 *
	 * @param string $kind       user|option|config.
	 * @param string $label      Original path or name.
	 * @param mixed  $data       Data (JSON-serialisable).
	 * @param int    $finding_id Finding.
	 * @param string $reason     Reason.
	 * @return int ID.
	 */
	public static function store_record( $kind, $label, $data, $finding_id = 0, $reason = '' ) {
		global $wpdb;
		$now = current_time( 'mysql', true );
		$wpdb->insert(
			self::table(),
			array(
				'kind'          => substr( sanitize_key( $kind ), 0, 10 ),
				'original_path' => (string) $label,
				'stored_file'   => '',
				'finding_id'    => (int) $finding_id,
				'reason'        => (string) $reason,
				'data'          => self::seal( WPAV_Utils::json( $data ) ),
				'status'        => 'quarantined',
				'created_by'    => get_current_user_id(),
				'created_at'    => $now,
				'updated_at'    => $now,
			)
		);
		return (int) $wpdb->insert_id;
	}

	/**
	 * Decrypted data of a record.
	 *
	 * @param array $row Row.
	 * @return array
	 */
	public static function record_data( array $row ) {
		if ( empty( $row['data'] ) ) {
			return array();
		}
		$json = self::unseal( $row['data'] );
		return false === $json ? array() : WPAV_Utils::unjson( $json );
	}

	/**
	 * One row.
	 *
	 * @param int $id ID.
	 * @return array|null
	 */
	public static function get( $id ) {
		global $wpdb;
		$table = self::table();
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", $id ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		return $row ? $row : null;
	}

	/**
	 * Decrypted content of a quarantined file.
	 *
	 * @param int $id ID.
	 * @return string|WP_Error
	 */
	public static function content( $id ) {
		$row = self::get( $id );
		if ( ! $row || 'file' !== $row['kind'] || ! $row['stored_file'] ) {
			return new WP_Error( 'wpav_q_missing', __( 'Quarantine entry not found.', 'wpav' ) );
		}
		$path = self::dir() . '/' . basename( $row['stored_file'] );
		if ( ! is_file( $path ) ) {
			return new WP_Error( 'wpav_q_missing', __( 'The quarantined copy no longer exists (it was purged).', 'wpav' ) );
		}
		$content = self::unseal( (string) file_get_contents( $path ) ); // phpcs:ignore
		if ( false === $content ) {
			return new WP_Error( 'wpav_q_decrypt', __( 'The quarantined copy could not be decrypted.', 'wpav' ) );
		}
		return $content;
	}

	/**
	 * Restores a quarantined or backed-up file to its original location.
	 *
	 * @param int  $id        ID.
	 * @param bool $overwrite Replace an existing file.
	 * @return true|WP_Error
	 */
	public static function restore( $id, $overwrite = false ) {
		global $wpdb;
		$row = self::get( $id );
		if ( ! $row || 'file' !== $row['kind'] ) {
			return new WP_Error( 'wpav_q_missing', __( 'Quarantine entry not found.', 'wpav' ) );
		}
		$content = self::content( $id );
		if ( is_wp_error( $content ) ) {
			return $content;
		}
		$abs = WPAV_Utils::abs_path( $row['original_path'] );
		if ( ! WPAV_Utils::is_within_roots( $abs ) && ! self::is_wp_config_path( $abs ) ) {
			return new WP_Error( 'wpav_q_outside', __( 'The original location is outside the WordPress folders.', 'wpav' ) );
		}
		if ( file_exists( $abs ) && ! $overwrite ) {
			return new WP_Error( 'wpav_q_exists', __( 'A file already exists at the original location.', 'wpav' ) );
		}
		if ( ! is_dir( dirname( $abs ) ) ) {
			wp_mkdir_p( dirname( $abs ) );
		}
		if ( false === @file_put_contents( $abs, $content ) ) { // phpcs:ignore
			return new WP_Error( 'wpav_q_write', __( 'The file could not be written back (file permissions).', 'wpav' ) );
		}
		if ( $row['perms'] && preg_match( '/^[0-7]{3,4}$/', $row['perms'] ) ) {
			@chmod( $abs, octdec( $row['perms'] ) & 0777 ); // phpcs:ignore
		}
		WPAV_Scanner::fim_refresh( $abs );
		$wpdb->update(
			self::table(),
			array(
				'status'     => 'restored',
				'updated_at' => current_time( 'mysql', true ),
			),
			array( 'id' => (int) $id )
		);
		WPAV_Logger::log( 'quarantine_restored', sprintf( /* translators: %s: path */ __( 'Restored %s from quarantine.', 'wpav' ), $row['original_path'] ), 'medium' );
		return true;
	}

	/**
	 * Permanently deletes a quarantined copy.
	 *
	 * @param int $id ID.
	 * @return true|WP_Error
	 */
	public static function delete( $id ) {
		global $wpdb;
		$row = self::get( $id );
		if ( ! $row ) {
			return new WP_Error( 'wpav_q_missing', __( 'Quarantine entry not found.', 'wpav' ) );
		}
		if ( $row['stored_file'] ) {
			@unlink( self::dir() . '/' . basename( $row['stored_file'] ) ); // phpcs:ignore
		}
		$wpdb->update(
			self::table(),
			array(
				'status'     => 'deleted',
				'data'       => '',
				'updated_at' => current_time( 'mysql', true ),
			),
			array( 'id' => (int) $id )
		);
		WPAV_Logger::log( 'quarantine_deleted', sprintf( /* translators: %s: path */ __( 'Permanently deleted the quarantined copy of %s.', 'wpav' ), $row['original_path'] ), 'info' );
		return true;
	}

	/**
	 * Marks a record (e.g. a user snapshot) as used/restored.
	 *
	 * @param int    $id     ID.
	 * @param string $status Status.
	 */
	public static function set_status( $id, $status ) {
		global $wpdb;
		$wpdb->update(
			self::table(),
			array(
				'status'     => $status,
				'updated_at' => current_time( 'mysql', true ),
			),
			array( 'id' => (int) $id )
		);
	}

	/**
	 * Lists records.
	 *
	 * @param array $args { status, kind, per_page, page }.
	 * @return array { items, total }
	 */
	public static function query( array $args = array() ) {
		global $wpdb;
		$args  = wp_parse_args(
			$args,
			array(
				'status'   => 'active',
				'kind'     => '',
				'per_page' => 50,
				'page'     => 1,
			)
		);
		$where = array( '1=1' );
		$vals  = array();
		if ( 'active' === $args['status'] ) {
			$where[] = "status IN ('quarantined','backup','failed')";
		} elseif ( $args['status'] && 'all' !== $args['status'] ) {
			$where[] = 'status = %s';
			$vals[]  = $args['status'];
		}
		if ( $args['kind'] ) {
			$where[] = 'kind = %s';
			$vals[]  = $args['kind'];
		}
		$table    = self::table();
		$sql_w    = implode( ' AND ', $where );
		$per_page = max( 1, (int) $args['per_page'] );
		$offset   = max( 0, ( (int) $args['page'] - 1 ) * $per_page );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared
		$count_sql = "SELECT COUNT(*) FROM {$table} WHERE {$sql_w}";
		$total     = (int) ( $vals ? $wpdb->get_var( $wpdb->prepare( $count_sql, $vals ) ) : $wpdb->get_var( $count_sql ) );
		$items     = $wpdb->get_results( $wpdb->prepare( "SELECT id, kind, original_path, sha256, size, finding_id, reason, status, created_by, created_at, updated_at FROM {$table} WHERE {$sql_w} ORDER BY id DESC LIMIT %d OFFSET %d", array_merge( $vals, array( $per_page, $offset ) ) ), ARRAY_A );
		// phpcs:enable
		return array(
			'items' => $items ? $items : array(),
			'total' => $total,
		);
	}

	/**
	 * Active record count and stored size.
	 *
	 * @return array { count, bytes }
	 */
	public static function stats() {
		global $wpdb;
		$table = self::table();
		$row   = $wpdb->get_row( "SELECT COUNT(*) AS n, COALESCE(SUM(size),0) AS bytes FROM {$table} WHERE status IN ('quarantined','backup')", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		return array(
			'count' => $row ? (int) $row['n'] : 0,
			'bytes' => $row ? (int) $row['bytes'] : 0,
		);
	}

	/**
	 * Deletes copies older than the retention period.
	 */
	public static function purge_expired() {
		global $wpdb;
		$days = (int) WPAV_Settings::get( 'quarantine_retention_days' );
		if ( $days <= 0 ) {
			return; // Keep forever.
		}
		$table = self::table();
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT id, stored_file FROM {$table} WHERE status IN ('quarantined','backup','restored') AND created_at < %s LIMIT 200", gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS ) ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		foreach ( (array) $rows as $row ) {
			if ( $row['stored_file'] ) {
				@unlink( self::dir() . '/' . basename( $row['stored_file'] ) ); // phpcs:ignore
			}
			$wpdb->update(
				$table,
				array(
					'status'     => 'purged',
					'data'       => '',
					'updated_at' => current_time( 'mysql', true ),
				),
				array( 'id' => (int) $row['id'] )
			);
		}
		if ( $rows ) {
			WPAV_Logger::log( 'quarantine_purged', sprintf( /* translators: %d: count */ __( '%d expired quarantine entries were deleted.', 'wpav' ), count( $rows ) ), 'info' );
		}
	}
}

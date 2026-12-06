<?php
/**
 * Database scan: scripts injected into posts, page-builder data and
 * settings (a very common way hacked sites redirect visitors or show spam),
 * settings known to be created by malware, and the option guard's checks.
 *
 * Content of posts is never sent to Claude: it can contain personal data.
 * Fixes keep a backup of the original value in the quarantine, so every
 * change can be undone.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Database scanner.
 */
class WPAV_DB_Scanner {

	/**
	 * Option names used by known WordPress malware families (WP-VCD and
	 * relatives) to store their code.
	 */
	const MALWARE_OPTIONS = array( 'class_generic_support', 'widget_generic_support', 'wp_cd_code' );

	/**
	 * Post types that are not scanned (copies or caches of other content).
	 */
	const SKIP_POST_TYPES = array( 'revision', 'customize_changeset', 'oembed_cache', 'user_request' );

	/**
	 * Lowest signature score that is reported.
	 */
	const MIN_SCORE = 45;

	/**
	 * Score from which aggressive mode removes an injection automatically.
	 */
	const AUTO_SCORE = 70;

	/**
	 * Rows per batch.
	 */
	const BATCH = 50;

	/**
	 * Largest value that is checked (bytes).
	 */
	const MAX_BYTES = 4194304;

	/**
	 * Scans the database in time-boxed batches.
	 *
	 * @param int        $scan_id  Scan ID.
	 * @param array|null $cursor   Where the previous step stopped.
	 * @param float      $deadline Step deadline (microtime).
	 * @return array|null Cursor to continue with, or null when finished.
	 */
	public static function scan( $scan_id, $cursor, $deadline ) {
		$cursor = is_array( $cursor ) ? $cursor : array(
			'stage' => 'settings',
			'last'  => 0,
		);
		$stages = array( 'settings', 'options', 'posts', 'postmeta' );
		while ( microtime( true ) < $deadline ) {
			switch ( $cursor['stage'] ) {
				case 'settings':
					WPAV_Option_Guard::audit();
					self::check_malware_options();
					$more = false;
					break;
				case 'options':
					$more = self::scan_options( $cursor );
					break;
				case 'posts':
					$more = self::scan_posts( $cursor );
					break;
				case 'postmeta':
					$more = self::scan_postmeta( $cursor );
					break;
				default:
					return null;
			}
			if ( ! $more ) {
				$next = array_search( $cursor['stage'], $stages, true );
				if ( false === $next || ! isset( $stages[ $next + 1 ] ) ) {
					return null;
				}
				$cursor = array(
					'stage' => $stages[ $next + 1 ],
					'last'  => 0,
				);
			}
		}
		return $cursor;
	}

	/**
	 * SQL condition that pre-selects values containing code.
	 *
	 * @param string $column Column.
	 * @return string
	 */
	private static function code_filter( $column ) {
		global $wpdb;
		$needles = array( '<script', '<iframe', 'eval(', 'fromCharCode', 'atob(', 'document.write', 'base64_decode', 'gzinflate', 'unescape(', 'http-equiv' );
		$parts   = array();
		foreach ( $needles as $needle ) {
			$parts[] = $wpdb->prepare( "{$column} LIKE %s", '%' . $wpdb->esc_like( $needle ) . '%' ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		}
		return '(' . implode( ' OR ', $parts ) . ')';
	}

	/**
	 * Settings (wp_options) with injected scripts or PHP code.
	 *
	 * @param array $cursor Cursor (by reference).
	 * @return bool More rows may follow.
	 */
	private static function scan_options( array &$cursor ) {
		global $wpdb;
		$filter = self::code_filter( 'option_value' );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT option_id, option_name, option_value FROM {$wpdb->options}
				WHERE option_id > %d AND {$filter} AND LENGTH(option_value) <= %d
				AND option_name NOT LIKE %s AND option_name NOT LIKE %s AND option_name NOT LIKE %s
				ORDER BY option_id ASC LIMIT %d",
				(int) $cursor['last'],
				self::MAX_BYTES,
				$wpdb->esc_like( 'wpav_' ) . '%',
				$wpdb->esc_like( '_site_transient_' ) . '%',
				$wpdb->esc_like( '_transient_feed_' ) . '%',
				self::BATCH
			),
			ARRAY_A
		);
		// phpcs:enable
		foreach ( (array) $rows as $row ) {
			$cursor['last'] = (int) $row['option_id'];
			if ( in_array( $row['option_name'], self::MALWARE_OPTIONS, true ) ) {
				continue; // Reported by check_malware_options().
			}
			$hits = self::hits( $row['option_value'], array( 'db', 'php' ) );
			if ( ! $hits ) {
				continue;
			}
			if ( 0 === strpos( $hits[0]['id'], 'WPAV-PHP' ) ) {
				// PHP code stored in a setting: a backdoor that runs it with eval().
				self::record_malware_option( $row['option_name'], $row['option_value'], $hits );
				continue;
			}
			self::record(
				'option',
				$row['option_name'],
				/* translators: %s: option name */
				sprintf( __( 'Injected script in the setting "%s"', 'wpav' ), $row['option_name'] ),
				/* translators: %s: option name */
				sprintf( __( 'Setting (option) "%s"', 'wpav' ), $row['option_name'] ),
				$hits,
				array()
			);
		}
		return count( (array) $rows ) === self::BATCH;
	}

	/**
	 * Post content.
	 *
	 * @param array $cursor Cursor (by reference).
	 * @return bool More rows may follow.
	 */
	private static function scan_posts( array &$cursor ) {
		global $wpdb;
		$filter = self::code_filter( 'post_content' );
		$skip   = "'" . implode( "','", array_map( 'esc_sql', self::SKIP_POST_TYPES ) ) . "'";
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT ID, post_title, post_type, post_status, post_content FROM {$wpdb->posts}
				WHERE ID > %d AND post_type NOT IN ({$skip}) AND {$filter} AND LENGTH(post_content) <= %d
				ORDER BY ID ASC LIMIT %d",
				(int) $cursor['last'],
				self::MAX_BYTES,
				self::BATCH
			),
			ARRAY_A
		);
		// phpcs:enable
		foreach ( (array) $rows as $row ) {
			$cursor['last'] = (int) $row['ID'];
			$hits           = self::hits( $row['post_content'], array( 'db' ) );
			if ( ! $hits ) {
				continue;
			}
			$title = '' !== trim( $row['post_title'] ) ? wp_html_excerpt( $row['post_title'], 60, '…' ) : '#' . $row['ID'];
			self::record(
				'post',
				(int) $row['ID'],
				/* translators: 1: post type, 2: title */
				sprintf( __( 'Injected script in %1$s "%2$s"', 'wpav' ), self::type_name( $row['post_type'] ), $title ),
				/* translators: 1: post type, 2: title, 3: id, 4: status */
				sprintf( __( '%1$s "%2$s" (ID %3$d, %4$s)', 'wpav' ), self::type_name( $row['post_type'] ), $title, $row['ID'], $row['post_status'] ),
				$hits,
				array(
					'post_id'   => (int) $row['ID'],
					'post_type' => $row['post_type'],
				)
			);
		}
		return count( (array) $rows ) === self::BATCH;
	}

	/**
	 * Post meta (page builders such as Elementor keep the page content here).
	 *
	 * @param array $cursor Cursor (by reference).
	 * @return bool More rows may follow.
	 */
	private static function scan_postmeta( array &$cursor ) {
		global $wpdb;
		$filter = self::code_filter( 'meta_value' );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT meta_id, post_id, meta_key, meta_value FROM {$wpdb->postmeta}
				WHERE meta_id > %d AND {$filter} AND LENGTH(meta_value) <= %d
				ORDER BY meta_id ASC LIMIT %d",
				(int) $cursor['last'],
				self::MAX_BYTES,
				self::BATCH
			),
			ARRAY_A
		);
		// phpcs:enable
		foreach ( (array) $rows as $row ) {
			$cursor['last'] = (int) $row['meta_id'];
			$value          = $row['meta_value'];
			// JSON-encoded builder data escapes "/" and quotes; decode for matching.
			$check = ( isset( $value[0] ) && ( '[' === $value[0] || '{' === $value[0] ) ) ? stripslashes( $value ) : $value;
			$hits  = self::hits( $check, array( 'db' ) );
			if ( ! $hits ) {
				continue;
			}
			$post  = get_post( (int) $row['post_id'] );
			$title = $post && '' !== trim( $post->post_title ) ? wp_html_excerpt( $post->post_title, 60, '…' ) : '#' . $row['post_id'];
			self::record(
				'meta',
				(int) $row['meta_id'],
				/* translators: %s: post title */
				sprintf( __( 'Injected script in the page data of "%s"', 'wpav' ), $title ),
				/* translators: 1: meta key, 2: title, 3: id */
				sprintf( __( 'Field "%1$s" of "%2$s" (post ID %3$d)', 'wpav' ), $row['meta_key'], $title, $row['post_id'] ),
				$hits,
				array(
					'post_id'  => (int) $row['post_id'],
					'meta_key' => $row['meta_key'], // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
				)
			);
		}
		return count( (array) $rows ) === self::BATCH;
	}

	/**
	 * Signature hits worth reporting (score >= MIN_SCORE), best first.
	 *
	 * @param string   $content Content.
	 * @param string[] $targets Targets.
	 * @return array[]
	 */
	private static function hits( $content, array $targets ) {
		$out = array();
		foreach ( WPAV_Signatures::match( (string) $content, $targets, 6 ) as $hit ) {
			if ( $hit['score'] >= self::MIN_SCORE ) {
				$out[] = $hit;
			}
		}
		return $out;
	}

	/**
	 * Readable post type name.
	 *
	 * @param string $type Post type.
	 * @return string
	 */
	private static function type_name( $type ) {
		$obj = get_post_type_object( $type );
		return $obj && ! empty( $obj->labels->singular_name ) ? strtolower( $obj->labels->singular_name ) : $type;
	}

	/**
	 * Records an injection finding (and removes it in aggressive mode).
	 *
	 * @param string     $source option|post|meta.
	 * @param int|string $key    Option name, post ID or meta ID.
	 * @param string     $title  Title.
	 * @param string     $where  Location text.
	 * @param array[]    $hits   Signature hits.
	 * @param array      $extra  Extra details.
	 */
	private static function record( $source, $key, $title, $where, array $hits, array $extra ) {
		$severity = 'medium';
		foreach ( $hits as $hit ) {
			$severity = WPAV_Utils::max_severity( $severity, $hit['sev'] );
		}
		$details = array_merge(
			$extra,
			array(
				'source'     => $source,
				'key'        => $key,
				'where'      => $where,
				'signatures' => $hits,
				'score'      => $hits[0]['score'],
				'advice'     => __( 'Hackers add hidden scripts to pages and settings to redirect visitors or show spam. "Remove injected scripts" deletes only the script blocks that match malware patterns and keeps a backup. Afterwards, clear any caching plugin so visitors get the clean page.', 'wpav' ),
			)
		);
		$hash   = ( 'option' === $source ? 'opt-' . md5( $key ) : $source . '-' . (int) $key );
		$result = WPAV_Scanner::record(
			array(
				'type'      => 'db_injection',
				'severity'  => $severity,
				'path'      => '',
				'file_hash' => $hash,
				'title'     => $title,
				'details'   => $details,
				'ai'        => false,
			)
		);
		if ( $result && 'aggressive' === WPAV_Settings::get( 'remediation_mode' ) && $hits[0]['score'] >= self::AUTO_SCORE ) {
			$f = WPAV_Findings::get( $result['id'] );
			if ( $f && 'open' === $f['status'] && '' === $f['action_taken'] ) {
				$res = self::clean_finding( $f, true );
				if ( is_wp_error( $res ) ) {
					WPAV_Findings::add_details( (int) $f['id'], array( 'auto_error' => $res->get_error_message() ) );
				}
			}
		}
	}

	/* ------------------------------------------------------------------
	 * Known malware options
	 * ------------------------------------------------------------------ */

	/**
	 * Options created by known malware.
	 */
	private static function check_malware_options() {
		global $wpdb;
		$in   = "'" . implode( "','", array_map( 'esc_sql', self::MALWARE_OPTIONS ) ) . "'";
		$rows = $wpdb->get_results( "SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name IN ({$in})", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		foreach ( (array) $rows as $row ) {
			self::record_malware_option( $row['option_name'], $row['option_value'], self::hits( $row['option_value'], array( 'php', 'db' ) ) );
		}
	}

	/**
	 * Records a malicious option; removes it automatically when it holds code.
	 *
	 * @param string  $name  Option name.
	 * @param string  $value Raw value.
	 * @param array[] $hits  Signature hits.
	 */
	private static function record_malware_option( $name, $value, array $hits ) {
		$known  = in_array( $name, self::MALWARE_OPTIONS, true );
		$code   = $hits || preg_match( '/<\?php|eval\s*\(|base64_decode|gzinflate|str_rot13|create_function/i', (string) $value );
		// Names only ever created by known malware (often base64-encoded, so the
		// code check above cannot see inside) are removed as well.
		$code   = $code || $known;
		$result = WPAV_Scanner::record(
			array(
				'type'      => 'malware_option',
				'severity'  => $code ? 'critical' : 'high',
				'path'      => '',
				'file_hash' => 'opt-' . md5( $name ),
				/* translators: %s: option name */
				'title'     => $known ? sprintf( __( 'Setting "%s" created by known malware', 'wpav' ), $name ) : sprintf( __( 'Hidden PHP code stored in the setting "%s"', 'wpav' ), $name ),
				'details'   => array(
					'source'     => 'option',
					'key'        => $name,
					/* translators: %s: option name */
					'where'      => sprintf( __( 'Setting (option) "%s"', 'wpav' ), $name ),
					'signatures' => $hits,
					'size'       => strlen( (string) $value ),
					'snippet'    => wp_html_excerpt( (string) $value, 300, '…' ),
					'advice'     => __( 'Malware keeps its code in the database so it can reinstall itself after the files were cleaned. Removing the setting is safe; a backup is kept in the quarantine.', 'wpav' ),
				),
				'ai'        => false,
			)
		);
		if ( $result && $code && 'monitor' !== WPAV_Settings::get( 'remediation_mode' ) ) {
			$f = WPAV_Findings::get( $result['id'] );
			if ( $f && 'open' === $f['status'] && '' === $f['action_taken'] ) {
				$res = self::remove_option( $f, true );
				if ( is_wp_error( $res ) ) {
					WPAV_Findings::add_details( (int) $f['id'], array( 'auto_error' => $res->get_error_message() ) );
				}
			}
		}
	}

	/* ------------------------------------------------------------------
	 * Fixes
	 * ------------------------------------------------------------------ */

	/**
	 * Fixes a database or settings finding ("fix_option" action).
	 *
	 * @param array $f Finding.
	 * @return array|WP_Error { message }
	 */
	public static function fix_finding( array $f ) {
		switch ( $f['type'] ) {
			case 'option_risk':
			case 'option_tamper':
				return WPAV_Option_Guard::fix_finding( $f );
			case 'malware_option':
				return self::remove_option( $f, false );
			case 'db_injection':
				return self::clean_finding( $f, false );
		}
		return new WP_Error( 'wpav_action', __( 'This finding cannot be fixed automatically.', 'wpav' ) );
	}

	/**
	 * Deletes a malicious option (backup in the quarantine).
	 *
	 * @param array $f    Finding.
	 * @param bool  $auto Automatic.
	 * @return array|WP_Error
	 */
	private static function remove_option( array $f, $auto ) {
		global $wpdb;
		$d    = WPAV_Utils::unjson( $f['details'] );
		$name = isset( $d['key'] ) ? (string) $d['key'] : '';
		$row  = $name ? $wpdb->get_row( $wpdb->prepare( "SELECT option_value, autoload FROM {$wpdb->options} WHERE option_name = %s", $name ), ARRAY_A ) : null;
		if ( ! $row ) {
			WPAV_Findings::update(
				(int) $f['id'],
				array(
					'status'       => 'resolved',
					'action_taken' => 'gone',
				)
			);
			return array( 'message' => __( 'The setting no longer exists.', 'wpav' ) );
		}
		if ( self::is_core_option( $name ) ) {
			return new WP_Error( 'wpav_core_option', __( 'This is a WordPress setting and cannot be removed.', 'wpav' ) );
		}
		$qid = WPAV_Quarantine::store_record(
			'db',
			'option:' . $name,
			array(
				'source'   => 'option',
				'key'      => $name,
				'value'    => $row['option_value'],
				'autoload' => $row['autoload'],
			),
			(int) $f['id'],
			$f['title']
		);
		if ( ! $qid ) {
			return new WP_Error( 'wpav_backup', __( 'The backup could not be saved, so nothing was changed.', 'wpav' ) );
		}
		$wpdb->delete( $wpdb->options, array( 'option_name' => $name ) );
		self::flush_option_cache( $name );
		$d['quarantine_id'] = $qid;
		WPAV_Findings::update(
			(int) $f['id'],
			array(
				'status'       => 'quarantined',
				'action_taken' => $auto ? 'auto_removed' : 'removed',
				'details'      => $d,
			)
		);
		/* translators: %s: option name */
		WPAV_Logger::log( $auto ? 'auto_option_removed' : 'option_removed', sprintf( __( 'Removed the malicious setting "%s" (backup kept).', 'wpav' ), $name ), 'high', array( 'finding' => (int) $f['id'] ) );
		return array( 'message' => __( 'The malicious setting was removed. A backup is in the quarantine.', 'wpav' ) );
	}

	/**
	 * WordPress settings that must never be deleted.
	 *
	 * @param string $name Option name.
	 * @return bool
	 */
	private static function is_core_option( $name ) {
		global $wpdb;
		$core = array( 'siteurl', 'home', 'blogname', 'blogdescription', 'admin_email', 'active_plugins', 'template', 'stylesheet', 'default_role', 'users_can_register', 'permalink_structure', 'rewrite_rules', 'cron', 'sidebars_widgets', 'db_version', 'initial_db_version', 'WPLANG', 'widget_block', $wpdb->prefix . 'user_roles' );
		return in_array( $name, $core, true );
	}

	/**
	 * Removes injected script blocks from the stored value.
	 *
	 * @param array $f    Finding.
	 * @param bool  $auto Automatic.
	 * @return array|WP_Error
	 */
	private static function clean_finding( array $f, $auto ) {
		global $wpdb;
		$d      = WPAV_Utils::unjson( $f['details'] );
		$source = isset( $d['source'] ) ? $d['source'] : '';
		$key    = isset( $d['key'] ) ? $d['key'] : '';
		$orig   = self::read_value( $source, $key );
		if ( null === $orig ) {
			WPAV_Findings::update(
				(int) $f['id'],
				array(
					'status'       => 'resolved',
					'action_taken' => 'gone',
				)
			);
			return array( 'message' => __( 'The content no longer exists.', 'wpav' ) );
		}
		$removed = 0;
		$clean   = self::clean_value( $orig, $removed );
		if ( null === $clean ) {
			return new WP_Error( 'wpav_db_format', __( 'This value is stored in a format WPAV cannot change safely. Please remove the script by hand (edit the page or setting).', 'wpav' ) );
		}
		if ( ! $removed ) {
			return new WP_Error( 'wpav_db_nothing', __( 'The suspicious code is not inside a script or iframe block, so it cannot be removed automatically. Please edit the content by hand.', 'wpav' ) );
		}
		$check = 'meta' === $source ? stripslashes( $clean ) : $clean;
		if ( self::hits( $check, array( 'db' ) ) ) {
			return new WP_Error( 'wpav_db_remains', __( 'Some suspicious code is outside script blocks and would remain, so nothing was changed. Please edit the content by hand.', 'wpav' ) );
		}
		$qid = WPAV_Quarantine::store_record(
			'db',
			$source . ':' . $key,
			array(
				'source' => $source,
				'key'    => $key,
				'value'  => $orig,
			),
			(int) $f['id'],
			$f['title']
		);
		if ( ! $qid ) {
			return new WP_Error( 'wpav_backup', __( 'The backup could not be saved, so nothing was changed.', 'wpav' ) );
		}
		if ( ! self::write_value( $source, $key, $clean ) ) {
			WPAV_Quarantine::delete( $qid );
			return new WP_Error( 'wpav_db_write', __( 'The database could not be updated.', 'wpav' ) );
		}
		$d['quarantine_id'] = $qid;
		$d['removed']       = $removed;
		WPAV_Findings::update(
			(int) $f['id'],
			array(
				'status'       => 'cleaned',
				'action_taken' => $auto ? 'auto_cleaned' : 'cleaned',
				'details'      => $d,
			)
		);
		/* translators: 1: count, 2: location */
		WPAV_Logger::log( $auto ? 'auto_db_cleaned' : 'db_cleaned', sprintf( __( 'Removed %1$d injected script block(s) from %2$s (backup kept).', 'wpav' ), $removed, isset( $d['where'] ) ? $d['where'] : $source ), 'high', array( 'finding' => (int) $f['id'] ) );
		return array(
			/* translators: %d: count */
			'message' => sprintf( _n( 'Removed %d injected script block. A backup is in the quarantine. Clear your caching plugin, if you use one.', 'Removed %d injected script blocks. A backup is in the quarantine. Clear your caching plugin, if you use one.', $removed, 'wpav' ), $removed ),
		);
	}

	/**
	 * Raw stored value.
	 *
	 * @param string     $source option|post|meta.
	 * @param int|string $key    Key.
	 * @return string|null
	 */
	private static function read_value( $source, $key ) {
		global $wpdb;
		switch ( $source ) {
			case 'option':
				return $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", (string) $key ) );
			case 'post':
				return $wpdb->get_var( $wpdb->prepare( "SELECT post_content FROM {$wpdb->posts} WHERE ID = %d", (int) $key ) );
			case 'meta':
				return $wpdb->get_var( $wpdb->prepare( "SELECT meta_value FROM {$wpdb->postmeta} WHERE meta_id = %d", (int) $key ) );
		}
		return null;
	}

	/**
	 * Writes a raw value back and clears the caches.
	 *
	 * @param string     $source option|post|meta.
	 * @param int|string $key    Key.
	 * @param string     $value  Raw value.
	 * @return bool
	 */
	private static function write_value( $source, $key, $value ) {
		global $wpdb;
		switch ( $source ) {
			case 'option':
				$ok = false !== $wpdb->update( $wpdb->options, array( 'option_value' => $value ), array( 'option_name' => (string) $key ) );
				self::flush_option_cache( (string) $key );
				return $ok;
			case 'post':
				$ok = false !== $wpdb->update( $wpdb->posts, array( 'post_content' => $value ), array( 'ID' => (int) $key ) );
				clean_post_cache( (int) $key );
				return $ok;
			case 'meta':
				$post_id = (int) $wpdb->get_var( $wpdb->prepare( "SELECT post_id FROM {$wpdb->postmeta} WHERE meta_id = %d", (int) $key ) );
				$ok      = false !== $wpdb->update( $wpdb->postmeta, array( 'meta_value' => $value ), array( 'meta_id' => (int) $key ) ); // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value
				wp_cache_delete( $post_id, 'post_meta' );
				clean_post_cache( $post_id );
				return $ok;
		}
		return false;
	}

	/**
	 * Clears the object cache for an option.
	 *
	 * @param string $name Option name.
	 */
	private static function flush_option_cache( $name ) {
		wp_cache_delete( $name, 'options' );
		wp_cache_delete( 'alloptions', 'options' );
		wp_cache_delete( 'notoptions', 'options' );
	}

	/**
	 * Removes malicious script/iframe blocks from a stored value. Serialized
	 * arrays and JSON are decoded, cleaned string by string and re-encoded.
	 *
	 * @param string $value   Raw value.
	 * @param int    $removed Blocks removed (by reference).
	 * @return string|null Cleaned value, or null when the format cannot be changed safely.
	 */
	public static function clean_value( $value, &$removed ) {
		$value = (string) $value;
		if ( is_serialized( $value ) ) {
			$data = WPAV_Utils::unserialize_safe( $value );
			if ( null === $data || self::has_objects( $data ) ) {
				return null;
			}
			$data = self::walk( $data, $removed );
			return $removed ? serialize( $data ) : $value; // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize
		}
		$first = ltrim( $value );
		if ( '' !== $first && ( '[' === $first[0] || '{' === $first[0] ) ) {
			$data = json_decode( $value, true );
			if ( is_array( $data ) ) {
				$data = self::walk( $data, $removed );
				if ( ! $removed ) {
					return $value;
				}
				$json = wp_json_encode( $data );
				return false === $json ? null : $json;
			}
		}
		return self::clean_html( $value, $removed );
	}

	/**
	 * Cleans every string in a decoded structure.
	 *
	 * @param mixed $data    Data.
	 * @param int   $removed Counter (by reference).
	 * @return mixed
	 */
	private static function walk( $data, &$removed ) {
		if ( is_array( $data ) ) {
			foreach ( $data as $k => $v ) {
				$data[ $k ] = self::walk( $v, $removed );
			}
			return $data;
		}
		if ( is_string( $data ) && '' !== $data ) {
			// Strings inside builder data may themselves be serialized or JSON.
			return self::clean_value( $data, $removed ) ?? $data;
		}
		return $data;
	}

	/**
	 * Whether unserialized data contains objects (cannot be re-serialized
	 * without the original classes).
	 *
	 * @param mixed $data Data.
	 * @return bool
	 */
	private static function has_objects( $data ) {
		if ( is_object( $data ) ) {
			return true;
		}
		if ( is_array( $data ) ) {
			foreach ( $data as $v ) {
				if ( self::has_objects( $v ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Removes <script> and <iframe> blocks that match malware signatures.
	 *
	 * @param string $html    HTML.
	 * @param int    $removed Counter (by reference).
	 * @return string
	 */
	public static function clean_html( $html, &$removed ) {
		$out = preg_replace_callback(
			'#<script\b[^>]*>.*?</script\s*>|<script\b[^>]*/>|<iframe\b[^>]*>.*?</iframe\s*>|<iframe\b[^>]*/>#is',
			static function ( $m ) use ( &$removed ) {
				foreach ( WPAV_Signatures::match( $m[0], array( 'db' ), 4 ) as $hit ) {
					if ( $hit['score'] >= self::MIN_SCORE ) {
						$removed++;
						return '';
					}
				}
				return $m[0];
			},
			(string) $html
		);
		return null === $out ? (string) $html : $out;
	}

	/**
	 * Puts a backed-up database value back (undo / restore from quarantine).
	 *
	 * @param int $qid Quarantine ID.
	 * @return true|WP_Error
	 */
	public static function restore_record( $qid ) {
		global $wpdb;
		$row = WPAV_Quarantine::get( $qid );
		if ( ! $row || 'db' !== $row['kind'] ) {
			return new WP_Error( 'wpav_q_missing', __( 'Quarantine entry not found.', 'wpav' ) );
		}
		$data = WPAV_Quarantine::record_data( $row );
		if ( empty( $data['source'] ) || ! isset( $data['value'] ) ) {
			return new WP_Error( 'wpav_q_data', __( 'The backup cannot be read (the site security keys may have changed).', 'wpav' ) );
		}
		if ( 'option' === $data['source'] && null === self::read_value( 'option', $data['key'] ) ) {
			$ok = (bool) $wpdb->insert(
				$wpdb->options,
				array(
					'option_name'  => (string) $data['key'],
					'option_value' => (string) $data['value'],
					'autoload'     => isset( $data['autoload'] ) ? (string) $data['autoload'] : 'no',
				)
			);
			self::flush_option_cache( (string) $data['key'] );
		} elseif ( null === self::read_value( $data['source'], $data['key'] ) ) {
			return new WP_Error( 'wpav_q_gone', __( 'The page or field this backup belongs to no longer exists.', 'wpav' ) );
		} else {
			$ok = self::write_value( $data['source'], $data['key'], (string) $data['value'] );
		}
		if ( ! $ok ) {
			return new WP_Error( 'wpav_db_write', __( 'The database could not be updated.', 'wpav' ) );
		}
		WPAV_Quarantine::set_status( $qid, 'restored' );
		/* translators: %s: location */
		WPAV_Logger::log( 'quarantine_restored', sprintf( __( 'Restored database content %s from the quarantine.', 'wpav' ), $row['original_path'] ), 'medium' );
		return true;
	}
}

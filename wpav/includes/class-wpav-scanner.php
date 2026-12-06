<?php
/**
 * Resumable full-site scanner.
 *
 * A scan runs in small time-boxed steps (AJAX from the dashboard, WP-Cron and a
 * background loopback request), so it works on shared hosting with short PHP
 * time limits. Phases:
 *
 *   prepare   fetch official checksums for core, plugins and themes
 *   files     walk every folder: integrity, signatures, code analysis, FIM
 *   missing   core files that should exist but do not
 *   users     privileged accounts, application passwords
 *   database  injected scripts, risky settings, known malware options
 *   ai        Claude analysis of the files that need a second opinion
 *   remediate automatic restore / quarantine (with a site health safety net)
 *   finish    summary, health score, e-mail
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Scanner.
 */
class WPAV_Scanner {

	const STATE      = 'wpav_scan_state';
	const LOCK       = 'wpav_scan_lock';
	const SEQ        = 'wpav_scan_seq';
	const LAST       = 'wpav_last_scan';
	const COMPONENTS = 'wpav_components';
	const FIM_READY  = 'wpav_fim_ready';

	const PHASES = array( 'prepare', 'files', 'missing', 'users', 'database', 'ai', 'remediate', 'finish' );

	const PHP_EXT   = array( 'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'pht', 'phar', 'phps', 'pgif', 'shtml', 'inc' );
	const MEDIA_EXT = array( 'jpg', 'jpeg', 'png', 'gif', 'webp', 'avif', 'bmp', 'tif', 'tiff', 'heic', 'mp4', 'm4v', 'mov', 'webm', 'avi', 'mkv', 'mp3', 'wav', 'ogg', 'm4a', 'flac', 'pdf', 'zip', 'gz', 'tgz', 'rar', '7z', 'woff', 'woff2', 'ttf', 'otf', 'eot', 'psd', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'mo', 'wpress', 'sql', 'jpe' );
	const IMAGE_EXT = array( 'jpg', 'jpeg', 'jpe', 'png', 'gif', 'webp', 'bmp', 'ico', 'svg', 'tif', 'tiff', 'avif' );

	// Files read only in part (large files, media) are still hashed in chunks up to this size (256 MB) to verify them against the official checksums.
	const STREAM_HASH_MAX = 268435456;
	const CODE_EXT  = array( 'js', 'mjs', 'htaccess', 'ini', 'html', 'htm', 'svg', 'ico', 'txt', 'json', 'xml', 'css', 'pl', 'py', 'sh', 'cgi', 'asp', 'aspx', 'jsp' );

	const DROPINS = array( 'advanced-cache.php', 'object-cache.php', 'db.php', 'db-error.php', 'install.php', 'maintenance.php', 'php-error.php', 'fatal-error-handler.php', 'sunrise.php', 'blog-deleted.php', 'blog-inactive.php', 'blog-suspended.php' );

	/**
	 * Optional core files a site owner may legitimately delete.
	 */
	const CORE_OPTIONAL = array( 'readme.html', 'license.txt', 'wp-config-sample.php', 'wp-admin/install.php', 'wp-admin/install-helper.php', 'wp-admin/setup-config.php', 'xmlrpc.php', 'wp-admin/upgrade.php', 'wp-links-opml.php', 'wp-trackback.php', 'wp-mail.php' );

	/**
	 * Names used by well-known malware campaigns (anywhere).
	 */
	const BAD_NAMES = array( 'lock360.php', 'wp-l0gin.php', 'wp-the1me.php', 'wp-conflg.php', 'wp-vcd.php', 'class.wp.php', 'wp-tmp.php', 'wso.php', 'wso2.php', 'alfa.php', 'alfanew.php', 'b374k.php', 'c99.php', 'r57.php', 'marijuana.php', 'priv8.php', 'leafmailer.php', 'xleet.php', 'wp-2019.php', 'wp-good.php', 'wp-login1.php', 'wp-includes.php', 'wp-xmlrpc.php', 'wp-signin.php' );

	/**
	 * Generic names that are suspicious only outside plugin/theme folders.
	 */
	const BAD_NAMES_LOOSE = array( 'up.php', 'upl.php', 'uploader.php', 'shell.php', 'cmd.php', 'bypass.php', 'mini.php', 'mailer.php', 'radio.php', 'content.php', 'about.php', 'admin.php', 'moon.php', 'chosen.php', 'small.php', 'cache.php', '0x.php', 'x.php', 'xx.php', 'byp.php', 'wp-feed.php', 'install.php', 'defaults.php', 'simple.php', 'index2.php', 'wp-blog.php', 'wp-admin.php' );

	/**
	 * Current state (during a step).
	 *
	 * @var array
	 */
	private static $state = array();

	/**
	 * Step deadline (microtime).
	 *
	 * @var float
	 */
	private static $deadline = 0.0;

	/* ------------------------------------------------------------------
	 * Public API
	 * ------------------------------------------------------------------ */

	/**
	 * Starts a full scan.
	 *
	 * @param string $trigger manual|cron|initial|cli.
	 * @return array|WP_Error State.
	 */
	public static function start( $trigger = 'manual' ) {
		$current = self::state();
		if ( $current && empty( $current['done'] ) && ( time() - (int) $current['touched'] ) < 30 * MINUTE_IN_SECONDS ) {
			return new WP_Error( 'wpav_running', __( 'A scan is already running.', 'wpav' ) );
		}
		$id    = (int) get_option( self::SEQ, 0 ) + 1;
		update_option( self::SEQ, $id, false );
		$state = array(
			'id'          => $id,
			'trigger'     => sanitize_key( $trigger ),
			'started'     => time(),
			'touched'     => time(),
			'phase'       => 'prepare',
			'done'        => false,
			'cancelled'   => false,
			'prep'        => null,
			'stack'       => array(),
			'cur_dir'     => '',
			'cur_offset'  => 0,
			'current'     => '',
			'roots'       => array(),
			'components'  => array(),
			'core_ok'     => false,
			'counts'      => array(
				'files'      => 0,
				'php'        => 0,
				'bytes'      => 0,
				'verified'   => 0,
				'skipped'    => 0,
				'dirs'       => 0,
				'new'        => 0,
				'reopened'   => 0,
				'findings'   => 0,
				'ai_done'    => 0,
				'ai_cost'    => 0,
				'actions'    => 0,
			),
			'notes'       => array(),
			'new_ids'     => array(),
			'mismatch'    => 0,
			'cmp'         => array(),
			'ai_count'    => 0,
			'remediation' => null,
		);
		self::save( $state );

		// Claude analyses interrupted by a PHP timeout are retried (or given up after 3 tries).
		global $wpdb;
		$table = WPAV_Findings::table();
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET ai_status = IF(ai_attempts < 3, 'queued', 'failed') WHERE ai_status = 'running' AND updated_at < %s", gmdate( 'Y-m-d H:i:s', time() - 15 * MINUTE_IN_SECONDS ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		/* translators: 1: scan id, 2: trigger */
		WPAV_Logger::log( 'scan_started', sprintf( __( 'Full scan #%1$d started (%2$s).', 'wpav' ), $id, $trigger ), 'info' );
		return $state;
	}

	/**
	 * Updates the file-change baseline of one file after WPAV changed it
	 * (restore, clean, quarantine, undo), so the change is not reported as a
	 * "changed file" and a re-created file is reported again.
	 *
	 * @param string $rel Relative (or absolute) path.
	 */
	public static function fim_refresh( $rel ) {
		global $wpdb;
		$table = $wpdb->prefix . 'wpav_files';
		$abs   = WPAV_Utils::abs_path( $rel );
		$rel   = WPAV_Utils::rel_path( $abs );
		$hash  = md5( $rel );
		clearstatcache( true, $abs );
		if ( ! is_file( $abs ) ) {
			$wpdb->delete( $table, array( 'path_hash' => $hash ) );
			return;
		}
		$dir     = dirname( $rel );
		$scan_id = (int) $wpdb->get_var( "SELECT MAX(scan_id) FROM {$table}" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->replace(
			$table,
			array(
				'path_hash' => $hash,
				'dir_hash'  => md5( '.' === $dir ? '' : $dir ),
				'path'      => $rel,
				'sha256'    => (string) hash_file( 'sha256', $abs ),
				'size'      => (int) filesize( $abs ),
				'mtime'     => (int) filemtime( $abs ),
				'scan_id'   => $scan_id,
			)
		);
	}

	/**
	 * Current state, read fresh from the database.
	 *
	 * @return array|null
	 */
	public static function state() {
		wp_cache_delete( self::STATE, 'options' );
		$state = get_option( self::STATE, null );
		return is_array( $state ) ? $state : null;
	}

	/**
	 * Whether a scan is in progress.
	 *
	 * @return bool
	 */
	public static function is_running() {
		$s = self::state();
		return $s && empty( $s['done'] );
	}

	/**
	 * Cancels the running scan.
	 */
	public static function cancel() {
		$s = self::state();
		if ( $s && empty( $s['done'] ) ) {
			$s['cancelled'] = true;
			$s['done']      = true;
			$s['phase']     = 'done';
			self::save( $s );
			WPAV_Logger::log( 'scan_cancelled', sprintf( /* translators: %d: scan id */ __( 'Scan #%d was cancelled.', 'wpav' ), $s['id'] ), 'low' );
		}
		self::unlock();
	}

	/**
	 * Runs the scan for up to $seconds.
	 *
	 * @param int $seconds Time budget.
	 * @return array|null State after the step.
	 */
	public static function step( $seconds = 20 ) {
		if ( ! self::lock() ) {
			return self::state();
		}
		$state = self::state();
		if ( ! $state || ! empty( $state['done'] ) ) {
			self::unlock();
			return $state;
		}
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( max( 60, (int) $seconds + 240 ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		}
		if ( function_exists( 'ignore_user_abort' ) ) {
			ignore_user_abort( true );
		}
		self::$state    = $state;
		self::$deadline = microtime( true ) + max( 3, (int) $seconds );
		wp_raise_memory_limit( 'admin' );

		try {
			while ( ! self::$state['done'] && ! self::out_of_time() ) {
				$before = self::$state['phase'];
				switch ( self::$state['phase'] ) {
					case 'prepare':
						self::phase_prepare();
						break;
					case 'files':
						self::phase_files();
						break;
					case 'missing':
						self::phase_missing();
						break;
					case 'users':
						self::phase_users();
						break;
					case 'database':
						self::phase_database();
						break;
					case 'ai':
						self::phase_ai();
						break;
					case 'remediate':
						self::phase_remediate();
						break;
					case 'finish':
						self::phase_finish();
						break;
					default:
						self::$state['done'] = true;
				}
				self::$state['touched'] = time();
				if ( $before !== self::$state['phase'] || self::$state['done'] ) {
					self::save( self::$state );
				}
			}
		} catch ( Throwable $e ) {
			self::$state['notes'][] = 'Error: ' . $e->getMessage();
			WPAV_Logger::log( 'scan_error', sprintf( 'Scan #%d: %s (%s:%d)', self::$state['id'], $e->getMessage(), basename( $e->getFile() ), $e->getLine() ), 'medium' );
			self::advance(); // Never get stuck on a failing phase.
		}
		self::$state['touched'] = time();
		self::save( self::$state );
		self::unlock();
		return self::$state;
	}

	/**
	 * Keeps a cron-started scan going without a browser: schedules the next
	 * step and fires a non-blocking loopback request.
	 */
	public static function continue_in_background() {
		if ( ! self::is_running() ) {
			return;
		}
		if ( ! wp_next_scheduled( 'wpav_scan_continue' ) ) {
			wp_schedule_single_event( time() + 60, 'wpav_scan_continue' );
		}
		$url = add_query_arg(
			array(
				'action' => 'wpav_bg_step',
				'token'  => hash_hmac( 'sha256', 'wpav_bg_step', (string) get_option( 'wpav_bg_token' ) ),
			),
			admin_url( 'admin-ajax.php' )
		);
		wp_remote_post(
			$url,
			array(
				'timeout'   => 0.01,
				'blocking'  => false,
				'sslverify' => apply_filters( 'https_local_ssl_verify', false ),
				'cookies'   => array(),
			)
		);
	}

	/**
	 * Progress information for the dashboard.
	 *
	 * @param array|null $s State.
	 * @return array
	 */
	public static function progress( $s = null ) {
		$s = $s ? $s : self::state();
		if ( ! $s ) {
			return array( 'running' => false );
		}
		$labels = array(
			'prepare'   => __( 'Downloading official checksums', 'wpav' ),
			'files'     => __( 'Scanning files', 'wpav' ),
			'missing'   => __( 'Checking for missing core files', 'wpav' ),
			'users'     => __( 'Checking user accounts', 'wpav' ),
			'database'  => __( 'Scanning the database', 'wpav' ),
			'ai'        => __( 'Analysing suspicious code with Claude', 'wpav' ),
			'remediate' => __( 'Fixing threats', 'wpav' ),
			'finish'    => __( 'Finishing', 'wpav' ),
			'done'      => __( 'Completed', 'wpav' ),
		);
		$index  = array_search( $s['phase'], self::PHASES, true );
		$weight = array( 5, 70, 2, 3, 5, 10, 3, 2 );
		$pct    = 0;
		if ( false !== $index ) {
			for ( $k = 0; $k < $index; $k++ ) {
				$pct += $weight[ $k ];
			}
			if ( 'files' === $s['phase'] ) {
				$expected = max( 1, (int) get_option( 'wpav_last_file_count', 4000 ) );
				$pct     += min( 69, (int) floor( 70 * $s['counts']['files'] / $expected ) );
			}
		}
		if ( ! empty( $s['done'] ) ) {
			$pct = 100;
		}
		return array(
			'running'   => empty( $s['done'] ),
			'id'        => (int) $s['id'],
			'phase'     => $s['phase'],
			'label'     => isset( $labels[ $s['phase'] ] ) ? $labels[ $s['phase'] ] : $s['phase'],
			'percent'   => min( 100, $pct ),
			'counts'    => $s['counts'],
			'current'   => isset( $s['current'] ) ? $s['current'] : '',
			'started'   => (int) $s['started'],
			'cancelled' => ! empty( $s['cancelled'] ),
		);
	}

	/* ------------------------------------------------------------------
	 * Locking and persistence
	 * ------------------------------------------------------------------ */

	/**
	 * Takes the scan lock (atomic INSERT; stale locks expire).
	 *
	 * @return bool
	 */
	private static function lock() {
		global $wpdb;
		$now = time();
		$ttl = 330; // Longer than the longest AI request.
		$ok  = $wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')", self::LOCK, (string) $now ) );
		if ( ! $ok ) {
			$held = (int) $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", self::LOCK ) );
			if ( $held && $held > $now - $ttl ) {
				return false;
			}
			// Stale: take it over only if nobody else did meanwhile.
			$ok = $wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s", (string) $now, self::LOCK, (string) $held ) );
		}
		wp_cache_delete( self::LOCK, 'options' );
		return (bool) $ok;
	}

	/**
	 * Releases the scan lock.
	 */
	private static function unlock() {
		global $wpdb;
		$wpdb->delete( $wpdb->options, array( 'option_name' => self::LOCK ) );
		wp_cache_delete( self::LOCK, 'options' );
	}

	/**
	 * Saves state (not autoloaded).
	 *
	 * @param array $state State.
	 */
	private static function save( array $state ) {
		if ( false === get_option( self::STATE, false ) ) {
			add_option( self::STATE, $state, '', 'no' );
		} else {
			update_option( self::STATE, $state, false );
		}
	}

	/**
	 * Whether the step's time budget is used up.
	 *
	 * @return bool
	 */
	private static function out_of_time() {
		return microtime( true ) >= self::$deadline;
	}

	/**
	 * Moves to the next phase.
	 */
	private static function advance() {
		$index = array_search( self::$state['phase'], self::PHASES, true );
		if ( false === $index || $index >= count( self::PHASES ) - 1 ) {
			self::$state['phase'] = 'done';
			self::$state['done']  = true;
			return;
		}
		self::$state['phase'] = self::PHASES[ $index + 1 ];
	}

	/* ------------------------------------------------------------------
	 * Phase: prepare
	 * ------------------------------------------------------------------ */

	/**
	 * Collects components and their official checksums (one network call per loop).
	 */
	private static function phase_prepare() {
		if ( null === self::$state['prep'] ) {
			if ( ! function_exists( 'get_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			$queue   = array( array( 'core', '' ) );
			$plugins = array();
			foreach ( get_plugins() as $file => $data ) {
				$slug             = false === strpos( $file, '/' ) ? preg_replace( '/\.php$/', '', $file ) : dirname( $file );
				$plugins[ $slug ] = array(
					'name'     => $data['Name'],
					'version'  => (string) $data['Version'],
					'file'     => $file,
					'single'   => false === strpos( $file, '/' ),
					'verified' => false,
					'active'   => is_plugin_active( $file ),
				);
				$queue[]          = array( 'plugin', $slug );
			}
			$themes = array();
			foreach ( wp_get_themes( array( 'errors' => null ) ) as $stylesheet => $theme ) {
				$themes[ $stylesheet ] = array(
					'name'     => $theme->get( 'Name' ),
					'version'  => (string) $theme->get( 'Version' ),
					'root'     => wp_normalize_path( $theme->get_theme_root() ),
					'verified' => false,
				);
				$queue[]               = array( 'theme', $stylesheet );
			}
			self::$state['components'] = array(
				'plugins' => $plugins,
				'themes'  => $themes,
			);
			self::$state['prep']       = $queue;
			self::$state['roots']      = WPAV_Utils::scan_roots();
			return;
		}

		while ( self::$state['prep'] && ! self::out_of_time() ) {
			list( $kind, $slug )    = array_shift( self::$state['prep'] );
			self::$state['current'] = 'core' === $kind ? 'WordPress core' : $slug;
			if ( 'core' === $kind ) {
				$sums                   = WPAV_Integrity::core_checksums( true );
				self::$state['core_ok'] = is_array( $sums ) && count( $sums ) > 100;
				if ( ! self::$state['core_ok'] ) {
					self::$state['notes'][] = __( 'Official WordPress core checksums could not be downloaded; core files were checked by content only.', 'wpav' );
				}
			} elseif ( 'plugin' === $kind ) {
				$p    = self::$state['components']['plugins'][ $slug ];
				$data = $p['single'] ? false : WPAV_Integrity::plugin_checksums( $slug, $p['version'] );
				self::$state['components']['plugins'][ $slug ]['verified'] = is_array( $data );
				if ( null === $data ) {
					/* translators: %s: plugin name */
					self::$state['notes'][] = sprintf( __( 'Checksums for %s could not be downloaded (network error).', 'wpav' ), $p['name'] );
				}
				if ( is_array( $data ) ) {
					self::check_plugin_directory_status( $slug, $p );
				}
			} else {
				$t    = self::$state['components']['themes'][ $slug ];
				$data = WPAV_Integrity::theme_checksums( $slug, $t['version'] );
				self::$state['components']['themes'][ $slug ]['verified'] = is_array( $data );
			}
		}
		if ( ! self::$state['prep'] ) {
			self::$state['stack']      = array_reverse( self::$state['roots'] );
			self::$state['cur_dir']    = '';
			self::$state['cur_offset'] = 0;
			self::advance();
		}
	}

	/**
	 * Flags plugins that WordPress.org closed (often for security reasons) or abandoned.
	 *
	 * @param string $slug Slug.
	 * @param array  $p    Plugin data.
	 */
	private static function check_plugin_directory_status( $slug, array $p ) {
		$info = WPAV_Integrity::plugin_directory_status( $slug );
		if ( ! $info ) {
			return;
		}
		if ( ! empty( $info['closed'] ) ) {
			self::record(
				array(
					'type'     => 'plugin_closed',
					'severity' => 'high',
					'path'     => 'wp-content/plugins/' . $slug,
					/* translators: %s: plugin name */
					'title'    => sprintf( __( '%s was closed on WordPress.org', 'wpav' ), $p['name'] ),
					'details'  => array(
						'slug'   => $slug,
						'reason' => $info['reason'],
						'date'   => isset( $info['closed_date'] ) ? $info['closed_date'] : '',
						'advice' => __( 'Closed plugins receive no security fixes. Replace it with a maintained alternative and delete it.', 'wpav' ),
					),
				)
			);
		} elseif ( ! empty( $info['last_updated'] ) ) {
			$ts = strtotime( $info['last_updated'] );
			if ( $ts && $ts < time() - 2 * YEAR_IN_SECONDS ) {
				self::record(
					array(
						'type'     => 'plugin_abandoned',
						'severity' => 'low',
						'path'     => 'wp-content/plugins/' . $slug,
						/* translators: 1: plugin name, 2: date */
						'title'    => sprintf( __( '%1$s has not been updated since %2$s', 'wpav' ), $p['name'], gmdate( 'Y-m-d', $ts ) ),
						'details'  => array(
							'slug'         => $slug,
							'last_updated' => $info['last_updated'],
							'advice'       => __( 'Plugins without updates for years may contain unfixed vulnerabilities.', 'wpav' ),
						),
					)
				);
			}
		}
	}

	/* ------------------------------------------------------------------
	 * Phase: files
	 * ------------------------------------------------------------------ */

	/**
	 * Walks the directory tree (iterative, resumable).
	 */
	private static function phase_files() {
		$excluded = WPAV_Settings::excluded_paths();
		$batch    = array();

		while ( ! self::out_of_time() ) {
			if ( '' === self::$state['cur_dir'] ) {
				if ( ! self::$state['stack'] ) {
					break;
				}
				self::$state['cur_dir']    = array_pop( self::$state['stack'] );
				self::$state['cur_offset'] = 0;
				self::$state['counts']['dirs']++;
			}
			$dir     = self::$state['cur_dir'];
			$entries = @scandir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( false === $entries ) {
				self::$state['cur_dir'] = '';
				continue;
			}
			$entries = array_values( array_diff( $entries, array( '.', '..' ) ) );
			$total   = count( $entries );
			$fim     = self::fim_rows_for_dir( $dir );

			for ( $k = self::$state['cur_offset']; $k < $total; $k++ ) {
				$abs = $dir . '/' . $entries[ $k ];
				$rel = WPAV_Utils::rel_path( $abs );
				if ( self::is_excluded( $rel, $excluded ) ) {
					continue;
				}
				if ( is_link( $abs ) ) {
					continue; // Never follow symlinks (loops, other sites).
				}
				if ( is_dir( $abs ) ) {
					continue; // Queued when this directory is finished.
				}
				if ( ! is_file( $abs ) ) {
					continue;
				}
				$row = self::check_file( $abs, $rel, isset( $fim[ md5( $rel ) ] ) ? $fim[ md5( $rel ) ] : null );
				if ( $row ) {
					$batch[] = $row;
				}
				self::$state['cur_offset'] = $k + 1;
				if ( count( $batch ) >= 200 ) {
					self::fim_write( $batch );
					$batch = array();
				}
				if ( self::out_of_time() ) {
					break;
				}
			}
			// Sub-directories are pushed when the directory is finished (deterministic order).
			if ( $k >= $total || self::$state['cur_offset'] >= $total ) {
				foreach ( array_reverse( self::list_subdirs( $dir, $entries, $excluded ) ) as $sub ) {
					self::$state['stack'][] = $sub;
				}
				self::$state['cur_dir']    = '';
				self::$state['cur_offset'] = 0;
			}
		}
		if ( $batch ) {
			self::fim_write( $batch );
		}
		if ( '' === self::$state['cur_dir'] && ! self::$state['stack'] ) {
			update_option( 'wpav_last_file_count', max( 100, (int) self::$state['counts']['files'] ), false );
			self::advance();
		}
	}

	/**
	 * Sub-directories of a directory that should be scanned.
	 *
	 * @param string   $dir      Directory.
	 * @param string[] $entries  Entries.
	 * @param string[] $excluded Exclusions.
	 * @return string[]
	 */
	private static function list_subdirs( $dir, array $entries, array $excluded ) {
		$out = array();
		foreach ( $entries as $name ) {
			$abs = $dir . '/' . $name;
			if ( ! is_dir( $abs ) || is_link( $abs ) ) {
				continue;
			}
			$rel = WPAV_Utils::rel_path( $abs );
			if ( self::is_excluded( $rel, $excluded ) ) {
				continue;
			}
			// Other WordPress installs / unrelated folders in the root are optional.
			if ( ! WPAV_Settings::get( 'scan_extra_dirs' ) && false === strpos( $rel, '/' ) && ! WPAV_Utils::is_absolute( $rel ) && ! in_array( $rel, self::wp_top_dirs(), true ) ) {
				continue;
			}
			// WPAV's own quarantine folder holds encrypted files only.
			if ( 0 === strpos( wp_normalize_path( $abs ), WPAV_Quarantine::dir() ) ) {
				continue;
			}
			$out[] = $abs;
		}
		return $out;
	}

	/**
	 * Top-level folders of the WordPress root that belong to WordPress.
	 *
	 * @return string[]
	 */
	private static function wp_top_dirs() {
		static $dirs = null;
		if ( null === $dirs ) {
			$dirs    = array( 'wp-admin', 'wp-includes', 'wp-content' );
			$uploads = wp_upload_dir( null, false );
			foreach ( array( WP_CONTENT_DIR, WP_PLUGIN_DIR, WPMU_PLUGIN_DIR, $uploads['basedir'], get_theme_root() ) as $dir ) {
				$rel = WPAV_Utils::rel_path( $dir );
				if ( ! WPAV_Utils::is_absolute( $rel ) ) {
					$dirs[] = strtok( $rel, '/' );
				}
			}
			$dirs = array_unique( $dirs );
		}
		return $dirs;
	}

	/**
	 * Whether a relative path matches an exclusion pattern.
	 *
	 * @param string   $rel      Relative path.
	 * @param string[] $patterns Patterns (fnmatch, matched against the path and its parents).
	 * @return bool
	 */
	public static function is_excluded( $rel, array $patterns ) {
		foreach ( $patterns as $pattern ) {
			if ( $rel === $pattern || 0 === strpos( $rel, $pattern . '/' ) ) {
				return true;
			}
			if ( 0 === strpos( $pattern, '*/' ) ) {
				$tail = substr( $pattern, 2 );
				if ( $rel === $tail || 0 === strpos( $rel, $tail . '/' ) ) {
					return true;
				}
			}
			if ( false !== strpbrk( $pattern, '*?[' ) && function_exists( 'fnmatch' ) && ( fnmatch( $pattern, $rel ) || fnmatch( $pattern . '/*', $rel ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether an extension is executed as PHP by common server setups.
	 *
	 * @param string $ext Extension (lower case).
	 * @return bool
	 */
	public static function is_php_ext( $ext ) {
		return in_array( strtolower( (string) $ext ), self::PHP_EXT, true );
	}

	/**
	 * Classifies a relative path.
	 *
	 * @param string $rel  Relative path.
	 * @param array  $comp Components (from state).
	 * @return array { area, component, sub, version, verified }
	 */
	public static function classify( $rel, array $comp = array() ) {
		static $prefix = null;
		if ( null === $prefix ) {
			$uploads = wp_upload_dir( null, false );
			$prefix  = array(
				'plugins' => WPAV_Utils::rel_path( WP_PLUGIN_DIR ) . '/',
				'mu'      => WPAV_Utils::rel_path( WPMU_PLUGIN_DIR ) . '/',
				'content' => WPAV_Utils::rel_path( WP_CONTENT_DIR ) . '/',
				'uploads' => WPAV_Utils::rel_path( $uploads['basedir'] ) . '/',
				'themes'  => WPAV_Utils::rel_path( get_theme_root() ) . '/',
			);
		}
		$plugins_rel = $prefix['plugins'];
		$mu_rel      = $prefix['mu'];
		$content_rel = $prefix['content'];
		$uploads_rel = $prefix['uploads'];
		$out         = array(
			'area'      => 'other',
			'component' => '',
			'sub'       => '',
			'version'   => '',
			'verified'  => false,
		);

		if ( 0 === strpos( $rel, $plugins_rel ) ) {
			$sub  = substr( $rel, strlen( $plugins_rel ) );
			$slug = false === strpos( $sub, '/' ) ? preg_replace( '/\.php$/', '', $sub ) : strtok( $sub, '/' );
			$out  = array(
				'area'      => 'plugin',
				'component' => $slug,
				'sub'       => false === strpos( $sub, '/' ) ? $sub : substr( $sub, strlen( $slug ) + 1 ),
				'version'   => isset( $comp['plugins'][ $slug ] ) ? $comp['plugins'][ $slug ]['version'] : '',
				'verified'  => ! empty( $comp['plugins'][ $slug ]['verified'] ),
			);
			if ( false === strpos( $sub, '/' ) && ! isset( $comp['plugins'][ $slug ] ) ) {
				$out['area'] = 'plugins_root';
			}
			return $out;
		}
		if ( 0 === strpos( $rel, $mu_rel ) ) {
			$out['area'] = 'mu_plugin';
			$out['sub']  = substr( $rel, strlen( $mu_rel ) );
			return $out;
		}
		if ( 0 === strpos( $rel, $uploads_rel ) ) {
			$out['area'] = 'uploads';
			$out['sub']  = substr( $rel, strlen( $uploads_rel ) );
			return $out;
		}
		foreach ( (array) ( isset( $comp['themes'] ) ? $comp['themes'] : array() ) as $slug => $theme ) {
			$theme_rel = WPAV_Utils::rel_path( $theme['root'] . '/' . $slug ) . '/';
			if ( 0 === strpos( $rel, $theme_rel ) ) {
				return array(
					'area'      => 'theme',
					'component' => $slug,
					'sub'       => substr( $rel, strlen( $theme_rel ) ),
					'version'   => $theme['version'],
					'verified'  => ! empty( $theme['verified'] ),
				);
			}
		}
		$themes_rel = $prefix['themes'];
		if ( 0 === strpos( $rel, $themes_rel ) ) {
			$sub         = substr( $rel, strlen( $themes_rel ) );
			$out['area'] = false === strpos( $sub, '/' ) ? 'themes_root' : 'theme';
			if ( 'theme' === $out['area'] ) {
				$out['component'] = strtok( $sub, '/' );
				$out['sub']       = substr( $sub, strlen( $out['component'] ) + 1 );
			}
			return $out;
		}
		if ( 0 === strpos( $rel, $content_rel ) ) {
			$out['area'] = false === strpos( substr( $rel, strlen( $content_rel ) ), '/' ) ? 'content_root' : 'content';
			$out['sub']  = substr( $rel, strlen( $content_rel ) );
			return $out;
		}
		if ( 0 === strpos( $rel, 'wp-admin/' ) || 0 === strpos( $rel, 'wp-includes/' ) ) {
			$out['area'] = 'core';
			return $out;
		}
		if ( false === strpos( $rel, '/' ) ) {
			$out['area'] = 'root';
		}
		return $out;
	}

	/**
	 * Checks one file. Returns its FIM row.
	 *
	 * @param string     $abs Absolute path.
	 * @param string     $rel Relative path.
	 * @param array|null $fim Previous FIM row.
	 * @return array|null
	 */
	private static function check_file( $abs, $rel, $fim ) {
		$c = &self::$state['counts'];
		$c['files']++;
		self::$state['current'] = $rel;

		$size  = (int) @filesize( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$mtime = (int) @filemtime( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$c['bytes'] += $size;
		$base  = basename( $rel );
		$ext   = strtolower( pathinfo( $base, PATHINFO_EXTENSION ) );
		$cls   = self::classify( $rel, self::$state['components'] );
		$area  = $cls['area'];

		// WPAV verifies itself against its own manifest.
		if ( 0 === strpos( wp_normalize_path( $abs ), wp_normalize_path( WPAV_DIR ) ) ) {
			self::check_self_file( $abs, $rel );
			return null;
		}

		$is_php_ext = self::is_php_ext( $ext );
		$is_media   = in_array( $ext, self::MEDIA_EXT, true );
		$max_bytes  = (int) WPAV_Settings::get( 'max_file_size_mb' ) * MB_IN_BYTES;

		// ---------------------------------------------------------------- Read
		$content = null;
		$partial = false;
		if ( $is_media && $size > 64 * KB_IN_BYTES ) {
			$content = self::read_head_tail( $abs, $size );
			$partial = true;
		} elseif ( $size <= $max_bytes ) {
			$content = @file_get_contents( $abs ); // phpcs:ignore
			if ( false === $content ) {
				$c['skipped']++;
				self::report_unreadable( $rel, $base, $ext, $area );
				return null;
			}
		} else {
			$content = self::read_head_tail( $abs, $size );
			$partial = true;
		}

		$sha256 = $partial ? '' : hash( 'sha256', $content );
		$md5    = null;
		// A file read only in part is still verified where official checksums exist
		// (WordPress 7 ships core files over 10 MB): its hashes are computed in chunks.
		if ( $partial && $size <= self::STREAM_HASH_MAX && self::has_reference( $rel, $cls ) ) {
			$hashes = self::stream_hashes( $abs );
			if ( $hashes ) {
				list( $md5, $sha256 ) = $hashes;
			}
		}
		$row = array(
			'path'   => $rel,
			'sha256' => $sha256,
			'size'   => $size,
			'mtime'  => $mtime,
		);

		// ---------------------------------------------------------------- Integrity
		$verified = false;
		if ( ! $partial || null !== $md5 ) {
			$verified = self::check_integrity( $rel, $cls, $partial ? null : $content, $sha256, $is_php_ext, $md5 );
			if ( true === $verified ) {
				$c['verified']++;
				return $row; // Official, unmodified file: nothing else to check.
			}
		}
		if ( $partial && ! $is_media ) {
			$c['skipped']++; // Too big to analyse in full: only its beginning and end are checked.
		}

		// ---------------------------------------------------------------- Content
		$has_php = $is_php_ext || WPAV_Code_Analyzer::contains_php( $content );
		if ( $is_php_ext ) {
			$c['php']++;
		}
		$targets = WPAV_Signatures::targets_for( $rel, $has_php && ! $is_media );
		if ( $has_php && $is_media ) {
			$targets[] = 'php';
		}
		$hits     = $targets ? WPAV_Signatures::match( $content, $targets ) : WPAV_Signatures::match( $content, array( 'any' ) );
		$analysis = array(
			'score'   => 0,
			'reasons' => array(),
		);
		if ( $has_php && ! $partial ) {
			$analysis = WPAV_Code_Analyzer::analyze( $content );
		} elseif ( in_array( 'js', $targets, true ) && ! $partial ) {
			$analysis = WPAV_Code_Analyzer::analyze_js( $content );
		}
		$name_score = self::name_score( $rel, $base, $ext, $cls );
		if ( $name_score ) {
			$analysis['score']    += $name_score[0];
			$analysis['reasons'][] = array(
				'rule'   => 'file_name',
				'text'   => $name_score[1],
				'line'   => 0,
				'weight' => $name_score[0],
			);
		}
		$sig_score = 0;
		foreach ( $hits as $hit ) {
			$sig_score = max( $sig_score, $hit['score'] );
		}
		$score = (int) min( 100, max( $sig_score, $analysis['score'] ) + ( $sig_score && $analysis['score'] ? 10 : 0 ) );

		$evidence = array(
			'area'       => $area,
			'component'  => $cls['component'],
			'sub'        => $cls['sub'],
			'version'    => $cls['version'],
			'size'       => $size,
			'mtime'      => $mtime,
			'score'      => $score,
			'signatures' => $hits,
			'reasons'    => $analysis['reasons'],
			'obfuscated' => ! empty( $analysis['obfuscated'] ),
		);

		// ---------------------------------------------------------------- Decide what to report
		$is_htaccess = '.htaccess' === strtolower( $base );
		$is_ini      = in_array( strtolower( $base ), array( '.user.ini', 'php.ini' ), true );

		// A. Signature hits.
		if ( $hits ) {
			$top  = $hits[0];
			$type = 'malware';
			if ( $is_htaccess || $is_ini ) {
				$type = 'htaccess';
			}
			$sev  = $top['sev'];
			$auto = false;
			foreach ( $hits as $hit ) {
				$sev  = WPAV_Utils::max_severity( $sev, $hit['sev'] );
				$auto = $auto || $hit['auto'];
			}
			$evidence['auto'] = $auto;
			if ( is_array( $verified ) && in_array( $verified['type'], array( 'core_modified', 'plugin_modified', 'theme_modified' ), true ) ) {
				// Infected official file: keep the integrity type so the original can be restored.
				$finding              = $verified;
				$finding['severity']  = WPAV_Utils::max_severity( $finding['severity'], $sev );
				$finding['file_hash'] = $sha256;
				/* translators: 1: finding title, 2: signature name */
				$finding['title']   = sprintf( __( '%1$s, contains malicious code (%2$s)', 'wpav' ), $verified['title'], $top['name'] );
				$finding['details'] = array_merge( $evidence, $verified['details'] );
				$finding['ai']      = self::wants_ai( $verified['type'], $score, $has_php );
				self::record( $finding );
				return $row;
			}
			self::record(
				array(
					'type'      => $type,
					'severity'  => $sev,
					'path'      => $rel,
					'file_hash' => $sha256,
					/* translators: %s: signature name */
					'title'     => sprintf( __( 'Malicious code: %s', 'wpav' ), $top['name'] ),
					'details'   => $evidence,
					'ai'        => ! $auto || 'critical' !== $sev,
				)
			);
			return $row;
		}

		// B. PHP files in uploads.
		if ( 'uploads' === $area && $is_php_ext && ! in_array( $base, array( 'index.php' ), true ) ) {
			self::record(
				array(
					'type'      => 'php_in_uploads',
					'severity'  => WPAV_Utils::severity_from_score( $score, 'high' ),
					'path'      => $rel,
					'file_hash' => $sha256,
					'title'     => __( 'PHP file in the uploads folder', 'wpav' ),
					'details'   => $evidence,
					'ai'        => true,
				)
			);
			return $row;
		}
		if ( 'uploads' === $area && 'index.php' === $base && $score >= 10 ) {
			self::record(
				array(
					'type'      => 'php_in_uploads',
					'severity'  => WPAV_Utils::severity_from_score( $score, 'medium' ),
					'path'      => $rel,
					'file_hash' => $sha256,
					'title'     => __( 'Suspicious index.php in the uploads folder', 'wpav' ),
					'details'   => $evidence,
					'ai'        => true,
				)
			);
			return $row;
		}

		// C. PHP code hidden in a non-PHP file.
		if ( $has_php && ! $is_php_ext && ! $is_htaccess && ! $is_ini ) {
			$is_image = in_array( $ext, self::IMAGE_EXT, true );
			$docs     = in_array( $ext, array( 'txt', 'md', 'html', 'htm', 'json', 'xml', 'pot', 'po', 'css', 'scss', 'less', 'js', 'map', 'yml', 'yaml', 'twig', 'tpl', 'mustache', 'dist', 'stub', 'example', 'sample', 'bak', 'orig' ), true );
			if ( $is_image || 'uploads' === $area || ( ! $docs && in_array( $area, array( 'root', 'content_root', 'core' ), true ) ) ) {
				$evidence['auto'] = $is_image && ! $partial ? true : false;
				self::record(
					array(
						'type'      => 'hidden_php',
						'severity'  => $is_image ? 'critical' : WPAV_Utils::severity_from_score( $score, 'high' ),
						'path'      => $rel,
						'file_hash' => $sha256,
						/* translators: %s: extension */
						'title'     => sprintf( __( 'PHP code hidden in a .%s file', 'wpav' ), $ext ? $ext : '?' ),
						'details'   => $evidence,
						'ai'        => ! $is_image,
					)
				);
				return $row;
			}
		}

		// D. Unknown or modified files in verified components (handled in check_integrity) - here: unverified content.
		if ( is_array( $verified ) ) {
			// check_integrity() returned a finding description (modified/unknown).
			$finding              = $verified;
			$finding['file_hash'] = $sha256;
			$finding['details']   = array_merge( $evidence, $finding['details'] );
			if ( $score >= 35 ) {
				$finding['severity'] = WPAV_Utils::max_severity( $finding['severity'], WPAV_Utils::severity_from_score( $score ) );
			}
			$finding['ai'] = self::wants_ai( $finding['type'], $score, $has_php );
			self::record( $finding );
			return $row;
		}

		// E. Must-use plugins and drop-ins.
		if ( 'mu_plugin' === $area && $has_php ) {
			self::record(
				array(
					'type'      => 'mu_plugin',
					'severity'  => WPAV_Utils::severity_from_score( $score, 'low' ),
					'path'      => $rel,
					'file_hash' => $sha256,
					'title'     => __( 'Must-use plugin (always active, hidden from the Plugins screen)', 'wpav' ),
					'details'   => $evidence,
					'ai'        => true,
				)
			);
			return $row;
		}
		if ( 'content_root' === $area && in_array( $base, self::DROPINS, true ) ) {
			self::record(
				array(
					'type'      => 'dropin',
					'severity'  => WPAV_Utils::severity_from_score( $score, 'info' ),
					'path'      => $rel,
					'file_hash' => $sha256,
					/* translators: %s: file name */
					'title'     => sprintf( __( 'Drop-in %s replaces part of WordPress', 'wpav' ), $base ),
					'details'   => $evidence,
					'ai'        => $score >= 10,
				)
			);
			return $row;
		}

		// F. Unknown PHP at the top of wp-content, plugins/ or themes/.
		if ( $is_php_ext && in_array( $area, array( 'content_root', 'plugins_root', 'themes_root' ), true ) && 'index.php' !== $base ) {
			self::record(
				array(
					'type'      => 'suspicious_file',
					'severity'  => WPAV_Utils::severity_from_score( $score, 'medium' ),
					'path'      => $rel,
					'file_hash' => $sha256,
					'title'     => __( 'Unexpected PHP file in a WordPress system folder', 'wpav' ),
					'details'   => $evidence,
					'ai'        => true,
				)
			);
			return $row;
		}

		// G. .htaccess / ini handled by signatures; plain ones are fine.

		// H. Code analysis alone.
		if ( $score >= 35 ) {
			self::record(
				array(
					'type'      => 'suspicious_file',
					'severity'  => WPAV_Utils::severity_from_score( $score ),
					'path'      => $rel,
					'file_hash' => $sha256,
					'title'     => $has_php ? __( 'Suspicious PHP code', 'wpav' ) : __( 'Suspicious code', 'wpav' ),
					'details'   => $evidence,
					'ai'        => true,
				)
			);
			return $row;
		}

		// I. File integrity monitoring (new/changed since the last scan).
		if ( ! $partial && $fim && get_option( self::FIM_READY ) && ( $has_php || in_array( $ext, array( 'js', 'htaccess', 'ini' ), true ) || $is_htaccess || $is_ini ) ) {
			if ( $fim['sha256'] && $fim['sha256'] !== $sha256 && ! self::component_updated( $cls ) ) {
				self::record(
					array(
						'type'      => 'changed_file',
						'severity'  => $has_php ? WPAV_Utils::severity_from_score( $score, 'medium' ) : 'low',
						'path'      => $rel,
						'file_hash' => $sha256,
						'title'     => $has_php ? __( 'PHP file changed since the last scan', 'wpav' ) : __( 'File changed since the last scan', 'wpav' ),
						'details'   => array_merge( $evidence, array( 'previous_sha256' => $fim['sha256'] ) ),
						'ai'        => $has_php && $score >= 10,
					)
				);
			}
		} elseif ( ! $partial && ! $fim && get_option( self::FIM_READY ) && $has_php && 'uploads' !== $area && ! self::component_updated( $cls ) && ! self::component_new( $cls ) ) {
			self::record(
				array(
					'type'      => 'new_file',
					'severity'  => WPAV_Utils::severity_from_score( $score, 'medium' ),
					'path'      => $rel,
					'file_hash' => $sha256,
					'title'     => __( 'New PHP file appeared since the last scan', 'wpav' ),
					'details'   => $evidence,
					'ai'        => $score >= 10 || in_array( $area, array( 'root', 'core', 'content_root', 'content' ), true ),
				)
			);
		}
		return $row;
	}

	/**
	 * Integrity check against official checksums.
	 *
	 * @param string $rel        Relative path.
	 * @param array  $cls        Classification.
	 * @param string|null $content    Content, or null when the file was too big to load (hashes given).
	 * @param string      $sha256     SHA-256.
	 * @param bool        $is_php_ext Whether PHP.
	 * @param string|null $md5        MD5 when already computed.
	 * @return bool|array True = verified original, false = no reference, array = finding.
	 */
	private static function check_integrity( $rel, array $cls, $content, $sha256, $is_php_ext, $md5 = null ) {
		$area = $cls['area'];
		$md5  = null !== $md5 ? $md5 : md5( (string) $content );

		if ( ( 'core' === $area || 'root' === $area || in_array( $rel, WPAV_Integrity::CORE_CONTENT_KEEP, true ) ) && self::$state['core_ok'] ) {
			$sums = WPAV_Integrity::core_checksums( false );
			if ( isset( $sums[ $rel ] ) ) {
				if ( WPAV_Integrity::in_hashes( $md5, $sums[ $rel ] ) ) {
					return true;
				}
				self::$state['mismatch']++;
				return array(
					'type'     => 'core_modified',
					'severity' => $is_php_ext ? 'high' : 'medium',
					'path'     => $rel,
					/* translators: %s: file */
					'title'    => sprintf( __( 'WordPress core file was modified: %s', 'wpav' ), $rel ),
					'details'  => array(
						'area'     => 'core',
						'expected' => array( 'md5' => $sums[ $rel ] ),
						'version'  => get_bloginfo( 'version' ),
					),
				);
			}
			if ( 'core' === $area ) {
				if ( ! $is_php_ext ) {
					return false; // Unknown non-PHP files in core folders: content checks only.
				}
				return array(
					'type'     => 'core_unknown',
					'severity' => 'high',
					'path'     => $rel,
					'title'    => __( 'Unknown PHP file inside WordPress core folders', 'wpav' ),
					'details'  => array( 'area' => 'core' ),
				);
			}
			if ( 'root' === $area && $is_php_ext && 'wp-config.php' !== $rel ) {
				return array(
					'type'     => 'core_unknown',
					'severity' => 'medium',
					'path'     => $rel,
					'title'    => __( 'Unknown PHP file in the WordPress root folder', 'wpav' ),
					'details'  => array( 'area' => 'root' ),
				);
			}
			return false;
		}

		if ( ( 'plugin' === $area || 'theme' === $area ) && $cls['verified'] && '' !== $cls['sub'] ) {
			$data = 'plugin' === $area ? WPAV_Integrity::plugin_checksums( $cls['component'], $cls['version'] ) : WPAV_Integrity::theme_checksums( $cls['component'], $cls['version'] );
			if ( ! is_array( $data ) ) {
				return false;
			}
			$files = $data['files'];
			$key   = $area . ':' . $cls['component'];
			if ( ! isset( self::$state['cmp'][ $key ] ) ) {
				self::$state['cmp'][ $key ] = array(
					'files' => 0,
					'bad'   => 0,
				);
			}
			if ( isset( $files[ $cls['sub'] ] ) ) {
				self::$state['cmp'][ $key ]['files']++;
				$expected = $files[ $cls['sub'] ];
				$ok       = ! empty( $expected['sha256'] ) ? WPAV_Integrity::in_hashes( $sha256, $expected['sha256'] ) : WPAV_Integrity::in_hashes( $md5, $expected['md5'] );
				if ( $ok ) {
					return true;
				}
				// Line-ending conversions (FTP in ASCII mode) are not tampering.
				if ( null !== $content ) {
					$normalized = str_replace( "\r\n", "\n", $content );
					if ( $normalized !== $content && WPAV_Integrity::hash_matches( $normalized, $expected ) ) {
						return true;
					}
				}
				self::$state['cmp'][ $key ]['bad']++;
				$name = 'plugin' === $area ? self::$state['components']['plugins'][ $cls['component'] ]['name'] : self::$state['components']['themes'][ $cls['component'] ]['name'];
				return array(
					'type'     => $area . '_modified',
					'severity' => $is_php_ext ? 'high' : 'low',
					'path'     => $rel,
					/* translators: 1: plugin/theme name, 2: file */
					'title'    => sprintf( __( '%1$s: file differs from the official version (%2$s)', 'wpav' ), $name, $cls['sub'] ),
					'details'  => array(
						'area'      => $area,
						'component' => $cls['component'],
						'version'   => $cls['version'],
						'sub'       => $cls['sub'],
						'expected'  => $expected,
					),
				);
			}
			if ( ! $is_php_ext ) {
				return false;
			}
			$name = 'plugin' === $area ? self::$state['components']['plugins'][ $cls['component'] ]['name'] : self::$state['components']['themes'][ $cls['component'] ]['name'];
			return array(
				'type'     => $area . '_unknown',
				'severity' => 'medium',
				'path'     => $rel,
				/* translators: 1: plugin/theme name */
				'title'    => sprintf( __( '%s: PHP file that is not part of the official version', 'wpav' ), $name ),
				'details'  => array(
					'area'      => $area,
					'component' => $cls['component'],
					'version'   => $cls['version'],
					'sub'       => $cls['sub'],
				),
			);
		}
		return false;
	}

	/**
	 * Whether a finding type should get an AI second opinion.
	 *
	 * @param string $type    Type.
	 * @param int    $score   Score.
	 * @param bool   $has_php Whether PHP.
	 * @return bool
	 */
	private static function wants_ai( $type, $score, $has_php ) {
		if ( ! $has_php ) {
			return $score >= 35;
		}
		if ( in_array( $type, array( 'core_modified', 'plugin_modified', 'theme_modified' ), true ) ) {
			// Restoring the official file is safe; ask Claude only when nothing is restored automatically.
			$mode = WPAV_Settings::get( 'remediation_mode' );
			if ( 'monitor' === $mode ) {
				return true;
			}
			return 'core_modified' === $type ? ! WPAV_Settings::get( 'auto_restore_core' ) : ! WPAV_Settings::get( 'auto_restore_plugins' );
		}
		return true;
	}

	/**
	 * Extra risk for suspicious file names.
	 *
	 * @param string $rel  Path.
	 * @param string $base Name.
	 * @param string $ext  Extension.
	 * @param array  $cls  Classification.
	 * @return array|null [ score, text ]
	 */
	private static function name_score( $rel, $base, $ext, array $cls ) {
		$lower = strtolower( $base );
		if ( ! self::is_php_ext( $ext ) ) {
			if ( preg_match( '/\.(?:php\d?|phtml)\.(?:jpe?g|png|gif|ico|txt|zip)$/i', $lower ) ) {
				return array( 30, __( 'Double extension used to disguise a PHP file', 'wpav' ) );
			}
			if ( 'ico' === $ext && preg_match( '/^\.[a-z0-9]{6,12}\.ico$/i', $base ) ) {
				return array( 30, __( 'Hidden .ico file (classic malware loader)', 'wpav' ) );
			}
			return null;
		}
		$in_component = in_array( $cls['area'], array( 'plugin', 'theme' ), true );
		if ( ( in_array( $lower, self::BAD_NAMES, true ) && 'core' !== $cls['area'] ) || ( ! $in_component && 'core' !== $cls['area'] && in_array( $lower, self::BAD_NAMES_LOOSE, true ) ) ) {
			return array( 20, __( 'File name used by known malware', 'wpav' ) );
		}
		if ( '.' === $base[0] ) {
			return array( 20, __( 'Hidden PHP file (name starts with a dot)', 'wpav' ) );
		}
		$core_names = array( 'wp-load.php', 'wp-login.php', 'wp-config.php', 'wp-settings.php', 'wp-blog-header.php', 'wp-cron.php', 'xmlrpc.php' );
		if ( in_array( $lower, $core_names, true ) && 'root' !== $cls['area'] ) {
			return array( 30, __( 'Copy of a WordPress core file name outside the root folder', 'wpav' ) );
		}
		$stem = pathinfo( $lower, PATHINFO_FILENAME );
		if ( preg_match( '/^[a-z0-9]{8,}$/', $stem ) && preg_match( '/\d/', $stem ) && preg_match( '/[a-z]/', $stem ) && ! preg_match( '/[aeiou]{1}[a-z]*[aeiou]/', $stem ) ) {
			return array( 10, __( 'Random-looking file name', 'wpav' ) );
		}
		return null;
	}

	/**
	 * Head and tail of a large file (enough to spot PHP hidden in media).
	 *
	 * @param string $abs  Path.
	 * @param int    $size Size.
	 * @return string
	 */
	private static function read_head_tail( $abs, $size ) {
		$fh = @fopen( $abs, 'rb' ); // phpcs:ignore
		if ( ! $fh ) {
			return '';
		}
		$head = (string) fread( $fh, 8192 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
		$tail = '';
		if ( $size > 16384 ) {
			fseek( $fh, -8192, SEEK_END );
			$tail = (string) fread( $fh, 8192 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
		}
		fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		return $head . "\n" . $tail;
	}

	/**
	 * Whether official checksums exist for a file (WordPress core, or a
	 * plugin or theme from WordPress.org), so it can be verified.
	 *
	 * @param string $rel Relative path.
	 * @param array  $cls Classification.
	 * @return bool
	 */
	private static function has_reference( $rel, array $cls ) {
		$area = $cls['area'];
		if ( 'core' === $area || 'root' === $area || in_array( $rel, WPAV_Integrity::CORE_CONTENT_KEEP, true ) ) {
			if ( ! self::$state['core_ok'] ) {
				return false;
			}
			$sums = WPAV_Integrity::core_checksums( false );
			return is_array( $sums ) && isset( $sums[ $rel ] );
		}
		return ( 'plugin' === $area || 'theme' === $area ) && $cls['verified'] && '' !== $cls['sub'];
	}

	/**
	 * MD5 and SHA-256 of a file, read in 1 MB pieces so even very large files
	 * never have to fit in memory.
	 *
	 * @param string $abs Path.
	 * @return string[]|null array( md5, sha256 ), or null when the file cannot be read.
	 */
	private static function stream_hashes( $abs ) {
		$fh = @fopen( $abs, 'rb' ); // phpcs:ignore
		if ( ! $fh ) {
			return null;
		}
		$md5 = hash_init( 'md5' );
		$sha = hash_init( 'sha256' );
		while ( ! feof( $fh ) ) {
			$chunk = fread( $fh, MB_IN_BYTES ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
			if ( false === $chunk ) {
				fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
				return null;
			}
			hash_update( $md5, $chunk );
			hash_update( $sha, $chunk );
		}
		fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		return array( hash_final( $md5 ), hash_final( $sha ) );
	}

	/**
	 * Whether the component of a file changed version since the last scan.
	 *
	 * @param array $cls Classification.
	 * @return bool
	 */
	private static function component_updated( array $cls ) {
		if ( ! in_array( $cls['area'], array( 'plugin', 'theme' ), true ) || ! $cls['component'] ) {
			return false;
		}
		$known = get_option( self::COMPONENTS, array() );
		$key   = $cls['area'] . 's';
		return isset( $known[ $key ][ $cls['component'] ] ) && $known[ $key ][ $cls['component'] ] !== $cls['version'];
	}

	/**
	 * Whether the component of a file was installed since the last scan.
	 *
	 * @param array $cls Classification.
	 * @return bool
	 */
	private static function component_new( array $cls ) {
		if ( ! in_array( $cls['area'], array( 'plugin', 'theme' ), true ) || ! $cls['component'] ) {
			return false;
		}
		$known = get_option( self::COMPONENTS, array() );
		$key   = $cls['area'] . 's';
		return $known && ! isset( $known[ $key ][ $cls['component'] ] );
	}

	/**
	 * A file that cannot be opened cannot be checked. PHP code, server
	 * configuration files and anything in the uploads folder are reported so
	 * the owner can have them looked at; every unreadable file is counted in
	 * the scan notes.
	 *
	 * @param string $rel  Relative path.
	 * @param string $base File name.
	 * @param string $ext  Extension (lower case).
	 * @param string $area Area from classify().
	 */
	private static function report_unreadable( $rel, $base, $ext, $area ) {
		self::$state['unreadable'] = ( isset( self::$state['unreadable'] ) ? (int) self::$state['unreadable'] : 0 ) + 1;
		$config = in_array( strtolower( $base ), array( '.htaccess', '.user.ini', 'php.ini' ), true );
		if ( ! self::is_php_ext( $ext ) && ! $config && 'uploads' !== $area ) {
			return;
		}
		self::record(
			array(
				'type'     => 'suspicious_file',
				'severity' => 'medium',
				'path'     => $rel,
				'title'    => __( 'File could not be read, so it was not checked', 'wpav' ),
				'details'  => array(
					'area'       => $area,
					'unreadable' => true,
					'reason'     => __( 'WPAV could not open this file. Either its file permissions block the web server, or another security program on the server has locked it (some antivirus programs lock files they consider dangerous).', 'wpav' ),
					'advice'     => __( 'Ask your hosting company to check this file. If you do not recognise it, have it deleted.', 'wpav' ),
				),
			)
		);
	}

	/**
	 * WPAV's own files must match the shipped manifest.
	 *
	 * @param string $abs Path.
	 * @param string $rel Relative path.
	 */
	private static function check_self_file( $abs, $rel ) {
		static $manifest = null;
		if ( null === $manifest ) {
			$file     = WPAV_DIR . 'data/manifest.json';
			$data     = is_readable( $file ) ? json_decode( (string) file_get_contents( $file ), true ) : null; // phpcs:ignore
			$manifest = is_array( $data ) && isset( $data['files'] ) ? $data['files'] : array();
		}
		if ( ! $manifest ) {
			return;
		}
		$sub = substr( wp_normalize_path( $abs ), strlen( wp_normalize_path( WPAV_DIR ) ) );
		if ( 'data/manifest.json' === $sub ) {
			return;
		}
		$content = (string) @file_get_contents( $abs ); // phpcs:ignore
		$ext     = strtolower( pathinfo( $sub, PATHINFO_EXTENSION ) );
		if ( isset( $manifest[ $sub ] ) ) {
			if ( hash_equals( $manifest[ $sub ], hash( 'sha256', $content ) ) ) {
				return;
			}
			// The manifest stores text files with LF line endings (tools/build.py);
			// a CRLF checkout of the same file is not a modification. Binary files
			// (PNG headers contain CRLF bytes) are compared byte for byte.
			$text = array( 'php', 'js', 'css', 'json', 'txt', 'md', 'svg', 'pot' );
			if ( in_array( $ext, $text, true ) && false !== strpos( $content, "\r\n" )
				&& hash_equals( $manifest[ $sub ], hash( 'sha256', str_replace( "\r\n", "\n", $content ) ) ) ) {
				return;
			}
		}
		if ( ! isset( $manifest[ $sub ] ) && ! self::is_php_ext( $ext ) && 'languages' === strtok( $sub, '/' ) ) {
			return; // Translation files added by the site owner.
		}
		self::record(
			array(
				'type'      => 'self_modified',
				'severity'  => self::is_php_ext( $ext ) ? 'critical' : 'medium',
				'path'      => $rel,
				'file_hash' => hash( 'sha256', $content ),
				'title'     => isset( $manifest[ $sub ] ) ? __( 'A WPAV file was modified', 'wpav' ) : __( 'Unknown file inside the WPAV plugin folder', 'wpav' ),
				'details'   => array(
					'area'   => 'self',
					'advice' => __( 'Reinstall WPAV from the original ZIP file.', 'wpav' ),
				),
				'ai'        => self::is_php_ext( $ext ),
			)
		);
	}

	/* ------------------------------------------------------------------
	 * File integrity monitoring storage
	 * ------------------------------------------------------------------ */

	/**
	 * Previous rows for the files in a directory, keyed by path hash.
	 *
	 * @param string $dir Absolute directory.
	 * @return array
	 */
	private static function fim_rows_for_dir( $dir ) {
		global $wpdb;
		$table = $wpdb->prefix . 'wpav_files';
		$key   = untrailingslashit( WPAV_Utils::rel_path( trailingslashit( $dir ) ) );
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT path_hash, sha256, size, mtime FROM {$table} WHERE dir_hash = %s", md5( $key ) ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$out   = array();
		foreach ( (array) $rows as $row ) {
			$out[ $row['path_hash'] ] = $row;
		}
		return $out;
	}

	/**
	 * Writes FIM rows in one query.
	 *
	 * @param array[] $rows Rows.
	 */
	private static function fim_write( array $rows ) {
		global $wpdb;
		$table  = $wpdb->prefix . 'wpav_files';
		$values = array();
		$args   = array();
		foreach ( $rows as $row ) {
			$values[] = '(%s,%s,%s,%s,%d,%d,%d)';
			$dir = dirname( $row['path'] );
			array_push( $args, md5( $row['path'] ), md5( '.' === $dir ? '' : $dir ), $row['path'], $row['sha256'], $row['size'], $row['mtime'], self::$state['id'] );
		}
		$sql = "REPLACE INTO {$table} (path_hash, dir_hash, path, sha256, size, mtime, scan_id) VALUES " . implode( ',', $values ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query( $wpdb->prepare( $sql, $args ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
	}

	/* ------------------------------------------------------------------
	 * Recording findings
	 * ------------------------------------------------------------------ */

	/**
	 * Stores a finding for the current scan (and queues AI when wanted).
	 *
	 * @param array $f Finding (+ 'ai' => bool).
	 * @return array|null Upsert result.
	 */
	public static function record( array $f ) {
		// Outside a scan (hourly checks, guards) findings belong to the latest scan,
		// so the next full scan refreshes them or resolves them when they are gone.
		$in_scan      = ! empty( self::$state['id'] ) && empty( self::$state['done'] );
		$scan_id      = $in_scan ? (int) self::$state['id'] : (int) get_option( self::SEQ, 0 );
		$f['scan_id'] = $scan_id;
		$wants_ai     = ! empty( $f['ai'] );
		unset( $f['ai'] );
		$f['ai_status'] = $wants_ai && WPAV_AI::is_ready() ? 'queued' : 'none';

		$result = WPAV_Findings::upsert( $f );
		if ( ! $result['id'] ) {
			return null;
		}
		if ( $in_scan ) {
			self::$state['counts']['findings']++;
			if ( in_array( $result['state'], array( 'new', 'reinfected' ), true ) ) {
				self::$state['counts']['new']++;
				self::$state['new_ids'][] = $result['id'];
			} elseif ( in_array( $result['state'], array( 'reopened', 'reappeared' ), true ) ) {
				self::$state['counts']['reopened']++;
				self::$state['new_ids'][] = $result['id'];
			}
		}
		// An existing finding that was never analysed (AI was off or over the limit) gets queued now.
		if ( 'new' !== $result['state'] && 'reinfected' !== $result['state'] && 'queued' === $f['ai_status'] ) {
			$existing = WPAV_Findings::get( $result['id'] );
			if ( $existing && in_array( $existing['ai_status'], array( 'none', 'skipped' ), true ) && 'open' === $existing['status'] ) {
				WPAV_Findings::update( $result['id'], array( 'ai_status' => 'queued' ) );
			}
		}
		return $result;
	}

	/* ------------------------------------------------------------------
	 * Other phases
	 * ------------------------------------------------------------------ */

	/**
	 * Missing core files.
	 */
	private static function phase_missing() {
		// wp-config.php may live one folder above WordPress (outside the scanned tree).
		$above = wp_normalize_path( dirname( ABSPATH ) ) . '/wp-config.php';
		if ( ! file_exists( ABSPATH . 'wp-config.php' ) && @is_readable( $above ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			$content = (string) @file_get_contents( $above ); // phpcs:ignore
			$hits    = WPAV_Signatures::match( $content, array( 'php' ) );
			if ( $hits ) {
				self::record(
					array(
						'type'      => 'malware',
						'severity'  => $hits[0]['sev'],
						'path'      => $above,
						'file_hash' => hash( 'sha256', $content ),
						/* translators: %s: signature name */
						'title'     => sprintf( __( 'Malicious code in wp-config.php: %s', 'wpav' ), $hits[0]['name'] ),
						'details'   => array(
							'area'       => 'root',
							'signatures' => $hits,
							'auto'       => false,
						),
						'ai'        => true,
					)
				);
			}
		}
		if ( self::$state['core_ok'] ) {
			$sums    = WPAV_Integrity::core_checksums( false );
			$missing = array();
			$root    = WPAV_Utils::abspath();
			foreach ( (array) $sums as $file => $md5 ) {
				if ( in_array( $file, self::CORE_OPTIONAL, true ) || 0 === strpos( $file, 'wp-content/' ) ) {
					continue;
				}
				if ( ! file_exists( $root . $file ) ) {
					$missing[] = $file;
				}
			}
			if ( $missing ) {
				self::record(
					array(
						'type'     => 'core_missing',
						'severity' => count( $missing ) > 20 ? 'high' : 'medium',
						'path'     => '',
						/* translators: %d: count */
						'title'    => sprintf( _n( '%d WordPress core file is missing', '%d WordPress core files are missing', count( $missing ), 'wpav' ), count( $missing ) ),
						'details'  => array(
							'files'  => array_slice( $missing, 0, 200 ),
							'count'  => count( $missing ),
							'advice' => __( 'Reinstall WordPress from Dashboard → Updates → "Re-install version".', 'wpav' ),
						),
					)
				);
			}
			// Many mismatches at once usually mean a different/partial core version, not malware.
			if ( self::$state['mismatch'] > 40 ) {
				self::record(
					array(
						'type'     => 'core_mass_modified',
						'severity' => 'high',
						'path'     => '',
						/* translators: %d: count */
						'title'    => sprintf( __( '%d core files differ from WordPress %s', 'wpav' ), self::$state['mismatch'], get_bloginfo( 'version' ) ),
						'details'  => array(
							'count'  => self::$state['mismatch'],
							'advice' => __( 'Automatic restore is paused for safety. Reinstall WordPress from Dashboard → Updates, then scan again.', 'wpav' ),
						),
					)
				);
			}
		}
		self::advance();
	}

	/**
	 * User accounts.
	 */
	private static function phase_users() {
		self::$state['current'] = '';
		WPAV_User_Guard::audit( self::$state['id'] );
		self::check_hidden_plugins();
		self::advance();
	}

	/**
	 * Database content.
	 */
	private static function phase_database() {
		$cursor = isset( self::$state['db_cursor'] ) ? self::$state['db_cursor'] : null;
		$cursor = WPAV_DB_Scanner::scan( self::$state['id'], $cursor, self::$deadline );
		if ( null === $cursor ) {
			unset( self::$state['db_cursor'] );
			self::advance();
		} else {
			self::$state['db_cursor'] = $cursor;
		}
	}

	/**
	 * Claude analysis of queued findings.
	 */
	private static function phase_ai() {
		$limit = (int) WPAV_Settings::get( 'ai_max_files_per_scan' );
		if ( ! WPAV_AI::is_ready() || self::$state['ai_count'] >= $limit ) {
			WPAV_Findings::skip_queued_for_scan( self::$state['id'] );
			self::advance();
			return;
		}
		// AI calls are slow: only start one when enough time is left in this step.
		if ( self::$deadline - microtime( true ) < 8 && self::$state['ai_count'] > 0 ) {
			self::$deadline = 0; // Ends the step; the next step continues here.
			return;
		}
		$id = WPAV_Findings::next_ai_queued();
		if ( ! $id ) {
			self::advance();
			return;
		}
		$finding                = WPAV_Findings::get( $id );
		self::$state['current'] = $finding ? $finding['path'] : '';
		self::save( self::$state );
		$result = WPAV_AI::analyze_finding( $id );
		self::$state['ai_count']++;
		if ( ! is_wp_error( $result ) && empty( $result['cached'] ) ) {
			self::$state['counts']['ai_done']++;
			self::$state['counts']['ai_cost'] += isset( $result['cost'] ) ? (float) $result['cost'] : 0;
		}
		if ( is_wp_error( $result ) && in_array( $result->get_error_code(), array( 'wpav_ai_budget', 'wpav_ai_auth', 'wpav_ai_disabled' ), true ) ) {
			self::$state['notes'][] = $result->get_error_message();
			WPAV_Findings::skip_queued_for_scan( self::$state['id'] );
			self::advance();
		}
	}

	/**
	 * Automatic remediation.
	 */
	private static function phase_remediate() {
		$done = WPAV_Remediation::run_auto( self::$state, self::$deadline );
		if ( $done ) {
			self::advance();
		}
	}

	/**
	 * Wrap-up: stale findings, FIM baseline, summary, e-mail.
	 */
	private static function phase_finish() {
		global $wpdb;
		$s = &self::$state;
		if ( empty( $s['cancelled'] ) ) {
			$resolved = WPAV_Findings::resolve_stale( $s['id'] );
			// Forget files that no longer exist.
			$table = $wpdb->prefix . 'wpav_files';
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE scan_id < %d", $s['id'] ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			update_option( self::FIM_READY, 1, false );
			$known = array(
				'plugins' => array(),
				'themes'  => array(),
			);
			foreach ( $s['components']['plugins'] as $slug => $p ) {
				$known['plugins'][ $slug ] = $p['version'];
			}
			foreach ( $s['components']['themes'] as $slug => $t ) {
				$known['themes'][ $slug ] = $t['version'];
			}
			update_option( self::COMPONENTS, $known, false );
		} else {
			$resolved = 0;
		}

		if ( ! empty( $s['unreadable'] ) ) {
			/* translators: %d: number of files */
			$s['notes'][] = sprintf( _n( '%d file could not be read and was not checked (file permissions, or another security program locked it).', '%d files could not be read and were not checked (file permissions, or another security program locked them).', (int) $s['unreadable'], 'wpav' ), (int) $s['unreadable'] );
		}
		$counts  = WPAV_Findings::open_counts();
		$summary = array(
			'id'          => (int) $s['id'],
			'trigger'     => $s['trigger'],
			'started'     => (int) $s['started'],
			'finished'    => time(),
			'duration'    => time() - (int) $s['started'],
			'counts'      => $s['counts'],
			'open'        => $counts,
			'resolved'    => (int) $resolved,
			'notes'       => array_values( array_unique( $s['notes'] ) ),
			'new_ids'     => array_slice( array_unique( array_map( 'intval', $s['new_ids'] ) ), 0, 500 ),
			'remediation' => isset( $s['remediation'] ) ? $s['remediation'] : null,
			'core_ok'     => (bool) $s['core_ok'],
			'signatures'  => WPAV_Signatures::version(),
		);
		$summary['health'] = WPAV_Health::score( true );
		update_option( self::LAST, $summary, false );

		WPAV_Logger::log(
			'scan_finished',
			sprintf(
				/* translators: 1: scan id, 2: files, 3: new findings, 4: open findings, 5: seconds */
				__( 'Scan #%1$d finished: %2$d files, %3$d new issues, %4$d open issues, %5$ds.', 'wpav' ),
				$s['id'],
				$s['counts']['files'],
				$s['counts']['new'] + $s['counts']['reopened'],
				$counts['total'],
				$summary['duration']
			),
			$counts['critical'] || $counts['high'] ? 'high' : 'info',
			array( 'counts' => $s['counts'] )
		);
		WPAV_Notifier::scan_completed( $summary );
		$s['phase'] = 'done';
		$s['done']  = true;
	}

	/**
	 * Re-checks a single file (after an action or for "Scan again" in the UI).
	 *
	 * @param string $rel Relative path.
	 * @return array|null { score, hits, analysis } or null when the file is gone.
	 */
	public static function quick_check( $rel ) {
		$abs = WPAV_Utils::abs_path( $rel );
		if ( ! is_file( $abs ) ) {
			return null;
		}
		$content = (string) @file_get_contents( $abs ); // phpcs:ignore
		$has_php = WPAV_Code_Analyzer::contains_php( $content ) || self::is_php_ext( pathinfo( $abs, PATHINFO_EXTENSION ) );
		$hits    = WPAV_Signatures::match( $content, WPAV_Signatures::targets_for( $rel, $has_php ) );
		$an      = $has_php ? WPAV_Code_Analyzer::analyze( $content ) : array(
			'score'   => 0,
			'reasons' => array(),
		);
		$score   = 0;
		foreach ( $hits as $hit ) {
			$score = max( $score, $hit['score'] );
		}
		return array(
			'score'    => max( $score, $an['score'] ),
			'hits'     => $hits,
			'analysis' => $an,
			'sha256'   => hash( 'sha256', $content ),
		);
	}

	/**
	 * Files that were running when a guard blocked an attack are likely the
	 * backdoor. Those in places where code does not belong (uploads, unknown
	 * files in core folders or the root, must-use plugins) or that look
	 * malicious become findings and get a Claude analysis.
	 *
	 * @param string[] $files  Relative paths (from the call stack / request).
	 * @param string   $reason What was blocked.
	 * @return int Files flagged.
	 */
	public static function flag_suspects( array $files, $reason ) {
		$sums  = WPAV_Integrity::core_checksums( false );
		$known = get_option( self::COMPONENTS, array() );
		$comp  = array( 'plugins' => array() );
		foreach ( isset( $known['plugins'] ) ? (array) $known['plugins'] : array() as $slug => $version ) {
			$comp['plugins'][ $slug ] = array(
				'version'  => $version,
				'verified' => false,
			);
		}
		$flagged = 0;
		foreach ( array_slice( array_unique( array_filter( array_map( 'strval', $files ) ) ), 0, 12 ) as $rel ) {
			$abs = WPAV_Utils::abs_path( $rel );
			$rel = WPAV_Utils::rel_path( $abs );
			if ( ! is_file( $abs ) || 0 === strpos( wp_normalize_path( $abs ), wp_normalize_path( WPAV_DIR ) ) ) {
				continue;
			}
			if ( is_array( $sums ) && isset( $sums[ $rel ] ) ) {
				continue; // Listed WordPress core file: verified by the scan itself.
			}
			$check = self::quick_check( $rel );
			if ( ! $check ) {
				continue;
			}
			$cls       = self::classify( $rel, $comp );
			$odd_place = ! in_array( $cls['area'], array( 'plugin', 'theme' ), true );
			if ( ! $odd_place && $check['score'] < 60 ) {
				continue;
			}
			$auto = false;
			foreach ( $check['hits'] as $hit ) {
				$auto = $auto || ( ! empty( $hit['auto'] ) && 'critical' === $hit['sev'] );
			}
			self::record(
				array(
					'type'      => 'backdoor_origin',
					'severity'  => $check['score'] >= 60 || 'uploads' === $cls['area'] ? 'critical' : 'high',
					'path'      => $rel,
					'file_hash' => $check['sha256'],
					/* translators: %s: file */
					'title'     => sprintf( __( 'Code in %s took part in a blocked attack', 'wpav' ), $rel ),
					'details'   => array(
						'area'       => $cls['area'],
						'component'  => $cls['component'],
						'blocked'    => $reason,
						'score'      => $check['score'],
						'signatures' => $check['hits'],
						'reasons'    => array_slice( $check['analysis']['reasons'], 0, 12 ),
						'auto'       => $auto,
					),
					'ai'        => true,
				)
			);
			$flagged++;
		}
		if ( $flagged && ! wp_next_scheduled( 'wpav_respond' ) ) {
			wp_schedule_single_event( time() + 30, 'wpav_respond' ); // Analyse and fix them soon, not at the next scan.
		}
		return $flagged;
	}

	/**
	 * Detects plugins hidden from the Plugins screen by the all_plugins filter.
	 * Runs in wp-admin (where such filters are registered).
	 */
	public static function check_hidden_plugins() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$all     = get_plugins();
		$visible = apply_filters( 'all_plugins', $all );
		if ( ! is_array( $visible ) ) {
			return;
		}
		foreach ( array_diff_key( $all, $visible ) as $file => $data ) {
			if ( WPAV_BASENAME === $file ) {
				continue;
			}
			self::record(
				array(
					'type'     => 'plugin_hidden',
					'severity' => 'high',
					'path'     => WPAV_Utils::rel_path( WP_PLUGIN_DIR . '/' . $file ),
					/* translators: %s: plugin name */
					'title'    => sprintf( __( 'Plugin "%s" hides itself from the Plugins screen', 'wpav' ), $data['Name'] ),
					'details'  => array(
						'file'   => $file,
						'active' => is_plugin_active( $file ),
						'advice' => __( 'Legitimate plugins rarely hide themselves. Unless your developer installed it on purpose, deactivate and delete it.', 'wpav' ),
					),
					'ai'       => false,
				)
			);
		}
	}
}

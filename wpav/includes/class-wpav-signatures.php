<?php
/**
 * Malware signatures (regular expressions shipped in data/signatures.json).
 *
 * The patterns are stored base64-encoded so this plugin never contains plain
 * malware-looking text that a hosting company's scanner could flag.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Signatures.
 */
class WPAV_Signatures {

	/**
	 * Decoded signatures.
	 *
	 * @var array|null
	 */
	private static $sigs = null;

	/**
	 * Data version.
	 *
	 * @var string
	 */
	private static $version = '';

	/**
	 * All signatures: { id, name, sev, score, auto, t[], re }.
	 *
	 * @return array[]
	 */
	public static function all() {
		if ( null !== self::$sigs ) {
			return self::$sigs;
		}
		self::$sigs = array();
		$file       = WPAV_DIR . 'data/signatures.json';
		$data       = is_readable( $file ) ? json_decode( (string) file_get_contents( $file ), true ) : null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( is_array( $data ) && ! empty( $data['signatures'] ) ) {
			self::$version = isset( $data['version'] ) ? (string) $data['version'] : '';
			foreach ( $data['signatures'] as $s ) {
				$re = base64_decode( (string) $s['p'], true );
				if ( ! $re || false === @preg_match( $re, '' ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
					continue;
				}
				self::$sigs[] = array(
					'id'    => (string) $s['id'],
					'name'  => (string) $s['name'],
					'sev'   => in_array( $s['sev'], WPAV_Utils::SEVERITIES, true ) ? $s['sev'] : 'medium',
					'score' => (int) $s['score'],
					'auto'  => ! empty( $s['auto'] ),
					't'     => (array) $s['t'],
					're'    => $re,
				);
			}
		}
		/**
		 * Filters the signature list. Add your own entries with the same keys
		 * (re = full PCRE pattern including delimiters).
		 *
		 * @param array[] $sigs Signatures.
		 */
		self::$sigs = (array) apply_filters( 'wpav_signatures', self::$sigs );
		return self::$sigs;
	}

	/**
	 * Version of the signature data.
	 *
	 * @return string
	 */
	public static function version() {
		self::all();
		return self::$version;
	}

	/**
	 * Number of loaded signatures.
	 *
	 * @return int
	 */
	public static function count() {
		return count( self::all() );
	}

	/**
	 * Content target for a file name (null = no signature applies).
	 *
	 * @param string $rel        Relative path.
	 * @param bool   $has_php    Whether the content contains PHP code.
	 * @return string[] Targets.
	 */
	public static function targets_for( $rel, $has_php ) {
		$base    = strtolower( basename( $rel ) );
		$ext     = strtolower( pathinfo( $base, PATHINFO_EXTENSION ) );
		$targets = array();
		if ( $has_php || WPAV_Scanner::is_php_ext( $ext ) ) {
			$targets[] = 'php';
		}
		if ( 'js' === $ext || 'mjs' === $ext ) {
			$targets[] = 'js';
		} elseif ( in_array( $ext, array( 'html', 'htm', 'shtml', 'xhtml', 'svg' ), true ) ) {
			$targets[] = 'html';
		}
		if ( '.htaccess' === $base || 'htaccess' === $ext ) {
			$targets[] = 'htaccess';
		} elseif ( '.user.ini' === $base || 'php.ini' === $base || 'ini' === $ext ) {
			$targets[] = 'ini';
		}
		return $targets;
	}

	/**
	 * Runs the signatures of the given targets against content.
	 *
	 * @param string          $content Content.
	 * @param string|string[] $targets Targets (php, js, html, htaccess, ini, db).
	 * @param int             $limit   Max hits.
	 * @return array[] { id, name, sev, score, auto, line, snippet }
	 */
	public static function match( $content, $targets, $limit = 12 ) {
		$targets  = (array) $targets;
		$hits     = array();
		$comments = null;
		$is_php   = in_array( 'php', $targets, true );
		if ( '' === (string) $content || ! $targets ) {
			return $hits;
		}
		foreach ( self::all() as $sig ) {
			if ( ! array_intersect( $targets, $sig['t'] ) && ! in_array( 'any', $sig['t'], true ) ) {
				continue;
			}
			$offset = self::find( $sig['re'], $content, $is_php, $comments );
			if ( false === $offset ) {
				continue;
			}
			$hits[] = array(
				'id'      => $sig['id'],
				'name'    => $sig['name'],
				'sev'     => $sig['sev'],
				'score'   => $sig['score'],
				'auto'    => $sig['auto'],
				'line'    => $offset > 0 ? substr_count( $content, "\n", 0, $offset ) + 1 : 1,
				'snippet' => self::snippet( $content, $offset ),
			);
			if ( count( $hits ) >= $limit ) {
				break;
			}
		}
		usort(
			$hits,
			static function ( $a, $b ) {
				return $b['score'] - $a['score'];
			}
		);
		return $hits;
	}

	/**
	 * Offset of the first match that is not inside a PHP comment.
	 *
	 * @param string     $re       Pattern.
	 * @param string     $content  Content.
	 * @param bool       $is_php   Skip PHP comments.
	 * @param array|null $comments Comment ranges (computed lazily, by reference).
	 * @return int|false
	 */
	private static function find( $re, $content, $is_php, &$comments ) {
		$start = 0;
		for ( $i = 0; $i < 25; $i++ ) {
			$found = @preg_match( $re, $content, $m, PREG_OFFSET_CAPTURE, $start ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( ! $found ) {
				return false; // No match, or a PCRE limit was hit (treated as no match).
			}
			$offset = (int) $m[0][1];
			if ( ! $is_php ) {
				return $offset;
			}
			if ( null === $comments ) {
				$comments = self::comment_ranges( $content );
			}
			$inside = false;
			foreach ( $comments as $range ) {
				if ( $offset >= $range[0] && $offset < $range[1] ) {
					$inside = $range[1];
					break;
				}
			}
			if ( false === $inside ) {
				return $offset;
			}
			$start = $inside; // Continue after the comment.
		}
		return false;
	}

	/**
	 * Byte ranges of PHP comments.
	 *
	 * @param string $content PHP source.
	 * @return array[] [ start, end ]
	 */
	private static function comment_ranges( $content ) {
		$ranges = array();
		if ( ! function_exists( 'token_get_all' ) || strlen( $content ) > 4 * MB_IN_BYTES ) {
			return $ranges;
		}
		$tokens = @token_get_all( $content ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$pos    = 0;
		foreach ( $tokens as $t ) {
			if ( is_array( $t ) ) {
				$len = strlen( $t[1] );
				if ( T_COMMENT === $t[0] || T_DOC_COMMENT === $t[0] ) {
					$ranges[] = array( $pos, $pos + $len );
				}
				$pos += $len;
			} else {
				$pos += strlen( $t );
			}
		}
		return $ranges;
	}

	/**
	 * Short readable excerpt around an offset.
	 *
	 * @param string $content Content.
	 * @param int    $offset  Offset.
	 * @return string
	 */
	public static function snippet( $content, $offset ) {
		$start = max( 0, $offset - 60 );
		$text  = substr( $content, $start, 260 );
		$text  = preg_replace( '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '?', $text );
		return ( $start > 0 ? '…' : '' ) . WPAV_Utils::utf8( $text ) . ( strlen( $content ) > $start + 260 ? '…' : '' );
	}

	/**
	 * Content of the harmless test file (detected by WPAV-TEST-001).
	 *
	 * @return string
	 */
	public static function test_file_content() {
		$marker = 'WPAV-TEST-' . 'MALWARE-SIGNATURE-' . '7F3A9C';
		return "<?php\n// This harmless file was created by WPAV to test detection and quarantine.\n\$wpav_test_marker = '" . $marker . "';\nexit;\n";
	}
}

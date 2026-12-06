<?php
/**
 * Line diff between an official original and the file on disk (uses the
 * Text_Diff engine bundled with WordPress).
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Diff.
 */
class WPAV_Diff {

	/**
	 * Structured diff rows: { t: ' '|'-'|'+'|'~', a: old line no, b: new line no, s: text }.
	 * '~' marks skipped unchanged lines.
	 *
	 * @param string $old     Original.
	 * @param string $new     Current.
	 * @param int    $context Unchanged lines shown around changes.
	 * @param int    $max     Max rows.
	 * @return array
	 */
	public static function rows( $old, $new, $context = 3, $max = 600 ) {
		if ( ! class_exists( 'Text_Diff', false ) ) {
			require_once ABSPATH . WPINC . '/Text/Diff.php';
		}
		$a = explode( "\n", str_replace( "\r\n", "\n", (string) $old ) );
		$b = explode( "\n", str_replace( "\r\n", "\n", (string) $new ) );

		$diff = new Text_Diff( 'auto', array( $a, $b ) );
		$ops  = $diff->getDiff();
		$rows = array();
		$la   = 1;
		$lb   = 1;
		$last = count( $ops ) - 1;

		foreach ( $ops as $k => $op ) {
			$orig  = is_array( $op->orig ) ? $op->orig : array();
			$final = is_array( $op->final ) ? $op->final : array();
			if ( $op instanceof Text_Diff_Op_copy ) {
				$n     = count( $orig );
				$head  = $k > 0 ? $context : 0;          // Lines after the previous change.
				$tail  = $k < $last ? $context : 0;      // Lines before the next change.
				if ( $head + $tail >= $n ) {
					for ( $i = 0; $i < $n; $i++ ) {
						$rows[] = array( 't' => ' ', 'a' => $la + $i, 'b' => $lb + $i, 's' => self::clip( $orig[ $i ] ) );
					}
				} else {
					for ( $i = 0; $i < $head; $i++ ) {
						$rows[] = array( 't' => ' ', 'a' => $la + $i, 'b' => $lb + $i, 's' => self::clip( $orig[ $i ] ) );
					}
					$rows[] = array( 't' => '~', 'a' => 0, 'b' => 0, 's' => sprintf( '%d unchanged lines', $n - $head - $tail ) );
					for ( $i = $n - $tail; $i < $n; $i++ ) {
						$rows[] = array( 't' => ' ', 'a' => $la + $i, 'b' => $lb + $i, 's' => self::clip( $orig[ $i ] ) );
					}
				}
				$la += $n;
				$lb += $n;
			} else {
				foreach ( $orig as $line ) {
					$rows[] = array( 't' => '-', 'a' => $la++, 'b' => 0, 's' => self::clip( $line ) );
				}
				foreach ( $final as $line ) {
					$rows[] = array( 't' => '+', 'a' => 0, 'b' => $lb++, 's' => self::clip( $line ) );
				}
			}
			if ( count( $rows ) >= $max ) {
				$rows[] = array( 't' => '~', 'a' => 0, 'b' => 0, 's' => 'diff truncated' );
				break;
			}
		}
		return $rows;
	}

	/**
	 * Plain-text unified-style diff (for the AI prompt).
	 *
	 * @param string $old Original.
	 * @param string $new Current.
	 * @return string
	 */
	public static function text( $old, $new ) {
		$out = array();
		foreach ( self::rows( $old, $new, 2, 400 ) as $row ) {
			switch ( $row['t'] ) {
				case '~':
					$out[] = '      ... ' . $row['s'] . ' ...';
					break;
				case '-':
					$out[] = sprintf( '-%5d| %s', $row['a'], $row['s'] );
					break;
				case '+':
					$out[] = sprintf( '+%5d| %s', $row['b'], $row['s'] );
					break;
				default:
					$out[] = sprintf( ' %5d| %s', $row['b'], $row['s'] );
			}
		}
		return implode( "\n", $out );
	}

	/**
	 * Shortens very long lines (obfuscated one-liners).
	 *
	 * @param string $line Line.
	 * @return string
	 */
	private static function clip( $line ) {
		$line = rtrim( (string) $line, "\r" );
		if ( strlen( $line ) > 600 ) {
			return substr( $line, 0, 450 ) . ' [... ' . ( strlen( $line ) - 550 ) . ' chars ...] ' . substr( $line, -100 );
		}
		return $line;
	}
}

<?php
/**
 * PHP code-level analysis with the PHP tokenizer.
 *
 * Signatures catch known patterns; this analyser looks at what the code does:
 * dynamic code execution, request data reaching dangerous functions,
 * obfuscation, WordPress-specific backdoor behaviour (creating admins, hiding
 * users, auto-login) and similar. It returns a 0-100 risk score with reasons.
 *
 * @package WPAV
 */

defined( 'ABSPATH' ) || exit;

/**
 * Code analyzer.
 */
class WPAV_Code_Analyzer {

	const SHELL      = array( 'system', 'shell_exec', 'passthru', 'exec', 'popen', 'proc_open', 'pcntl_exec' );
	const DECODERS   = array( 'base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'strrev', 'convert_uudecode', 'hex2bin' );
	const REMOTE     = array( 'file_get_contents', 'curl_exec', 'wp_remote_retrieve_body', 'stream_get_contents', 'fread', 'fgets', 'get_option', 'get_transient', 'get_site_option', 'get_user_meta', 'get_post_meta' );
	const NETWORK    = array( 'curl_exec', 'fsockopen', 'pfsockopen', 'stream_socket_client', 'wp_remote_get', 'wp_remote_post', 'wp_remote_request', 'wp_safe_remote_get', 'download_url' );
	const FILE_WRITE = array( 'file_put_contents', 'fwrite', 'fputs' );
	const INPUT      = array( '$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_FILES' );
	const NAMES      = array( 'eval', 'assert', 'system', 'shell_exec', 'passthru', 'exec', 'popen', 'proc_open', 'pcntl_exec', 'create_function', 'base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'call_user_func', 'call_user_func_array', 'file_put_contents', 'move_uploaded_file', 'preg_replace', 'array_map' );

	/**
	 * Significant tokens: [ id, text, line ].
	 *
	 * @var array
	 */
	private $t = array();

	/**
	 * Matched rules: rule => { rule, text, line, weight }.
	 *
	 * @var array
	 */
	private $reasons = array();

	/**
	 * Facts collected during the pass.
	 *
	 * @var array
	 */
	private $f = array();

	/**
	 * Whether content contains PHP code (also used for non-PHP file types).
	 *
	 * @param string $content Content.
	 * @return bool
	 */
	public static function contains_php( $content ) {
		return (bool) preg_match( '/<\?(?:php\b|=|\s+(?:\$|@|eval|if\s*\(|function\s|error_reporting|ini_set|include|require|echo\s|goto\s))/i', (string) $content );
	}

	/**
	 * Analyses PHP source.
	 *
	 * @param string $code Source.
	 * @return array { score, reasons[], php, obfuscated }
	 */
	public static function analyze( $code ) {
		$code = (string) $code;
		$out  = array(
			'score'      => 0,
			'reasons'    => array(),
			'php'        => false,
			'obfuscated' => false,
		);
		if ( ! self::contains_php( $code ) ) {
			return $out;
		}
		$out['php'] = true;
		if ( ! function_exists( 'token_get_all' ) || strlen( $code ) > 3 * MB_IN_BYTES ) {
			return self::fallback( $code, $out );
		}
		$a = new self();
		return $a->run( $code, $out );
	}

	/**
	 * Light analysis of JavaScript (obfuscator output).
	 *
	 * @param string $code Source.
	 * @return array { score, reasons[] }
	 */
	public static function analyze_js( $code ) {
		$reasons = array();
		$score   = 0;
		$n       = preg_match_all( '/\b_0x[a-f0-9]{4,6}\b/', (string) $code );
		if ( $n >= 30 ) {
			$score    += 15;
			$reasons[] = array(
				'rule'   => 'js_obfuscator',
				'text'   => __( 'Heavily obfuscated JavaScript', 'wpav' ),
				'line'   => 0,
				'weight' => 15,
			);
		}
		return array(
			'score'   => $score,
			'reasons' => $reasons,
		);
	}

	/**
	 * Main pass.
	 *
	 * @param string $code Source.
	 * @param array  $out  Result skeleton.
	 * @return array
	 */
	private function run( $code, array $out ) {
		$this->tokenize( $code );
		$this->f = array(
			'calls'     => array(),
			'input_any' => false,
			'ua'        => false,
			'goto'      => 0,
			'globals'   => 0,
			'varvar'    => 0,
			'silence'   => 0,
			'varcalls'  => 0,
			'hex'       => 0,
			'blob'      => 0,
			'entropy'   => 0,
			'chr'       => 0,
			'unset'     => false,
			'shell'     => array(),
			'literals'  => array(),
		);

		$n = count( $this->t );
		for ( $i = 0; $i < $n; $i++ ) {
			$id = $this->t[ $i ][0];

			if ( T_EVAL === $id ) {
				$this->rule_exec( $i, 'eval' );
			} elseif ( T_INCLUDE === $id || T_INCLUDE_ONCE === $id || T_REQUIRE === $id || T_REQUIRE_ONCE === $id ) {
				$this->rule_include( $i );
			} elseif ( '`' === $id ) {
				$i = $this->rule_backtick( $i );
			} elseif ( T_VARIABLE === $id ) {
				$this->rule_variable( $i );
			} elseif ( T_GOTO === $id ) {
				$this->f['goto']++;
			} elseif ( T_UNSET === $id ) {
				$this->f['unset'] = true;
			} elseif ( '@' === $id ) {
				$this->f['silence']++;
			} elseif ( T_CONSTANT_ENCAPSED_STRING === $id || T_ENCAPSED_AND_WHITESPACE === $id ) {
				$this->rule_string( $i );
			} elseif ( T_DOLLAR_OPEN_CURLY_BRACES === $id ) {
				$this->f['varvar']++;
			} else {
				$name = $this->name_at( $i );
				if ( null !== $name && $this->is_call( $i ) ) {
					$this->rule_call( $i, $name );
				}
			}
		}

		$this->rule_totals();
		$this->rule_layout( $code );

		$reasons = array_values( $this->reasons );
		usort(
			$reasons,
			static function ( $a, $b ) {
				return $b['weight'] - $a['weight'];
			}
		);
		$score = 0;
		foreach ( $reasons as $r ) {
			$score += $r['weight'];
		}
		$obf_rules = array( 'nested_decode', 'concat_name', 'encoded_name', 'chr_chain', 'hex_strings', 'goto', 'globals', 'long_line', 'entropy', 'injected_header', 'varvar' );
		$out['score']      = (int) min( 100, $score );
		$out['reasons']    = array_slice( $reasons, 0, 12 );
		$out['obfuscated'] = (bool) array_intersect( $obf_rules, array_keys( $this->reasons ) );
		return $out;
	}

	/**
	 * Builds the significant token list.
	 *
	 * @param string $code Source.
	 */
	private function tokenize( $code ) {
		$raw  = @token_get_all( $code ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$line = 1;
		foreach ( $raw as $tok ) {
			if ( is_array( $tok ) ) {
				$id   = $tok[0];
				$text = $tok[1];
				$line = isset( $tok[2] ) ? (int) $tok[2] : $line;
				if ( T_WHITESPACE === $id || T_COMMENT === $id || T_DOC_COMMENT === $id || T_INLINE_HTML === $id || T_OPEN_TAG === $id || T_CLOSE_TAG === $id ) {
					$line += substr_count( $text, "\n" );
					continue;
				}
				$this->t[] = array( $id, $text, $line );
				$line     += substr_count( $text, "\n" );
			} else {
				$this->t[] = array( $tok, $tok, $line );
			}
		}
	}

	/**
	 * Adds (or strengthens) a reason.
	 *
	 * @param string $rule   Rule key.
	 * @param int    $weight Weight.
	 * @param string $text   Description.
	 * @param int    $line   Line.
	 */
	private function add( $rule, $weight, $text, $line = 0 ) {
		if ( isset( $this->reasons[ $rule ] ) && $this->reasons[ $rule ]['weight'] >= $weight ) {
			return;
		}
		$this->reasons[ $rule ] = array(
			'rule'   => $rule,
			'text'   => $text,
			'line'   => (int) $line,
			'weight' => (int) $weight,
		);
	}

	/* ------------------------------------------------------------------
	 * Token helpers
	 * ------------------------------------------------------------------ */

	/**
	 * Lower-case function name of a T_STRING / namespaced-name token, or null.
	 *
	 * @param int $i Index.
	 * @return string|null
	 */
	private function name_at( $i ) {
		$id = $this->t[ $i ][0];
		if ( T_STRING === $id ) {
			return strtolower( $this->t[ $i ][1] );
		}
		if ( ( defined( 'T_NAME_FULLY_QUALIFIED' ) && T_NAME_FULLY_QUALIFIED === $id ) || ( defined( 'T_NAME_QUALIFIED' ) && T_NAME_QUALIFIED === $id ) ) {
			$parts = explode( '\\', $this->t[ $i ][1] );
			return strtolower( end( $parts ) );
		}
		return null;
	}

	/**
	 * Whether the name at $i is a plain function call (not a method, definition or class).
	 *
	 * @param int $i Index.
	 * @return bool
	 */
	private function is_call( $i ) {
		if ( ! isset( $this->t[ $i + 1 ] ) || '(' !== $this->t[ $i + 1 ][0] ) {
			return false;
		}
		if ( $i > 0 ) {
			$prev = $this->t[ $i - 1 ][0];
			$deny = array( T_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW, T_CONST );
			if ( defined( 'T_NULLSAFE_OBJECT_OPERATOR' ) ) {
				$deny[] = T_NULLSAFE_OBJECT_OPERATOR;
			}
			if ( in_array( $prev, $deny, true ) ) {
				return false;
			}
			if ( '&' === $prev && $i > 1 && T_FUNCTION === $this->t[ $i - 2 ][0] ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Argument token range of a call whose '(' is at $open: [ first, end ).
	 *
	 * @param int $open Index of '('.
	 * @return int[]
	 */
	private function args( $open ) {
		$depth = 0;
		$n     = count( $this->t );
		$max   = min( $n, $open + 1500 );
		for ( $j = $open; $j < $max; $j++ ) {
			$id = $this->t[ $j ][0];
			if ( '(' === $id || '[' === $id || '{' === $id || T_CURLY_OPEN === $id || T_DOLLAR_OPEN_CURLY_BRACES === $id ) {
				$depth++;
			} elseif ( ')' === $id || ']' === $id || '}' === $id ) {
				$depth--;
				if ( 0 === $depth ) {
					return array( $open + 1, $j );
				}
			}
		}
		return array( $open + 1, $max );
	}

	/**
	 * Whether a range reads request input.
	 *
	 * @param int $s Start.
	 * @param int $e End.
	 * @return bool
	 */
	private function has_input( $s, $e ) {
		for ( $j = $s; $j < $e; $j++ ) {
			if ( T_VARIABLE === $this->t[ $j ][0] && $this->is_input_var( $j ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether the variable at $j is request input ($_GET.., or a $_SERVER HTTP header).
	 *
	 * @param int $j Index.
	 * @return bool
	 */
	private function is_input_var( $j ) {
		$var = $this->t[ $j ][1];
		if ( in_array( $var, self::INPUT, true ) ) {
			return true;
		}
		if ( '$_SERVER' === $var && isset( $this->t[ $j + 2 ] ) && '[' === $this->t[ $j + 1 ][0] && T_CONSTANT_ENCAPSED_STRING === $this->t[ $j + 2 ][0] ) {
			return 0 === stripos( trim( $this->t[ $j + 2 ][1], '\'"' ), 'HTTP_' );
		}
		return false;
	}

	/**
	 * Whether a range calls one of the given functions.
	 *
	 * @param int      $s     Start.
	 * @param int      $e     End.
	 * @param string[] $names Function names.
	 * @return bool
	 */
	private function has_call( $s, $e, array $names ) {
		for ( $j = $s; $j < $e; $j++ ) {
			$name = $this->name_at( $j );
			if ( null !== $name && in_array( $name, $names, true ) && $this->is_call( $j ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether a range holds only literal strings (and concatenation).
	 *
	 * @param int $s Start.
	 * @param int $e End.
	 * @return bool
	 */
	private function only_literals( $s, $e ) {
		if ( $s >= $e ) {
			return false;
		}
		for ( $j = $s; $j < $e; $j++ ) {
			$id = $this->t[ $j ][0];
			if ( T_CONSTANT_ENCAPSED_STRING !== $id && '.' !== $id ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Unquotes a constant string token.
	 *
	 * @param string $text Token text.
	 * @return string
	 */
	private static function unquote( $text ) {
		if ( strlen( $text ) >= 2 && ( '"' === $text[0] || "'" === $text[0] ) ) {
			return substr( $text, 1, -1 );
		}
		return $text;
	}

	/* ------------------------------------------------------------------
	 * Rules
	 * ------------------------------------------------------------------ */

	/**
	 * eval / assert / create_function.
	 *
	 * @param int    $i    Index of the name/eval token.
	 * @param string $name Function.
	 */
	private function rule_exec( $i, $name ) {
		if ( ! isset( $this->t[ $i + 1 ] ) || '(' !== $this->t[ $i + 1 ][0] ) {
			return;
		}
		list( $s, $e ) = $this->args( $i + 1 );
		$line          = $this->t[ $i ][2];
		$label         = 'create_function' === $name ? 'create_function()' : $name . '()';
		if ( $this->has_input( $s, $e ) ) {
			/* translators: %s: function name. */
			$this->add( 'exec_input', 75, sprintf( __( '%s runs code sent in the request', 'wpav' ), $label ), $line );
		} elseif ( $this->has_call( $s, $e, self::DECODERS ) ) {
			/* translators: %s: function name. */
			$this->add( 'exec_decoded', 55, sprintf( __( '%s runs hidden (decoded) code', 'wpav' ), $label ), $line );
		} elseif ( $this->has_call( $s, $e, self::REMOTE ) ) {
			/* translators: %s: function name. */
			$this->add( 'exec_remote', 55, sprintf( __( '%s runs code loaded from a file, the network or the database', 'wpav' ), $label ), $line );
		} elseif ( $this->only_literals( $s, $e ) ) {
			if ( 'eval' === $name ) {
				$this->add( 'exec_const', 6, __( 'eval() of a fixed string', 'wpav' ), $line );
			}
		} elseif ( 'assert' === $name ) {
			// assert() with a variable is normal in tests; only strings are executed.
			$this->add( 'assert_dynamic', 10, __( 'assert() with a dynamic value', 'wpav' ), $line );
		} else {
			/* translators: %s: function name. */
			$this->add( 'exec_dynamic', 'eval' === $name ? 25 : 18, sprintf( __( '%s runs dynamically built code', 'wpav' ), $label ), $line );
		}
	}

	/**
	 * include / require.
	 *
	 * @param int $i Index.
	 */
	private function rule_include( $i ) {
		$n     = count( $this->t );
		$depth = 0;
		$e     = $i + 1;
		for ( $j = $i + 1; $j < min( $n, $i + 400 ); $j++ ) {
			$id = $this->t[ $j ][0];
			if ( '(' === $id ) {
				$depth++;
			} elseif ( ')' === $id ) {
				$depth--;
			}
			if ( ( ';' === $id && $depth <= 0 ) || $depth < 0 ) {
				break;
			}
			$e = $j + 1;
		}
		$line = $this->t[ $i ][2];
		if ( $this->has_input( $i + 1, $e ) ) {
			$this->add( 'include_input', 75, __( 'Includes a file chosen by the visitor', 'wpav' ), $line );
			return;
		}
		if ( $this->has_call( $i + 1, $e, self::DECODERS ) ) {
			$this->add( 'include_decoded', 50, __( 'Includes a file through a hidden (decoded) path', 'wpav' ), $line );
			return;
		}
		for ( $j = $i + 1; $j < $e; $j++ ) {
			if ( T_CONSTANT_ENCAPSED_STRING === $this->t[ $j ][0] ) {
				$value = self::unquote( $this->t[ $j ][1] );
				if ( preg_match( '/\.(?:ico|png|jpe?g|gif|webp|bmp|bak|swp|tmp|log|txt)$/i', $value ) ) {
					$this->add( 'include_media', 40, __( 'Loads PHP code from a file that is not a PHP file', 'wpav' ), $line );
					return;
				}
				if ( preg_match( '/^(?:\\\\(?:[0-7]{3}|x[0-9a-f]{2})){4}/i', $value ) ) {
					$this->add( 'include_encoded', 55, __( 'Includes a file through an escape-encoded path', 'wpav' ), $line );
					return;
				}
			}
		}
	}

	/**
	 * Backtick shell execution.
	 *
	 * @param int $i Index of the opening backtick.
	 * @return int Index of the closing backtick.
	 */
	private function rule_backtick( $i ) {
		$n = count( $this->t );
		$e = $i + 1;
		while ( $e < $n && '`' !== $this->t[ $e ][0] ) {
			$e++;
		}
		$line = $this->t[ $i ][2];
		if ( $this->has_input( $i + 1, $e ) ) {
			$this->add( 'shell_input', 75, __( 'Runs a shell command built from the request', 'wpav' ), $line );
		} else {
			$this->add( 'backtick', 15, __( 'Runs shell commands (backtick operator)', 'wpav' ), $line );
		}
		return $e;
	}

	/**
	 * Variables: request input, variable functions, $GLOBALS, variable variables.
	 *
	 * @param int $i Index.
	 */
	private function rule_variable( $i ) {
		$var  = $this->t[ $i ][1];
		$line = $this->t[ $i ][2];
		$prev = $i > 0 ? $this->t[ $i - 1 ][0] : null;

		if ( '$' === $prev ) {
			$this->f['varvar']++;
		}
		if ( '$GLOBALS' === $var ) {
			$this->f['globals']++;
		}
		$is_input = $this->is_input_var( $i );
		if ( $is_input ) {
			$this->f['input_any'] = true;
		}
		if ( '$_SERVER' === $var && isset( $this->t[ $i + 2 ] ) && false !== stripos( $this->t[ $i + 2 ][1], 'HTTP_USER_AGENT' ) ) {
			$this->f['ua'] = true;
		}

		// Skip index groups: $x['a']['b'] ...
		$j = $i + 1;
		$n = count( $this->t );
		while ( $j < $n && '[' === $this->t[ $j ][0] ) {
			list( , $close ) = $this->args( $j );
			$j               = $close + 1;
		}
		if ( $j >= $n || '(' !== $this->t[ $j ][0] ) {
			return;
		}
		if ( in_array( $prev, array( T_FUNCTION, T_OBJECT_OPERATOR, T_DOUBLE_COLON, T_NEW ), true ) ) {
			return;
		}
		if ( $is_input || in_array( $var, array( '$_SERVER', '$_ENV' ), true ) ) {
			$this->add( 'input_call', 85, __( 'Calls a function whose name comes from the request', 'wpav' ), $line );
			return;
		}
		$this->f['varcalls']++;
		list( $s, $e ) = $this->args( $j );
		if ( $this->has_input( $s, $e ) ) {
			$this->add( 'varcall_input', 35, __( 'Passes request data to a variable function', 'wpav' ), $line );
		}
	}

	/**
	 * Literal strings.
	 *
	 * @param int $i Index.
	 */
	private function rule_string( $i ) {
		$text  = $this->t[ $i ][1];
		$value = T_CONSTANT_ENCAPSED_STRING === $this->t[ $i ][0] ? self::unquote( $text ) : $text;
		$len   = strlen( $value );
		$line  = $this->t[ $i ][2];
		$lower = strtolower( $value );

		if ( false !== strpos( $text, '\\x' ) ) {
			$this->f['hex'] += substr_count( $text, '\\x' );
		}
		if ( $len >= 2000 && preg_match( '/^[A-Za-z0-9+\/=\s]+$/', $value ) ) {
			$this->f['blob'] = max( $this->f['blob'], $len );
		} elseif ( $len >= 400 && self::entropy( substr( $value, 0, 4000 ) ) > 5.3 ) {
			$this->f['entropy']++;
		}

		if ( $len <= 40 ) {
			$reversed = array( 'edoced_46esab', 'lave', 'tressa', 'etalfnizg', 'metsys', 'cexe_llehs', 'urhtssap', 'noitcnuf_etaerc' );
			$rot13    = array( 'onfr64_qrpbqr', 'riny', 'nffreg', 'tmvasyngr', 'flfgrz', 'furyy_rkrp', 'cnffgueh', 'perngr_shapgvba' );
			if ( in_array( $lower, $reversed, true ) || in_array( $lower, $rot13, true ) ) {
				$this->add( 'encoded_name', 40, __( 'Function name written backwards or with ROT13', 'wpav' ), $line );
			}
			$this->f['literals'][ $lower ] = true;
		}
		if ( $len < 20000 ) {
			foreach ( array( 'insert into', '<?php', 'googlebot', 'bingbot', 'viagra', 'cialis', 'casino', 'payday loan', 'replica watches', 'capabilities' ) as $needle ) {
				if ( false !== strpos( $lower, $needle ) ) {
					$this->f['literals'][ $needle ] = true;
				}
			}
		}
		if ( '.php' === substr( $lower, -4 ) ) {
			$this->f['literals']['.php'] = true;
		}

		// Concatenated literals forming a dangerous name: 'ba'.'se64_de'.'code'.
		if ( T_CONSTANT_ENCAPSED_STRING === $this->t[ $i ][0] && isset( $this->t[ $i + 2 ] ) && '.' === $this->t[ $i + 1 ][0] && T_CONSTANT_ENCAPSED_STRING === $this->t[ $i + 2 ][0] && ( 0 === $i || '.' !== $this->t[ $i - 1 ][0] ) ) {
			$joined = $value;
			$parts  = 1;
			$j      = $i + 1;
			while ( isset( $this->t[ $j + 1 ] ) && '.' === $this->t[ $j ][0] && T_CONSTANT_ENCAPSED_STRING === $this->t[ $j + 1 ][0] && $parts < 40 ) {
				$joined .= self::unquote( $this->t[ $j + 1 ][1] );
				$parts++;
				$j += 2;
			}
			$joined = strtolower( $joined );
			if ( $parts >= 2 && strlen( $joined ) <= 40 && in_array( $joined, self::NAMES, true ) ) {
				$this->add( 'concat_name', 40, __( 'Builds a dangerous function name from pieces', 'wpav' ), $line );
			}
		}
	}

	/**
	 * Function calls.
	 *
	 * @param int    $i    Index.
	 * @param string $name Name.
	 */
	private function rule_call( $i, $name ) {
		$this->f['calls'][ $name ] = isset( $this->f['calls'][ $name ] ) ? $this->f['calls'][ $name ] + 1 : 1;
		$line                      = $this->t[ $i ][2];

		if ( 'assert' === $name || 'create_function' === $name ) {
			$this->rule_exec( $i, $name );
			return;
		}
		if ( in_array( $name, self::SHELL, true ) ) {
			list( $s, $e ) = $this->args( $i + 1 );
			if ( $this->has_input( $s, $e ) ) {
				$this->add( 'shell_input', 75, __( 'Runs a shell command built from the request', 'wpav' ), $line );
			}
			$this->f['shell'][ $name ] = $line;
			return;
		}
		if ( in_array( $name, self::DECODERS, true ) ) {
			list( $s, $e ) = $this->args( $i + 1 );
			if ( $s < $e && null !== $this->name_at( $s ) && in_array( $this->name_at( $s ), self::DECODERS, true ) && $this->is_call( $s ) ) {
				$this->add( 'nested_decode', 30, __( 'Decodes data in several layers', 'wpav' ), $line );
			}
			if ( 'base64_decode' === $name && $this->has_input( $s, $e ) ) {
				$this->add( 'decode_input', 15, __( 'Decodes request data', 'wpav' ), $line );
			}
			return;
		}
		if ( 'chr' === $name && isset( $this->t[ $i + 2 ] ) && T_LNUMBER === $this->t[ $i + 2 ][0] ) {
			$this->f['chr']++;
			return;
		}
		if ( 'preg_replace' === $name && isset( $this->t[ $i + 2 ] ) && T_CONSTANT_ENCAPSED_STRING === $this->t[ $i + 2 ][0] ) {
			$pattern = self::unquote( $this->t[ $i + 2 ][1] );
			if ( strlen( $pattern ) > 2 ) {
				$delim = $pattern[0];
				$close = array(
					'(' => ')',
					'{' => '}',
					'[' => ']',
					'<' => '>',
				);
				$delim = isset( $close[ $delim ] ) ? $close[ $delim ] : $delim;
				$pos   = strrpos( $pattern, $delim );
				if ( $pos > 0 && false !== strpos( substr( $pattern, $pos + 1 ), 'e' ) ) {
					$this->add( 'preg_e', 45, __( 'Executes code through the removed /e regex modifier', 'wpav' ), $line );
				}
			}
			return;
		}
		if ( in_array( $name, array( 'call_user_func', 'call_user_func_array', 'array_map', 'array_filter', 'array_walk', 'usort', 'uasort', 'uksort', 'register_shutdown_function', 'ob_start', 'iterator_apply' ), true ) ) {
			list( $s, $e ) = $this->args( $i + 1 );
			for ( $j = $s; $j < min( $e, $s + 40 ); $j++ ) {
				if ( T_CONSTANT_ENCAPSED_STRING === $this->t[ $j ][0] && in_array( strtolower( self::unquote( $this->t[ $j ][1] ) ), array( 'assert', 'eval', 'system', 'shell_exec', 'passthru', 'exec', 'popen', 'proc_open', 'create_function', 'pcntl_exec' ), true ) ) {
					$this->add( 'exec_callback', 60, __( 'Uses a code-execution function as a callback', 'wpav' ), $line );
					break;
				}
			}
			if ( $this->has_input( $s, $e ) && in_array( $name, array( 'call_user_func', 'call_user_func_array' ), true ) ) {
				$this->add( 'callback_input', 45, __( 'Calls a callback with request data', 'wpav' ), $line );
			}
			return;
		}
		if ( 'update_option' === $name || 'update_site_option' === $name ) {
			list( $s, $e ) = $this->args( $i + 1 );
			if ( isset( $this->t[ $s ] ) && T_CONSTANT_ENCAPSED_STRING === $this->t[ $s ][0] ) {
				$opt = strtolower( self::unquote( $this->t[ $s ][1] ) );
				if ( 'default_role' === $opt ) {
					for ( $j = $s + 1; $j < $e; $j++ ) {
						if ( T_CONSTANT_ENCAPSED_STRING === $this->t[ $j ][0] && 'administrator' === strtolower( self::unquote( $this->t[ $j ][1] ) ) ) {
							$this->add( 'role_escalation', 45, __( 'Makes every new account an administrator', 'wpav' ), $line );
						}
					}
				} elseif ( 'users_can_register' === $opt ) {
					$this->add( 'open_registration', 12, __( 'Changes the "anyone can register" setting', 'wpav' ), $line );
				}
			}
		}
	}

	/**
	 * Rules that depend on whole-file facts.
	 */
	private function rule_totals() {
		$c   = $this->f['calls'];
		$lit = $this->f['literals'];
		$has = static function ( $names ) use ( $c ) {
			foreach ( (array) $names as $name ) {
				if ( ! empty( $c[ $name ] ) ) {
					return true;
				}
			}
			return false;
		};

		if ( ! empty( $this->f['shell'] ) ) {
			$count = count( $this->f['shell'] );
			/* translators: %s: function names. */
			$this->add( 'shell', min( 30, 12 * $count ), sprintf( __( 'Runs shell commands (%s)', 'wpav' ), implode( ', ', array_keys( $this->f['shell'] ) ) ), reset( $this->f['shell'] ) );
		}
		if ( $has( array( 'wp_create_user', 'wp_insert_user', 'wp_update_user' ) ) && isset( $lit['administrator'] ) ) {
			if ( $this->f['input_any'] ) {
				$this->add( 'wp_admin_create', 55, __( 'Creates administrator accounts on request', 'wpav' ) );
			} else {
				$this->add( 'wp_admin_create', 25, __( 'Creates administrator accounts', 'wpav' ) );
			}
		}
		if ( $has( array( 'wp_set_auth_cookie', 'wp_set_current_user' ) ) && $this->f['input_any'] ) {
			$this->add( 'wp_autologin', 30, __( 'Logs a user in based on request data', 'wpav' ) );
		}
		if ( isset( $lit['insert into'] ) && isset( $lit['capabilities'] ) ) {
			$this->add( 'sql_admin', 35, __( 'Writes user capabilities directly into the database', 'wpav' ) );
		}
		if ( isset( $lit['pre_user_query'] ) || isset( $lit['views_users'] ) ) {
			$this->add( 'hide_users', 20, __( 'Changes the list of users shown in the dashboard', 'wpav' ) );
		}
		if ( isset( $lit['all_plugins'] ) && ! empty( $this->f['unset'] ) ) {
			$this->add( 'hide_plugins', 15, __( 'Removes plugins from the Plugins screen', 'wpav' ) );
		}
		$stealth = 0;
		foreach ( array( 'error_reporting', 'set_time_limit', 'ignore_user_abort', 'ini_set', 'ini_restore' ) as $fn ) {
			if ( ! empty( $c[ $fn ] ) ) {
				$stealth++;
			}
		}
		if ( $stealth >= 3 && ( ! empty( $c['ini_set'] ) || ! empty( $c['ignore_user_abort'] ) ) ) {
			$this->add( 'stealth', 10, __( 'Silences errors and removes time limits (typical of web shells)', 'wpav' ) );
		}
		$writes = $has( self::FILE_WRITE );
		if ( $writes && ( isset( $lit['<?php'] ) || isset( $lit['.php'] ) ) ) {
			$this->add( 'write_php', 15, __( 'Writes PHP files', 'wpav' ) );
		}
		if ( ( $has( self::NETWORK ) || ! empty( $c['file_get_contents'] ) ) && ( isset( $this->reasons['exec_dynamic'] ) || isset( $this->reasons['exec_remote'] ) || isset( $this->reasons['write_php'] ) ) ) {
			$this->add( 'download_exec', 25, __( 'Downloads code and runs or saves it', 'wpav' ) );
		}
		if ( ( isset( $lit['googlebot'] ) || isset( $lit['bingbot'] ) ) && $this->f['ua'] ) {
			$this->add( 'cloaking', 15, __( 'Shows different content to search engines (cloaking)', 'wpav' ) );
		}
		if ( isset( $lit['viagra'] ) || isset( $lit['cialis'] ) || isset( $lit['casino'] ) || isset( $lit['payday loan'] ) || isset( $lit['replica watches'] ) ) {
			$this->add( 'spam', 10, __( 'Contains spam keywords', 'wpav' ) );
		}
		if ( $this->f['goto'] >= 10 ) {
			$this->add( 'goto', 25, __( 'Scrambled with goto jumps (obfuscation)', 'wpav' ) );
		} elseif ( $this->f['goto'] >= 3 ) {
			$this->add( 'goto', 8, __( 'Uses goto jumps', 'wpav' ) );
		}
		if ( $this->f['globals'] >= 15 ) {
			$this->add( 'globals', 15, __( 'Hides values in the $GLOBALS array (obfuscation)', 'wpav' ) );
		}
		if ( $this->f['varvar'] >= 5 ) {
			$this->add( 'varvar', 10, __( 'Many variable variables (obfuscation)', 'wpav' ) );
		}
		if ( $this->f['silence'] >= 15 && $this->f['silence'] > count( $this->t ) / 60 ) {
			$this->add( 'silence', 6, __( 'Suppresses errors everywhere', 'wpav' ) );
		}
		if ( $this->f['varcalls'] > 0 ) {
			/* translators: %d: count. */
			$this->add( 'varcall', min( 8, 2 * $this->f['varcalls'] ), sprintf( _n( '%d variable function call', '%d variable function calls', $this->f['varcalls'], 'wpav' ), $this->f['varcalls'] ) );
		}
		if ( $this->f['hex'] >= 60 ) {
			$this->add( 'hex_strings', 15, __( 'Strings hidden with hex escape codes', 'wpav' ) );
		} elseif ( $this->f['hex'] >= 20 ) {
			$this->add( 'hex_strings', 6, __( 'Hex-escaped strings', 'wpav' ) );
		}
		if ( $this->f['blob'] >= 20000 ) {
			$this->add( 'blob', 15, __( 'Contains a very large encoded data block', 'wpav' ) );
		} elseif ( $this->f['blob'] >= 2000 ) {
			$this->add( 'blob', 8, __( 'Contains an encoded data block', 'wpav' ) );
		}
		if ( $this->f['entropy'] > 0 ) {
			$this->add( 'entropy', 10, __( 'Contains random-looking (encrypted or packed) strings', 'wpav' ) );
		}
		if ( $this->f['chr'] >= 30 ) {
			$this->add( 'chr_chain', 30, __( 'Builds text from many character codes', 'wpav' ) );
		} elseif ( $this->f['chr'] >= 10 ) {
			$this->add( 'chr_chain', 20, __( 'Builds text from character codes', 'wpav' ) );
		}
		$decoders = 0;
		foreach ( self::DECODERS as $fn ) {
			$decoders += isset( $c[ $fn ] ) ? $c[ $fn ] : 0;
		}
		if ( $decoders > 0 ) {
			/* translators: %d: count. */
			$this->add( 'decoders', min( 8, $decoders ), sprintf( _n( '%d decoding call', '%d decoding calls', $decoders, 'wpav' ), $decoders ) );
		}
	}

	/**
	 * Layout rules: injected first line, extremely long code lines.
	 *
	 * @param string $code Source.
	 */
	private function rule_layout( $code ) {
		$lines = explode( "\n", $code, 4000 );
		$first = isset( $lines[0] ) ? $lines[0] : '';
		if ( count( $lines ) > 3 && strlen( $first ) > 800 && 0 === stripos( ltrim( $first ), '<?php' ) ) {
			$this->add( 'injected_header', 20, __( 'Very long first line (typical of code injected into a legitimate file)', 'wpav' ), 1 );
		}
		$max  = 0;
		$line = 0;
		foreach ( $lines as $k => $text ) {
			$len = strlen( $text );
			if ( $len > $max && false === stripos( $text, '<svg' ) && false === stripos( $text, 'data:image' ) ) {
				$max  = $len;
				$line = $k + 1;
			}
		}
		if ( $max > 5000 && ( isset( $this->reasons['exec_dynamic'] ) || isset( $this->reasons['exec_decoded'] ) || $this->f['hex'] >= 20 || $this->f['goto'] > 0 || $this->f['varvar'] > 0 || $this->f['chr'] > 0 || $this->f['globals'] > 0 ) ) {
			$this->add( 'long_line', 15, __( 'Packed into extremely long lines (obfuscation)', 'wpav' ), $line );
		}
	}

	/**
	 * Shannon entropy in bits per byte.
	 *
	 * @param string $s String.
	 * @return float
	 */
	public static function entropy( $s ) {
		$len = strlen( $s );
		if ( ! $len ) {
			return 0.0;
		}
		$h = 0.0;
		foreach ( count_chars( $s, 1 ) as $count ) {
			$p  = $count / $len;
			$h -= $p * log( $p, 2 );
		}
		return $h;
	}

	/**
	 * Regex-only analysis when the tokenizer is unavailable or the file is huge.
	 *
	 * @param string $code Source.
	 * @param array  $out  Result skeleton.
	 * @return array
	 */
	private static function fallback( $code, array $out ) {
		$score   = 0;
		$reasons = array();
		$checks  = array(
			array( '/\beval\s*\(/i', 20, __( 'Uses eval()', 'wpav' ) ),
			array( '/\b(?:system|shell_exec|passthru|proc_open|popen)\s*\(/i', 15, __( 'Runs shell commands', 'wpav' ) ),
			array( '/\b(?:gzinflate|gzuncompress|str_rot13)\s*\(/i', 10, __( 'Decodes compressed or scrambled data', 'wpav' ) ),
			array( '/\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\(/i', 60, __( 'Calls a function whose name comes from the request', 'wpav' ) ),
		);
		foreach ( $checks as $check ) {
			if ( preg_match( $check[0], $code ) ) {
				$score    += $check[1];
				$reasons[] = array(
					'rule'   => 'fallback',
					'text'   => $check[2],
					'line'   => 0,
					'weight' => $check[1],
				);
			}
		}
		$out['score']   = min( 100, $score );
		$out['reasons'] = $reasons;
		return $out;
	}
}

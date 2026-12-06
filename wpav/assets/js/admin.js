/**
 * WPAV admin screens.
 *
 * Every server answer is JSON from admin-ajax.php ({ success, data }).
 * Text from the server is inserted with .text(); only the HTML fragments that
 * WPAV renders and escapes on the server (rows, detail panels) use .html().
 */
( function ( $, WPAV ) {
	'use strict';

	if ( ! WPAV ) {
		return;
	}
	var i18n = WPAV.i18n || {};

	/* ------------------------------------------------------------------
	 * Helpers
	 * ------------------------------------------------------------------ */

	/**
	 * POST to admin-ajax.php. Resolves with data, rejects with { message, data }.
	 */
	function post( action, params, timeout ) {
		var d = $.Deferred();
		$.ajax( {
			url: WPAV.ajax,
			method: 'POST',
			dataType: 'json',
			timeout: timeout || 120000,
			data: $.extend( { action: 'wpav_' + action, nonce: WPAV.nonce }, params || {} )
		} ).done( function ( res ) {
			if ( res && res.success ) {
				d.resolve( res.data || {} );
			} else {
				var data = res && res.data ? res.data : {};
				d.reject( { message: data.message || i18n.error, data: data } );
			}
		} ).fail( function ( xhr, status ) {
			var msg = i18n.error;
			if ( xhr && xhr.responseJSON && xhr.responseJSON.data && xhr.responseJSON.data.message ) {
				msg = xhr.responseJSON.data.message;
			}
			d.reject( { message: msg, timeout: 'timeout' === status, data: {} } );
		} );
		return d.promise();
	}

	/**
	 * Admin notice at the top of the page.
	 */
	function notify( message, type ) {
		if ( ! message ) {
			return;
		}
		var $n = $( '<div class="notice is-dismissible wpav-js-notice"><p></p><button type="button" class="notice-dismiss"><span class="screen-reader-text"></span></button></div>' );
		$n.addClass( 'notice-' + ( type || 'success' ) );
		$n.find( 'p' ).text( message );
		$n.find( '.screen-reader-text' ).text( i18n.close || 'Close' );
		$n.find( '.notice-dismiss' ).on( 'click', function () {
			$n.fadeOut( 150, function () {
				$n.remove();
			} );
		} );
		var $anchor = $( '.wpav-wrap .wp-header-end' );
		if ( $anchor.length ) {
			$anchor.after( $n );
		} else {
			$( '.wpav-wrap' ).prepend( $n );
		}
		var top = $n.offset().top - 40;
		if ( $( window ).scrollTop() > top ) {
			$( 'html, body' ).animate( { scrollTop: top }, 200 );
		}
	}

	/**
	 * Reloads and shows the message after the reload.
	 */
	function reloadWith( message, type ) {
		try {
			if ( message ) {
				window.sessionStorage.setItem( 'wpavFlash', JSON.stringify( { m: message, t: type || 'success' } ) );
			}
		} catch ( e ) {}
		window.location.reload();
	}

	function showStoredFlash() {
		try {
			var raw = window.sessionStorage.getItem( 'wpavFlash' );
			if ( raw ) {
				window.sessionStorage.removeItem( 'wpavFlash' );
				var f = JSON.parse( raw );
				notify( f.m, f.t );
			}
		} catch ( e ) {}
	}

	/**
	 * Confirmation for buttons with data-confirm / data-confirm-text.
	 */
	function confirmed( $el ) {
		var text = $el.data( 'confirmText' );
		var key = $el.data( 'confirm' );
		if ( ! text && ! key ) {
			return true;
		}
		if ( ! text ) {
			var map = {
				confirm: i18n.confirm,
				'delete': i18n.confirmDelete,
				user: i18n.confirmUser,
				salts: i18n.confirmSalts,
				key: i18n.confirmKey,
				clear: i18n.confirmClear
			};
			text = map[ key ] || i18n.confirm;
		}
		return window.confirm( text );
	}

	/**
	 * Disables a button while a request runs.
	 */
	function busy( $btn, on ) {
		if ( on ) {
			$btn.data( 'wpavLabel', $btn.html() ).prop( 'disabled', true ).addClass( 'wpav-busy' );
			if ( ! $btn.is( '.wpav-toggle-detail' ) ) {
				$btn.text( i18n.working );
			}
		} else {
			if ( undefined !== $btn.data( 'wpavLabel' ) ) {
				$btn.html( $btn.data( 'wpavLabel' ) );
			}
			$btn.prop( 'disabled', false ).removeClass( 'wpav-busy' );
		}
	}

	function sprintf( format ) {
		var args = Array.prototype.slice.call( arguments, 1 );
		var i = 0;
		return String( format ).replace( /%(\d+)\$s|%s|%d/g, function ( m, n ) {
			var v = n ? args[ parseInt( n, 10 ) - 1 ] : args[ i++ ];
			return undefined === v ? '' : v;
		} );
	}

	function number( n ) {
		n = parseInt( n, 10 ) || 0;
		try {
			return n.toLocaleString();
		} catch ( e ) {
			return String( n );
		}
	}

	/* ------------------------------------------------------------------
	 * Modal
	 * ------------------------------------------------------------------ */

	var lastFocus = null;

	function openModal( title, html ) {
		var $m = $( '.wpav-modal' ).first();
		if ( ! $m.length ) {
			return;
		}
		lastFocus = document.activeElement;
		$m.find( '.wpav-modal-title' ).text( title || '' );
		$m.find( '.wpav-modal-body' ).html( html || '' );
		$m.prop( 'hidden', false );
		$( 'body' ).addClass( 'wpav-modal-open' );
		$m.find( '.wpav-modal-close' ).trigger( 'focus' );
	}

	function closeModal() {
		var $m = $( '.wpav-modal' );
		$m.prop( 'hidden', true ).find( '.wpav-modal-body' ).empty();
		$( 'body' ).removeClass( 'wpav-modal-open' );
		if ( lastFocus ) {
			$( lastFocus ).trigger( 'focus' );
		}
	}

	$( document ).on( 'click', '.wpav-modal-close', closeModal );
	$( document ).on( 'click', '.wpav-modal', function ( e ) {
		if ( e.target === this ) {
			closeModal();
		}
	} );
	$( document ).on( 'keydown', function ( e ) {
		if ( 'Escape' === e.key && ! $( '.wpav-modal' ).prop( 'hidden' ) ) {
			closeModal();
		}
	} );

	/* ------------------------------------------------------------------
	 * Scan
	 * ------------------------------------------------------------------ */

	var scan = {
		timer: null,
		failures: 0,
		running: false
	};

	function renderProgress( p ) {
		var $box = $( '.wpav-progress' );
		if ( ! $box.length || ! p ) {
			return;
		}
		$box.prop( 'hidden', false );
		$box.find( '.wpav-progress-bar span' ).css( 'width', ( p.percent || 0 ) + '%' );
		$box.find( '.wpav-progress-phase' ).text( p.label || i18n.scanRunning );
		$box.find( '.wpav-progress-pct' ).text( ( p.percent || 0 ) + '%' );
		$box.find( '.wpav-progress-file code' ).text( p.current || '' );
		if ( p.counts ) {
			$box.find( '.wpav-progress-counts' ).text( sprintf( i18n.progressCounts, number( p.counts.files ), number( p.counts.findings ) ) );
		}
	}

	function scanFinished( data ) {
		scan.running = false;
		window.clearTimeout( scan.timer );
		$( '.wpav-scan-cancel' ).prop( 'hidden', true );
		$( '.wpav-scan-start' ).prop( 'disabled', ! WPAV.canEdit );
		var p = data.progress || {};
		var $res = $( '.wpav-scan-result' );
		var text = p.cancelled ? i18n.scanStopped : i18n.scanDone;
		if ( ! p.cancelled && data.summary && data.summary.counts ) {
			var c = data.summary.counts;
			text += ' ' + sprintf( i18n.scanSummary, number( c.files ), number( c['new'] ), number( c.actions ) );
		}
		$res.text( text ).prop( 'hidden', false );
		$( '.wpav-progress' ).prop( 'hidden', true );
		// Refresh the cards (health, tiles, activity).
		window.setTimeout( function () {
			reloadWith( text, p.cancelled ? 'warning' : 'success' );
		}, 1500 );
	}

	function scanStep() {
		post( 'scan_step', {}, 90000 ).done( function ( data ) {
			scan.failures = 0;
			if ( data.progress && data.progress.running ) {
				renderProgress( data.progress );
				scan.timer = window.setTimeout( scanStep, 800 );
			} else {
				scanFinished( data );
			}
		} ).fail( function ( err ) {
			scan.failures++;
			if ( scan.failures >= 4 ) {
				scan.running = false;
				$( '.wpav-scan-result' ).text( i18n.scanSlow ).prop( 'hidden', false );
				return;
			}
			// The server may be busy with a slow step: try again a little later.
			scan.timer = window.setTimeout( scanStep, 3000 * scan.failures );
		} );
	}

	function scanLoop( progress ) {
		scan.running = true;
		scan.failures = 0;
		$( '.wpav-scan-start' ).prop( 'disabled', true );
		$( '.wpav-scan-cancel' ).prop( 'hidden', false );
		$( '.wpav-scan-result' ).prop( 'hidden', true );
		renderProgress( progress || { percent: 0, label: i18n.scanRunning } );
		scan.timer = window.setTimeout( scanStep, 300 );
	}

	$( document ).on( 'click', '.wpav-scan-start', function () {
		var $btn = $( this );
		$btn.prop( 'disabled', true );
		post( 'scan_start' ).done( function ( data ) {
			scanLoop( data.progress );
		} ).fail( function ( err ) {
			$btn.prop( 'disabled', false );
			notify( err.message, 'error' );
		} );
	} );

	$( document ).on( 'click', '.wpav-scan-cancel', function () {
		var $btn = $( this );
		busy( $btn, true );
		window.clearTimeout( scan.timer );
		post( 'scan_cancel' ).done( function ( data ) {
			busy( $btn, false );
			data.progress = data.progress || {};
			data.progress.cancelled = true;
			scanFinished( data );
		} ).fail( function ( err ) {
			busy( $btn, false );
			notify( err.message, 'error' );
			if ( scan.running ) {
				scan.timer = window.setTimeout( scanStep, 1000 );
			}
		} );
	} );

	/* ------------------------------------------------------------------
	 * Findings
	 * ------------------------------------------------------------------ */

	function detailRow( id ) {
		return $( '.wpav-findings tr.wpav-detail-row[data-for="' + id + '"]' );
	}

	function loadDetail( id, $row ) {
		var cols = $row.children( 'td, th' ).length || 7;
		var $detail = detailRow( id );
		if ( ! $detail.length ) {
			$detail = $( '<tr class="wpav-detail-row"><td></td></tr>' ).attr( 'data-for', id );
			$detail.children( 'td' ).attr( 'colspan', cols );
			$row.after( $detail );
		}
		$detail.children( 'td' ).html( '<p class="wpav-loading"></p>' ).find( '.wpav-loading' ).text( i18n.loading );
		return post( 'finding_detail', { id: id } ).done( function ( data ) {
			$detail.children( 'td' ).html( data.html || '' );
		} ).fail( function ( err ) {
			$detail.children( 'td' ).empty().append( $( '<p class="wpav-bad-text"></p>' ).text( err.message ) );
		} );
	}

	$( document ).on( 'click', '.wpav-toggle-detail', function () {
		var $btn = $( this );
		var id = $btn.data( 'id' );
		var $row = $btn.closest( 'tr' );
		var $detail = detailRow( id );
		if ( $detail.length && $detail.is( ':visible' ) ) {
			$detail.hide();
			$btn.attr( 'aria-expanded', 'false' );
			$row.removeClass( 'wpav-open' );
			return;
		}
		$btn.attr( 'aria-expanded', 'true' );
		$row.addClass( 'wpav-open' );
		if ( $detail.length ) {
			$detail.show();
			return;
		}
		loadDetail( id, $row );
	} );

	$( document ).on( 'click', '.wpav-act', function () {
		var $btn = $( this );
		var id = $btn.data( 'id' );
		var act = $btn.data( 'action' );
		if ( ! confirmed( $btn ) ) {
			return;
		}
		busy( $btn, true );
		// Claude can take a while on a large file.
		post( 'finding_action', { id: id, act: act }, 'analyze' === act ? 300000 : 120000 ).done( function ( data ) {
			if ( data.reload ) {
				reloadWith( data.message );
				return;
			}
			notify( data.message, 'success' );
			var $row = $( '.wpav-findings tr.wpav-row[data-id="' + id + '"]' );
			var wasOpen = detailRow( id ).is( ':visible' );
			if ( data.row && $row.length ) {
				var $new = $( data.row );
				$row.replaceWith( $new );
				if ( wasOpen ) {
					$new.addClass( 'wpav-open' ).find( '.wpav-toggle-detail' ).attr( 'aria-expanded', 'true' );
					loadDetail( id, $new );
				} else {
					detailRow( id ).remove();
				}
			} else {
				busy( $btn, false );
			}
		} ).fail( function ( err ) {
			busy( $btn, false );
			notify( err.message, 'error' );
		} );
	} );

	$( document ).on( 'change', '.wpav-check-all', function () {
		$( '.wpav-findings .wpav-check' ).prop( 'checked', this.checked );
	} );

	$( document ).on( 'click', '.wpav-bulk-apply', function () {
		var $btn = $( this );
		var act = $( '.wpav-bulk-action' ).val();
		var ids = $( '.wpav-findings .wpav-check:checked' ).map( function () {
			return this.value;
		} ).get();
		if ( ! act || ! ids.length ) {
			notify( i18n.selectFirst, 'warning' );
			return;
		}
		if ( ! window.confirm( i18n.confirm ) ) {
			return;
		}
		busy( $btn, true );
		post( 'finding_bulk', { act: act, ids: ids }, 'analyze' === act ? 600000 : 180000 ).done( function ( data ) {
			reloadWith( data.message );
		} ).fail( function ( err ) {
			busy( $btn, false );
			notify( err.message, 'error' );
		} );
	} );

	/* ------------------------------------------------------------------
	 * Accounts
	 * ------------------------------------------------------------------ */

	$( document ).on( 'click', '.wpav-user-act', function () {
		var $btn = $( this );
		if ( ! confirmed( $btn ) ) {
			return;
		}
		busy( $btn, true );
		post( 'user_action', { uid: $btn.data( 'uid' ), act: $btn.data( 'act' ) } ).done( function ( data ) {
			reloadWith( data.message );
		} ).fail( function ( err ) {
			busy( $btn, false );
			notify( err.message, 'error' );
		} );
	} );

	$( document ).on( 'click', '.wpav-users-confirm', function () {
		var $btn = $( this );
		var ids = $( '.wpav-confirm-user:checked' ).map( function () {
			return this.value;
		} ).get();
		if ( ! ids.length ) {
			notify( i18n.selectFirst, 'warning' );
			return;
		}
		busy( $btn, true );
		post( 'users_confirm', { ids: ids } ).done( function ( data ) {
			reloadWith( data.message );
		} ).fail( function ( err ) {
			busy( $btn, false );
			notify( err.message, 'error' );
		} );
	} );

	/* ------------------------------------------------------------------
	 * Quarantine
	 * ------------------------------------------------------------------ */

	$( document ).on( 'click', '.wpav-q-view', function () {
		var $btn = $( this );
		busy( $btn, true );
		post( 'quarantine_view', { qid: $btn.data( 'qid' ) } ).done( function ( data ) {
			busy( $btn, false );
			openModal( data.title, data.html );
		} ).fail( function ( err ) {
			busy( $btn, false );
			notify( err.message, 'error' );
		} );
	} );

	$( document ).on( 'click', '.wpav-q-act', function () {
		var $btn = $( this );
		if ( ! confirmed( $btn ) ) {
			return;
		}
		busy( $btn, true );
		post( 'quarantine_action', { qid: $btn.data( 'qid' ), act: $btn.data( 'act' ) } ).done( function ( data ) {
			reloadWith( data.message );
		} ).fail( function ( err ) {
			busy( $btn, false );
			notify( err.message, 'error' );
		} );
	} );

	/* ------------------------------------------------------------------
	 * Claude AI settings
	 * ------------------------------------------------------------------ */

	$( document ).on( 'click', '.wpav-key-toggle', function () {
		var $btn = $( this );
		var $input = $( '#' + $btn.attr( 'aria-controls' ) );
		var show = 'password' === $input.attr( 'type' );
		$input.attr( 'type', show ? 'text' : 'password' );
		$btn.text( show ? i18n.hide : i18n.show ).attr( 'aria-pressed', show ? 'true' : 'false' );
		$input.trigger( 'focus' );
	} );

	// Never let the browser keep a typed key in the field after leaving.
	$( window ).on( 'pagehide', function () {
		$( '#wpav-api-key' ).attr( 'type', 'password' );
	} );

	$( document ).on( 'click', '.wpav-ai-test', function () {
		var $btn = $( this );
		var $out = $( '.wpav-ai-result' );
		var typed = $.trim( $( '#wpav-api-key' ).val() || '' );
		if ( typed ) {
			// The test uses the saved key; a newly typed key must be saved first.
			$out.removeClass( 'is-ok' ).addClass( 'is-bad' ).text( i18n.saveKeyFirst );
			return;
		}
		busy( $btn, true );
		$out.removeClass( 'is-ok is-bad' ).text( i18n.working );
		post( 'ai_test', { kind: $btn.data( 'kind' ) }, 200000 ).done( function ( data ) {
			busy( $btn, false );
			$out.addClass( data.ok ? 'is-ok' : 'is-bad' ).text( data.message );
		} ).fail( function ( err ) {
			busy( $btn, false );
			$out.addClass( 'is-bad' ).text( err.message );
		} );
	} );

	$( document ).on( 'click', '.wpav-ai-remove', function () {
		var $btn = $( this );
		if ( ! window.confirm( i18n.confirmKey ) ) {
			return;
		}
		busy( $btn, true );
		post( 'ai_remove_key' ).done( function ( data ) {
			reloadWith( data.message );
		} ).fail( function ( err ) {
			busy( $btn, false );
			notify( err.message, 'error' );
		} );
	} );

	/* ------------------------------------------------------------------
	 * Tools
	 * ------------------------------------------------------------------ */

	function toolOutput( $btn, tool ) {
		var $scope = $btn.closest( '.wpav-tool-card, .wpav-card, li' );
		var $out = $scope.find( '.wpav-tool-result' ).filter( function () {
			return ( ' ' + ( $( this ).attr( 'data-for' ) || '' ) + ' ' ).indexOf( ' ' + tool + ' ' ) > -1;
		} ).first();
		return $out;
	}

	$( document ).on( 'click', '.wpav-tool', function () {
		var $btn = $( this );
		var tool = $btn.data( 'tool' );
		if ( ! confirmed( $btn ) ) {
			return;
		}
		var $out = toolOutput( $btn, tool );
		busy( $btn, true );
		$out.removeClass( 'is-ok is-bad' ).text( i18n.working );
		post( 'tool', { tool: tool }, 180000 ).done( function ( data ) {
			busy( $btn, false );
			if ( data.html ) {
				$out.html( data.html );
			} else {
				$out.addClass( 'is-ok' ).text( data.message || i18n.scanDone );
			}
			if ( data.logout ) {
				$out.text( ( data.message ? data.message + ' ' : '' ) + i18n.signedOut );
				window.setTimeout( function () {
					window.location.href = WPAV.urls.login;
				}, 3000 );
			} else if ( data.reload ) {
				reloadWith( data.message );
			}
		} ).fail( function ( err ) {
			busy( $btn, false );
			$out.addClass( 'is-bad' ).text( err.message );
		} );
	} );

	/* ------------------------------------------------------------------
	 * Login lockouts, notices, checklist, log
	 * ------------------------------------------------------------------ */

	$( document ).on( 'click', '.wpav-unlock-ip', function () {
		var $btn = $( this );
		busy( $btn, true );
		post( 'unlock_ip', { ip: $btn.data( 'ip' ) } ).done( function ( data ) {
			$btn.closest( 'tr' ).fadeOut( 150 );
			notify( data.message, 'success' );
		} ).fail( function ( err ) {
			busy( $btn, false );
			notify( err.message, 'error' );
		} );
	} );

	// WordPress' own dismiss button on WPAV notices, and "Hide" links.
	$( document ).on( 'click', '.wpav-notice[data-wpav-dismiss] .notice-dismiss, button[data-wpav-dismiss]', function () {
		var $el = $( this ).closest( '[data-wpav-dismiss]' );
		var notice = $el.attr( 'data-wpav-dismiss' );
		post( 'dismiss', { notice: notice } );
		if ( $el.is( 'button' ) ) {
			$el.closest( '.wpav-card, section' ).slideUp( 150 );
		}
	} );

	$( document ).on( 'change', '.wpav-check-item', function () {
		var $box = $( this );
		$box.closest( 'li' ).toggleClass( 'wpav-done', this.checked );
		post( 'checklist', { item: $box.data( 'item' ), done: this.checked ? 1 : 0 } ).fail( function ( err ) {
			notify( err.message, 'error' );
		} );
	} );

	$( document ).on( 'click', '.wpav-log-clear', function () {
		var $btn = $( this );
		if ( ! window.confirm( i18n.confirmClear ) ) {
			return;
		}
		busy( $btn, true );
		post( 'log_clear' ).done( function () {
			window.location.href = window.location.href.split( '&paged=' )[ 0 ];
		} ).fail( function ( err ) {
			busy( $btn, false );
			notify( err.message, 'error' );
		} );
	} );

	/* ------------------------------------------------------------------
	 * Start
	 * ------------------------------------------------------------------ */

	$( function () {
		showStoredFlash();

		// A scan that is already running (started elsewhere or before a reload).
		if ( WPAV.scan && WPAV.scan.running && $( '.wpav-progress' ).length ) {
			scanLoop( WPAV.scan );
		}

		// Jump to a quarantine entry linked from an issue.
		var $focus = $( '.wpav-focus' ).first();
		if ( $focus.length ) {
			$( 'html, body' ).animate( { scrollTop: $focus.offset().top - 80 }, 200 );
		}

		// Read-only visitors (not approved) cannot use action buttons.
		if ( ! WPAV.canEdit ) {
			$( '.wpav-act, .wpav-bulk-apply, .wpav-q-act, .wpav-tool, .wpav-ai-test, .wpav-scan-start' ).prop( 'disabled', true );
		}
	} );
}( jQuery, window.WPAV ) );

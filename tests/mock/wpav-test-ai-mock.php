<?php
/**
 * Local test site only (must-use plugin): sends WPAV's Claude requests to
 * the local mock (tests/mock/claude.php). MOCK-CLEAN
 */

add_filter(
	'wpav_ai_endpoint',
	static function () {
		return 'http://localhost/wpav-mock/claude.php/messages';
	}
);
add_filter(
	'wpav_ai_models_endpoint',
	static function () {
		return 'http://localhost/wpav-mock/claude.php/models/';
	}
);

<?php
/**
 * Builds WPAV's e-mails with PHPMailer exactly as they would be sent (but
 * without sending them) and checks the MIME structure: HTML + plain-text
 * parts and the logo embedded as an inline image (cid:).
 */

require __DIR__ . '/bootstrap.php';

require_once ABSPATH . WPINC . '/PHPMailer/PHPMailer.php';
require_once ABSPATH . WPINC . '/PHPMailer/SMTP.php';
require_once ABSPATH . WPINC . '/PHPMailer/Exception.php';

/**
 * Mailer that builds the message and keeps it instead of sending it.
 */
class WPAV_Test_Mailer extends PHPMailer\PHPMailer\PHPMailer {
	/**
	 * Built messages.
	 *
	 * @var string[]
	 */
	public $captured = array();

	/**
	 * Builds the MIME message only.
	 *
	 * @return bool
	 */
	public function send() {
		if ( ! $this->preSend() ) {
			return false;
		}
		$this->captured[] = $this->getSentMIMEMessage();
		return true;
	}
}

remove_all_filters( 'pre_wp_mail' ); // The test site's mail catcher.
add_filter(
	'wp_mail_from',
	static function () {
		return 'wordpress@example.test'; // "wordpress@localhost" is not a valid address.
	}
);
global $phpmailer;
$phpmailer = new WPAV_Test_Mailer( true );

$res = WPAV_Notifier::send_test();
echo 'send_test: ' . wp_json_encode( $res ) . "\n";
$mime = end( $phpmailer->captured );
file_put_contents( dirname( __DIR__ ) . '/mail/test-message.eml', $mime );

wpav_check( 'message built', '' !== (string) $mime, strlen( (string) $mime ) . ' bytes' );
wpav_check( 'HTML part', false !== stripos( $mime, 'Content-Type: text/html' ) );
wpav_check( 'plain-text part', false !== stripos( $mime, 'Content-Type: text/plain' ) );
wpav_check( 'logo embedded inline', (bool) preg_match( '/Content-ID: <[^>]+>/i', $mime ) && false !== stripos( $mime, 'Content-Disposition: inline' ) );
wpav_check( 'HTML refers to the embedded logo', false !== strpos( $mime, 'cid:' ) );
wpav_check( 'no remote logo URL left', false === strpos( quoted_printable_decode( $mime ), WPAV_URL . 'assets/images/logo-email.png' ) );
wpav_check( 'no API key or secrets in the message', false === stripos( $mime, 'sk-ant-' ) );

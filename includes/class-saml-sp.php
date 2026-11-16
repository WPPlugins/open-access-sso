<?php
/**
 * Core SAML 2.0 Service Provider Engine.
 *
 * Handles SP metadata generation, AuthnRequest creation, SAML Response
 * validation, and Single Logout (SLO) flows. This is the security-critical
 * heart of the plugin — all XML signature verification, condition checks,
 * replay protection, and timing validation live here.
 *
 * Uses `robrichards/xmlseclibs` (MIT) for cryptographic operations.
 *
 * @package OpenAccessSSO
 * @since   1.0.0
 */

namespace OpenAccessSSO; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedNamespaceFound -- OpenAccessSSO is the plugin's unique namespace (a valid prefix per the WP plugin guidelines).

// phpcs:disable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- DOM API uses camelCase properties.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception messages are not HTML output.

use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;
use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\RSA\PrivateKey as RSAPrivateKey;

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class SAML_SP
 *
 * Core SAML 2.0 Service Provider implementation. Provides methods for
 * metadata generation, authentication request creation, response processing,
 * and single logout flows.
 *
 * @since 1.0.0
 */
class SAML_SP implements Protocol_Engine {

	/**
	 * SAML 2.0 protocol namespace.
	 *
	 * @since 1.0.0
	 * @var string
	 */
	private const NS_SAMLP = 'urn:oasis:names:tc:SAML:2.0:protocol';

	/**
	 * SAML 2.0 assertion namespace.
	 *
	 * @since 1.0.0
	 * @var string
	 */
	private const NS_SAML = 'urn:oasis:names:tc:SAML:2.0:assertion';

	/**
	 * SAML 2.0 metadata namespace.
	 *
	 * @since 1.0.0
	 * @var string
	 */
	private const NS_MD = 'urn:oasis:names:tc:SAML:2.0:metadata';

	/**
	 * XML Digital Signature namespace.
	 *
	 * @since 1.0.0
	 * @var string
	 */
	private const NS_DS = 'http://www.w3.org/2000/09/xmldsig#';

	/**
	 * Decryption failures within one window that constitute a burst.
	 *
	 * A detection threshold, not a security boundary — nothing is blocked, and
	 * single-use session keys already cap the symmetric attack at one query. Set so a
	 * user fighting a broken IdP config does not trip it, while an oracle attempt,
	 * which needs thousands of queries, trips it within seconds.
	 *
	 * @since 2.7.0
	 * @var int
	 */
	private const DECRYPT_FAILURE_THRESHOLD = 10;

	/**
	 * The burst window, in seconds. One entry is recorded per window.
	 *
	 * @since 2.7.0
	 * @var int
	 */
	private const DECRYPT_FAILURE_WINDOW = 300;

	/**
	 * Wrapped-key reuse sightings within one window that constitute a burst.
	 *
	 * Deliberately separate from, and much higher than, DECRYPT_FAILURE_THRESHOLD.
	 * A user hitting back or double-submitting re-POSTs the same SAML Response, which
	 * now fails inside consume_wrapped_key() rather than at the later assertion-replay
	 * check — that is a benign, individually rare event, and does not reach 25
	 * resubmissions in a five-minute window for one IdP even at a busy morning login
	 * peak (observed: ~10 in 300s across ~851 users is plausible; 25 is not). An actual
	 * oracle attempt blows past 25 quickly. And post-A5 an attacker gets only one query
	 * per captured wrapped key — the RSA unwrap never runs a second time on it — so
	 * sustained reuse of the SAME key is itself the signal worth alerting on, distinct
	 * from ordinary decryption failures.
	 *
	 * @since 2.7.0
	 * @var int
	 */
	private const KEY_REUSE_BURST_THRESHOLD = 25;

	/**
	 * SAML HTTP-Redirect binding URI.
	 *
	 * @since 1.0.0
	 * @var string
	 */
	private const BINDING_REDIRECT = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect';

	/**
	 * SAML HTTP-POST binding URI.
	 *
	 * @since 1.0.0
	 * @var string
	 */
	private const BINDING_POST = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST';

	/**
	 * IdP configuration model instance.
	 *
	 * @since 1.0.0
	 * @var IdP_Config
	 */
	private $idp_config;

	/**
	 * What the IdP actually negotiated on the last decryption, for diagnostics.
	 *
	 * Captured during decrypt_assertion() because the EncryptedData node no longer
	 * exists by the time response_validated is written. Empty for an unencrypted
	 * assertion.
	 *
	 * @since 2.7.0
	 * @var array<string, string>
	 */
	private array $decryption_summary = array();

	/**
	 * Whether the most recent decrypt_assertion() failure was a wrapped-key reuse.
	 *
	 * Set false at the top of decrypt_assertion() and true immediately before the
	 * reuse throw in consume_wrapped_key(), so process_response()'s catch can count a
	 * reuse in record_key_reuse()'s own bucket without ALSO counting it against
	 * record_decrypt_failure() — a benign resubmission burst would otherwise force-write
	 * decrypt_failure_burst too, training the operator to ignore the one alert a live
	 * site actually depends on.
	 *
	 * A plain boolean rather than a dedicated exception subclass: this plugin's
	 * autoloader classmap has previously gone stale when a class was added, and a new
	 * class file is not worth that risk for a per-request flag on an object that is
	 * built fresh for every request anyway.
	 *
	 * @since 2.7.0
	 * @var bool
	 */
	private bool $last_decrypt_failure_was_key_reuse = false;

	/**
	 * Constructor.
	 *
	 * @since 1.0.0
	 *
	 * @param IdP_Config|null $idp_config Optional IdP config instance for dependency injection.
	 */
	public function __construct( ?IdP_Config $idp_config = null ) {
		$this->idp_config = $idp_config ?? new IdP_Config();
	}

	/*
	|----------------------------------------------------------------------
	| SP Metadata
	|----------------------------------------------------------------------
	*/

	/**
	 * Generate SP metadata XML string.
	 *
	 * Produces a valid SAML 2.0 EntityDescriptor document describing this
	 * Service Provider, including its ACS endpoint, SLO endpoint, supported
	 * NameID format, and optional signing certificate.
	 *
	 * @since 1.0.0
	 *
	 * @return string Complete SP metadata XML document.
	 */
	public function generate_metadata(): string {
		$entity_id = $this->get_sp_entity_id();
		$acs_url   = $this->get_acs_url();
		$slo_url   = $this->get_slo_url();

		$doc = new \DOMDocument( '1.0', 'UTF-8' );

		// EntityDescriptor root element.
		$entity_descriptor = $doc->createElementNS( self::NS_MD, 'md:EntityDescriptor' );
		$entity_descriptor->setAttribute( 'entityID', $entity_id );
		$entity_descriptor->setAttribute( 'validUntil', gmdate( 'Y-m-d\TH:i:s\Z', time() + YEAR_IN_SECONDS ) );
		$doc->appendChild( $entity_descriptor );

		// SPSSODescriptor.
		$sp_descriptor = $doc->createElementNS( self::NS_MD, 'md:SPSSODescriptor' );
		$sp_descriptor->setAttribute( 'AuthnRequestsSigned', oasso_get_setting( 'sign_authn_requests', false ) ? 'true' : 'false' );
		$sp_descriptor->setAttribute( 'WantAssertionsSigned', 'true' );
		$sp_descriptor->setAttribute( 'protocolSupportEnumeration', self::NS_SAMLP );
		$entity_descriptor->appendChild( $sp_descriptor );

		// Signing certificate (if configured).
		$sp_cert = oasso_get_setting( 'sp_certificate', '' );

		if ( ! empty( $sp_cert ) ) {
			// Strip PEM headers and whitespace, store only the base64 body.
			$cert_body = preg_replace( '/\s+/', '', $sp_cert );
			$cert_body = str_replace( array( '-----BEGINCERTIFICATE-----', '-----ENDCERTIFICATE-----' ), '', $cert_body );

			// Signing KeyDescriptor.
			$key_descriptor_signing = $doc->createElementNS( self::NS_MD, 'md:KeyDescriptor' );
			$key_descriptor_signing->setAttribute( 'use', 'signing' );
			$sp_descriptor->appendChild( $key_descriptor_signing );

			$key_info_signing = $doc->createElementNS( self::NS_DS, 'ds:KeyInfo' );
			$key_descriptor_signing->appendChild( $key_info_signing );

			$x509_data_signing = $doc->createElementNS( self::NS_DS, 'ds:X509Data' );
			$key_info_signing->appendChild( $x509_data_signing );

			$x509_cert_signing = $doc->createElementNS( self::NS_DS, 'ds:X509Certificate', $cert_body );
			$x509_data_signing->appendChild( $x509_cert_signing );

			// Encryption KeyDescriptor — use separate encryption cert if configured, otherwise reuse signing cert.
			$sp_enc_cert = oasso_get_setting( 'sp_encryption_certificate', '' );
			$enc_cert_body = $cert_body;

			if ( ! empty( $sp_enc_cert ) ) {
				$enc_cert_body = preg_replace( '/\s+/', '', $sp_enc_cert );
				$enc_cert_body = str_replace( array( '-----BEGINCERTIFICATE-----', '-----ENDCERTIFICATE-----' ), '', $enc_cert_body );
			}

			$key_descriptor_encryption = $doc->createElementNS( self::NS_MD, 'md:KeyDescriptor' );
			$key_descriptor_encryption->setAttribute( 'use', 'encryption' );
			$sp_descriptor->appendChild( $key_descriptor_encryption );

			$key_info_encryption = $doc->createElementNS( self::NS_DS, 'ds:KeyInfo' );
			$key_descriptor_encryption->appendChild( $key_info_encryption );

			$x509_data_encryption = $doc->createElementNS( self::NS_DS, 'ds:X509Data' );
			$key_info_encryption->appendChild( $x509_data_encryption );

			$x509_cert_encryption = $doc->createElementNS( self::NS_DS, 'ds:X509Certificate', $enc_cert_body );
			$x509_data_encryption->appendChild( $x509_cert_encryption );

			// Advertise the encryption algorithms the SP can actually decrypt, so a
			// metadata-honouring IdP (e.g. NetIQ) encrypts with RSA-OAEP + AES-GCM/CBC
			// instead of the legacy RSA-1.5 / TripleDES that
			// assert_decryption_algorithms_allowed() refuses by default. These URIs are the
			// SAME constants as that allowlist, so the advertisement can't drift from what
			// we accept. Per the md schema, EncryptionMethod follows KeyInfo in KeyDescriptor.
			$advertised_enc_algorithms = array(
				// RSA-OAEP key transport — both the xmlenc#rsa-oaep-mgf1p and xmlenc11#rsa-oaep
				// forms. The SP decrypts any OAEP digest (SHA-1/256/384/512) via phpseclib
				// (see unwrap_session_key()), so we advertise the key transports without pinning
				// a digest and let the IdP choose; runtime handles whatever it sends.
				XMLSecurityKey::RSA_OAEP_MGF1P,
				XMLSecurityKey::RSA_OAEP,
				XMLSecurityKey::AES256_GCM, // AES-GCM data (preferred)
				XMLSecurityKey::AES128_GCM,
				XMLSecurityKey::AES256_CBC, // AES-CBC data (interop fallback)
				XMLSecurityKey::AES128_CBC,
			);

			foreach ( $advertised_enc_algorithms as $algorithm ) {
				$enc_method = $doc->createElementNS( self::NS_MD, 'md:EncryptionMethod' );
				$enc_method->setAttribute( 'Algorithm', $algorithm );
				$key_descriptor_encryption->appendChild( $enc_method );
			}
		}

		// SingleLogoutService (redirect binding).
		$slo_service = $doc->createElementNS( self::NS_MD, 'md:SingleLogoutService' );
		$slo_service->setAttribute( 'Binding', self::BINDING_REDIRECT );
		$slo_service->setAttribute( 'Location', $slo_url );
		$sp_descriptor->appendChild( $slo_service );

		// NameIDFormats — advertise all supported formats.
		$nameid_formats = array(
			'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
			'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
			'urn:oasis:names:tc:SAML:2.0:nameid-format:transient',
			'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified',
		);

		foreach ( $nameid_formats as $format ) {
			$nameid_element = $doc->createElementNS( self::NS_MD, 'md:NameIDFormat', $format );
			$sp_descriptor->appendChild( $nameid_element );
		}

		// AssertionConsumerService (POST binding).
		$acs_service = $doc->createElementNS( self::NS_MD, 'md:AssertionConsumerService' );
		$acs_service->setAttribute( 'Binding', self::BINDING_POST );
		$acs_service->setAttribute( 'Location', $acs_url );
		$acs_service->setAttribute( 'index', '1' );
		$sp_descriptor->appendChild( $acs_service );

		$doc->formatOutput = true;

		return $doc->saveXML();
	}

	/*
	|----------------------------------------------------------------------
	| AuthnRequest
	|----------------------------------------------------------------------
	*/

	/**
	 * Create a SAML AuthnRequest for the given Identity Provider.
	 *
	 * Builds the AuthnRequest XML, encodes it for the IdP's preferred
	 * binding (redirect or POST), and stores the request ID transiently
	 * for replay protection during response processing.
	 *
	 * @since 1.0.0
	 *
	 * @param string $idp_slug    The slug of the target Identity Provider.
	 * @param string $relay_state Optional RelayState URL to pass through the IdP.
	 *
	 * @return array {
	 *     Request payload keyed by binding type.
	 *
	 *     @type string $binding    'redirect' or 'post'.
	 *     @type string $url        Redirect URL (populated for redirect binding).
	 *     @type string $form       Auto-submit HTML form (populated for POST binding).
	 *     @type string $request_id The SAML AuthnRequest ID — caller can use it
	 *                              to correlate side-channel state with the
	 *                              response's InResponseTo. Added in 2.0.1.
	 * }
	 *
	 * @throws \RuntimeException If the IdP configuration cannot be loaded.
	 */
	public function start_login( string $idp_slug, string $relay_state = '' ): array {
		$idp = $this->load_idp_config( $idp_slug );

		$request_id    = $this->generate_request_id();
		$issue_instant = $this->generate_timestamp();
		$entity_id     = $this->get_sp_entity_id();
		$acs_url       = $this->get_acs_url();
		if ( empty( $idp['sso_url'] ) ) {
			throw new \RuntimeException(
				__( 'IdP SSO URL is not configured. Cannot create AuthnRequest.', 'open-access-sso' )
			);
		}

		$destination = $idp['sso_url'];
		$nameid_format = ! empty( $idp['nameid_format'] ) ? $idp['nameid_format'] : 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';

		// Build AuthnRequest XML.
		$xml  = '<?xml version="1.0" encoding="UTF-8"?>';
		$xml .= '<samlp:AuthnRequest';
		$xml .= ' xmlns:samlp="' . self::NS_SAMLP . '"';
		$xml .= ' xmlns:saml="' . self::NS_SAML . '"';
		$xml .= ' ID="' . esc_attr( $request_id ) . '"';
		$xml .= ' Version="2.0"';
		$xml .= ' IssueInstant="' . esc_attr( $issue_instant ) . '"';
		$xml .= ' Destination="' . esc_attr( $destination ) . '"';
		$xml .= ' ProtocolBinding="' . self::BINDING_POST . '"';
		$xml .= ' AssertionConsumerServiceURL="' . esc_attr( $acs_url ) . '">';
		$xml .= '<saml:Issuer>' . esc_html( $entity_id ) . '</saml:Issuer>';
		$xml .= '<samlp:NameIDPolicy';
		$xml .= ' Format="' . esc_attr( $nameid_format ) . '"';
		$xml .= ' AllowCreate="true"/>';
		$xml .= '</samlp:AuthnRequest>';

		// Store request ID for replay protection (atomic DB + transient fallback).
		$clock_skew = $this->get_clock_skew();
		$ttl        = max( $clock_skew * 2, 600 );
		$store_ok   = Replay_Store::consume( 'request:' . $request_id, $ttl );
		set_transient( 'oasso_req_' . $request_id, time(), $ttl );

		// DIAG (diag/inresponseto-tracking): record what we just stored, so
		// we can compare byte-for-byte against the InResponseTo that comes
		// back. $store_ok === true means the row was newly inserted; false
		// means INSERT IGNORE saw a duplicate (should be impossible with a
		// fresh random ID — flags table-missing or wpdb-error scenarios).
		Debug_Logger::log(
			'authn_request_issued',
			'AuthnRequest issued — replay-store row inserted',
			array(
				'idp_slug'   => $idp_slug,
				'request_id' => $request_id,
				'store_ok'   => $store_ok,
				'ttl'        => $ttl,
			)
		);

		// Encode based on binding type.
		$binding = $idp['sso_binding'] ?? 'redirect';

		// Sign the request if signing is enabled.
		$sign_requests  = oasso_get_setting( 'sign_authn_requests', false );
		$sp_private_key = oasso_get_setting( 'sp_private_key', '' );
		$sp_certificate = oasso_get_setting( 'sp_certificate', '' );

		if ( $sign_requests && ! empty( $sp_private_key ) && ! empty( $sp_certificate ) ) {
			if ( 'post' === $binding ) {
				$xml = $this->sign_xml_message( $xml, $sp_private_key, $sp_certificate );
			}

			$result = $this->encode_saml_message_signed(
				$xml,
				$destination,
				$binding,
				$relay_state,
				'SAMLRequest',
				$sp_private_key
			);
		} else {
			$result = $this->encode_saml_message( $xml, $destination, $binding, $relay_state, 'SAMLRequest' );
		}

		// Expose request_id so callers can correlate this AuthnRequest with the
		// SAML response's InResponseTo. Test Connection uses this to store a
		// transient at initiate-time (when the admin's auth cookie is reliably
		// present) and look it up at ACS time (when the cross-origin POST from
		// the IdP may not carry the WP auth cookie at all).
		$result['request_id'] = $request_id;

		return $result;
	}

	/*
	|----------------------------------------------------------------------
	| Response Processing
	|----------------------------------------------------------------------
	*/

	/**
	 * Process and validate a SAML Response from the Identity Provider.
	 *
	 * Performs the following security checks in order:
	 *  1. Base64 decode and XML parse with XXE prevention
	 *  2. Status code validation (must be Success)
	 *  3. XML signature verification against the IdP's certificate
	 *  4. Conditions validation (NotBefore, NotOnOrAfter with clock skew)
	 *  4d. Freshness — IssueInstant age bound (CWE-294 residual)
	 *  4e. Hard maximum declared assertion lifetime (CWE-294 residual)
	 *  5. Audience restriction validation (must match SP entity ID)
	 *  6. Replay protection (InResponseTo must match a stored request ID)
	 *  7. Attribute and NameID extraction
	 *
	 * @since 1.0.0
	 *
	 * @param string $saml_response_b64 The base64-encoded SAML Response.
	 * @param string $idp_slug          The slug of the Identity Provider.
	 *
	 * @return array {
	 *     Parsed assertion data.
	 *
	 *     @type string $name_id        The NameID value from the assertion.
	 *     @type string $name_id_format The NameID format URI.
	 *     @type string $session_index  The SessionIndex from the assertion.
	 *     @type array  $attributes     Associative array of SAML attributes.
	 *     @type string $in_response_to The InResponseTo value (the request_id of
	 *                                  the original AuthnRequest) — empty string
	 *                                  for IdP-initiated flows. Added in 2.0.1.
	 * }
	 *
	 * @throws \RuntimeException On any validation failure.
	 */
	public function complete_login( string $idp_slug, array $request ): array {
		$saml_response_b64 = (string) ( $request['SAMLResponse'] ?? '' );

		// Reject an oversized message before any decode/parse work (unauthenticated
		// DoS guard; see oasso_max_saml_message_bytes() in includes/helpers.php).
		if ( oasso_saml_message_too_large( $saml_response_b64 ) ) {
			throw new \RuntimeException(
				__( 'SAML Response exceeds the maximum allowed size.', 'open-access-sso' )
			);
		}

		$idp = $this->load_idp_config( $idp_slug );

		// Step 1: Decode and parse XML with XXE prevention.
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Required for SAML protocol.
		$xml_string = base64_decode( $saml_response_b64, true );

		if ( false === $xml_string || empty( $xml_string ) ) {
			throw new \RuntimeException(
				__( 'Invalid base64 encoding in SAML Response.', 'open-access-sso' )
			);
		}

		$doc = $this->parse_xml_safely( $xml_string );

		// Register namespaces for XPath queries.
		$xpath = new \DOMXPath( $doc );
		$xpath->registerNamespace( 'samlp', self::NS_SAMLP );
		$xpath->registerNamespace( 'saml', self::NS_SAML );
		$xpath->registerNamespace( 'ds', self::NS_DS );

		// Step 2: Validate Status — must be Success.
		$this->validate_response_status( $xpath, $doc );

		// Step 2b: If the Response itself is signed, verify that signature
		// BEFORE decrypting any EncryptedAssertion. The Response signature
		// covers the EncryptedAssertion wrapper, so a pre-decryption check
		// prevents a signature-wrapping attacker from substituting ciphertext
		// whose plaintext they control. If only the Assertion is signed
		// (inside an EncryptedAssertion), the signature check happens after
		// decryption further down.
		$response_signature_verified = $this->validate_response_level_signature( $doc, $xpath, $idp );

		// Step 2c: Decrypt encrypted assertions (if present).
		$encrypted_assertions = $xpath->query( '//saml:EncryptedAssertion' );

		if ( $encrypted_assertions->length > 0 ) {
			// A5: opt-in strict gate — refuse to decrypt at all without a verified
			// Response-level signature. Off by default; see the method's docblock.
			$this->assert_response_signature_for_encrypted( $response_signature_verified, $idp_slug, $idp );

			try {
				$doc = $this->decrypt_assertion( $doc, $idp_slug, $idp );
			} catch ( \Throwable $e ) {
				// Rethrown unchanged — nothing downstream may see a different error, and
				// the visitor-facing message is collapsed by handle_acs() either way. The
				// counter call is wrapped in its own try/catch, below, so that guarantee is
				// structural rather than incidental: nothing in it throws today
				// (sanitize_key(), the transient functions, Debug_Logger::log()), but if it
				// ever did, that exception must never replace the real one being rethrown here.
				try {
					// Skip the ordinary-failure counter when this was a wrapped-key reuse —
					// consume_wrapped_key() already recorded it in record_key_reuse()'s own
					// bucket, and double-counting it here would force-write decrypt_failure_burst
					// on benign resubmissions.
					if ( ! $this->last_decrypt_failure_was_key_reuse ) {
						$this->record_decrypt_failure( $idp_slug );
					}
				} catch ( \Throwable $counter_error ) {
					// Diagnostic-only failure. Deliberately swallowed: $e above, not this, is
					// what the caller (and the visitor-facing error page) must see.
				}
				throw $e;
			}

			// Re-create XPath after DOM modification.
			$xpath = new \DOMXPath( $doc );
			$xpath->registerNamespace( 'samlp', self::NS_SAMLP );
			$xpath->registerNamespace( 'saml', self::NS_SAML );
			$xpath->registerNamespace( 'ds', self::NS_DS );
		}

		// Locate the Assertion element.
		$assertions = $xpath->query( '//saml:Assertion' );

		if ( 0 === $assertions->length ) {
			throw new \RuntimeException(
				__( 'No Assertion found in SAML Response.', 'open-access-sso' )
			);
		}

		if ( $assertions->length > 1 ) {
			throw new \RuntimeException(
				__( 'SAML Response contains multiple Assertion elements. Only single-assertion responses are supported.', 'open-access-sso' )
			);
		}

		$assertion = $assertions->item( 0 );

		// Validate mandatory Assertion attributes per SAML 2.0 Core §2.3.3.
		if ( ! $assertion->hasAttribute( 'ID' ) || '' === $assertion->getAttribute( 'ID' ) ) {
			throw new \RuntimeException(
				__( 'SAML Assertion is missing the required ID attribute.', 'open-access-sso' )
			);
		}

		$assertion_version = $assertion->getAttribute( 'Version' );
		if ( ! empty( $assertion_version ) && '2.0' !== $assertion_version ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: %s: the assertion Version value */
					__( 'Unsupported SAML Assertion version: %s. Only 2.0 is supported.', 'open-access-sso' ),
					esc_html( $assertion_version )
				)
			);
		}

		// Step 3: Validate signature on the (now-decrypted) Assertion. Skip
		// if the Response-level signature was already verified at step 2b —
		// that check covers the entire Response, including the Assertion.
		if ( ! $response_signature_verified ) {
			$this->validate_signature( $doc, $xpath, $idp );
		}

		// Step 3b: Validate Destination (SAML spec 3.2.2).
		$this->validate_destination( $doc );

		// Step 3c: Validate Issuer (Response optional, Assertion mandatory).
		$this->validate_issuer( $xpath, $assertion, $idp );

		// Step 4: Validate Conditions (NotBefore, NotOnOrAfter).
		$clock_skew = $this->get_clock_skew();
		$this->validate_conditions( $xpath, $assertion, $clock_skew );

		// Step 4b: Validate SubjectConfirmationData timing and recipient.
		$this->validate_subject_confirmation( $xpath, $assertion, $clock_skew );

		// Step 4c: Require at least one enforceable expiry boundary (CWE-613).
		$this->validate_expiry_present( $xpath, $assertion );

		// Step 4d: Reject a stale or future-dated assertion (CWE-294 residual).
		$max_age = $this->resolve_assertion_bound( 'assertion_max_age', 600, $idp_slug, $idp );
		$this->validate_issue_instant( $assertion, $max_age, $clock_skew );

		// Step 4e: Reject an absurdly long declared validity window (CWE-294 residual).
		$max_lifetime = $this->resolve_assertion_bound( 'assertion_max_lifetime', 86400, $idp_slug, $idp );
		$this->validate_assertion_lifetime( $xpath, $assertion, $max_lifetime );

		// Step 5: Validate Audience.
		$this->validate_audience( $xpath, $assertion );

		// Step 6: Replay protection — check InResponseTo.
		$this->validate_in_response_to( $doc );

		// Step 7: Extract NameID, SessionIndex, and Attributes.
		$name_id        = '';
		$name_id_format = '';
		$session_index  = '';
		$attributes     = array();

		// NameID — check for plain NameID first, then decrypt EncryptedID if present.
		$name_id_nodes = $xpath->query( './/saml:Subject/saml:NameID', $assertion );

		if ( $name_id_nodes->length > 0 ) {
			$name_id_node   = $name_id_nodes->item( 0 );
			$name_id        = trim( $name_id_node->textContent );
			$format_attr    = $name_id_node->getAttribute( 'Format' );
			$name_id_format = ! empty( $format_attr ) ? $format_attr : '';
		}

		// Handle EncryptedID (IdP encrypts the NameID separately).
		if ( empty( $name_id ) ) {
			$encrypted_id_nodes = $xpath->query( './/saml:Subject/saml:EncryptedID', $assertion );

			if ( $encrypted_id_nodes->length > 0 ) {
				$this->decrypt_encrypted_id( $doc, $encrypted_id_nodes->item( 0 ) );

				// Re-create XPath after DOM modification.
				$xpath = new \DOMXPath( $doc );
				$xpath->registerNamespace( 'samlp', self::NS_SAMLP );
				$xpath->registerNamespace( 'saml', self::NS_SAML );
				$xpath->registerNamespace( 'ds', self::NS_DS );

				// Re-locate the assertion (DOM was modified by decryption).
				$reasserted = $xpath->query( '//saml:Assertion' );

				if ( 0 === $reasserted->length ) {
					throw new \RuntimeException(
						__( 'Assertion lost after EncryptedID decryption.', 'open-access-sso' )
					);
				}

				$assertion     = $reasserted->item( 0 );
				$name_id_nodes = $xpath->query( './/saml:Subject/saml:NameID', $assertion );

				if ( $name_id_nodes->length > 0 ) {
					$name_id_node   = $name_id_nodes->item( 0 );
					$name_id        = trim( $name_id_node->textContent );
					$format_attr    = $name_id_node->getAttribute( 'Format' );
					$name_id_format = ! empty( $format_attr ) ? $format_attr : '';
				}
			}
		}

		if ( empty( $name_id ) ) {
			throw new \RuntimeException(
				__( 'NameID not found in SAML Response.', 'open-access-sso' )
			);
		}

		// SessionIndex.
		$authn_nodes = $xpath->query( './/saml:AuthnStatement', $assertion );

		if ( $authn_nodes->length > 0 ) {
			$session_attr  = $authn_nodes->item( 0 )->getAttribute( 'SessionIndex' );
			$session_index = ! empty( $session_attr ) ? $session_attr : '';
		}

		// Attributes.
		$attr_nodes = $xpath->query( './/saml:AttributeStatement/saml:Attribute', $assertion );

		for ( $i = 0; $i < $attr_nodes->length; $i++ ) {
			$attr_node = $attr_nodes->item( $i );
			$attr_name = $attr_node->getAttribute( 'Name' );

			if ( empty( $attr_name ) ) {
				continue;
			}

			$values      = array();
			$value_nodes = $xpath->query( 'saml:AttributeValue', $attr_node );

			for ( $j = 0; $j < $value_nodes->length; $j++ ) {
				$values[] = trim( $value_nodes->item( $j )->textContent );
			}

			$attributes[ $attr_name ] = $values;
		}

		// Extract InResponseTo from the Response root element (empty for
		// IdP-initiated flows). Already validated by validate_in_response_to()
		// above; we re-read here only to return it to the caller so Test
		// Connection's transient lookup can correlate this response with the
		// request_id captured at initiate time. Read against the root element
		// of the (possibly post-decryption) $doc — the same source the
		// validator used.
		$in_response_to = '';
		$response_root  = $doc->documentElement;

		if ( null !== $response_root && $response_root->hasAttribute( 'InResponseTo' ) ) {
			$in_response_to = $response_root->getAttribute( 'InResponseTo' );
		}

		Debug_Logger::log(
			'response_validated',
			'SAML response validated successfully',
			array(
				'name_id'         => $name_id,
				'attribute_count' => count( $attributes ),
				// Names of the SAML attributes the IdP sent. Diagnostic-grade
				// — the keys themselves are not PII and let an admin compare
				// against their Attribute Mapping rules' saml_attr column
				// without needing to capture a fresh assertion.
				'attribute_keys'  => array_keys( $attributes ),
				// A4: the observed timing, so an unfamiliar IdP's window is diagnosable
				// from the debug log alone — on a managed host that log is the only
				// observability there is. Integers derived from timestamps; no identity data.
				'assertion_age_seconds'      => $this->measure_assertion_age( $assertion ),
				'assertion_lifetime_seconds' => $this->measure_declared_lifetime( $xpath, $assertion ),
				// A5: what the IdP actually negotiated. Empty for an unencrypted assertion.
				'data_cipher'                => $this->decryption_summary['data_cipher'] ?? '',
				'keytransport'               => $this->decryption_summary['keytransport'] ?? '',
			)
		);

		return array(
			'name_id'        => $name_id,
			'name_id_format' => $name_id_format,
			'session_index'  => $session_index,
			'attributes'     => $attributes,
			'in_response_to' => $in_response_to,
		);
	}

	/*
	|----------------------------------------------------------------------
	| Logout Request (SP-initiated SLO)
	|----------------------------------------------------------------------
	*/

	/**
	 * Create a SAML LogoutRequest for SP-initiated Single Logout.
	 *
	 * Builds the LogoutRequest XML targeting the IdP's SLO endpoint,
	 * encodes it for the appropriate binding, and stores the request ID
	 * transiently for response validation.
	 *
	 * @since 1.0.0
	 *
	 * @param string $idp_slug      The slug of the target Identity Provider.
	 * @param string $name_id       The NameID of the user being logged out.
	 * @param string $session_index Optional SessionIndex from the original assertion.
	 *
	 * @return array {
	 *     Request payload keyed by binding type.
	 *
	 *     @type string $binding 'redirect' or 'post'.
	 *     @type string $url     Redirect URL (populated for redirect binding).
	 *     @type string $form    Auto-submit HTML form (populated for POST binding).
	 * }
	 *
	 * @throws \RuntimeException If the IdP configuration cannot be loaded or has no SLO URL.
	 */
	public function start_logout( string $idp_slug, array $session ): array {
		$name_id       = (string) ( $session['name_id'] ?? '' );
		$session_index = (string) ( $session['session_index'] ?? '' );
		$relay_state   = (string) ( $session['relay_state'] ?? '' );

		$idp = $this->load_idp_config( $idp_slug );

		if ( empty( $idp['slo_url'] ) ) {
			throw new \RuntimeException(
				__( 'IdP does not have a Single Logout URL configured.', 'open-access-sso' )
			);
		}

		$request_id    = $this->generate_request_id();
		$issue_instant = $this->generate_timestamp();
		$entity_id     = $this->get_sp_entity_id();
		$destination   = $idp['slo_url'];
		$nameid_format = ! empty( $idp['nameid_format'] ) ? $idp['nameid_format'] : 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';

		// Build LogoutRequest XML.
		$xml  = '<?xml version="1.0" encoding="UTF-8"?>';
		$xml .= '<samlp:LogoutRequest';
		$xml .= ' xmlns:samlp="' . self::NS_SAMLP . '"';
		$xml .= ' xmlns:saml="' . self::NS_SAML . '"';
		$xml .= ' ID="' . esc_attr( $request_id ) . '"';
		$xml .= ' Version="2.0"';
		$xml .= ' IssueInstant="' . esc_attr( $issue_instant ) . '"';
		$xml .= ' Destination="' . esc_attr( $destination ) . '">';
		$xml .= '<saml:Issuer>' . esc_html( $entity_id ) . '</saml:Issuer>';
		$xml .= '<saml:NameID Format="' . esc_attr( $nameid_format ) . '">';
		$xml .= esc_html( $name_id );
		$xml .= '</saml:NameID>';

		if ( ! empty( $session_index ) ) {
			$xml .= '<samlp:SessionIndex>' . esc_html( $session_index ) . '</samlp:SessionIndex>';
		}

		$xml .= '</samlp:LogoutRequest>';

		// Store request ID for logout response validation (atomic DB + transient fallback).
		$clock_skew = $this->get_clock_skew();
		$ttl        = max( $clock_skew * 2, 600 );
		$store_ok   = Replay_Store::consume( 'request:' . $request_id, $ttl );
		set_transient( 'oasso_req_' . $request_id, time(), $ttl );

		// DIAG (diag/inresponseto-tracking): record what we just stored.
		Debug_Logger::log(
			'slo_request_issued',
			'LogoutRequest issued — replay-store row inserted',
			array(
				'idp_slug'   => $idp_slug,
				'request_id' => $request_id,
				'store_ok'   => $store_ok,
				'ttl'        => $ttl,
			)
		);

		// Encode based on binding type.
		$binding = $idp['slo_binding'] ?? 'redirect';

		// Sign the request if signing is enabled.
		$sign_requests  = oasso_get_setting( 'sign_authn_requests', false );
		$sp_private_key = oasso_get_setting( 'sp_private_key', '' );
		$sp_certificate = oasso_get_setting( 'sp_certificate', '' );

		if ( $sign_requests && ! empty( $sp_private_key ) && ! empty( $sp_certificate ) ) {
			if ( 'post' === $binding ) {
				$xml = $this->sign_xml_message( $xml, $sp_private_key, $sp_certificate );
			}

			return $this->encode_saml_message_signed(
				$xml,
				$destination,
				$binding,
				$relay_state,
				'SAMLRequest',
				$sp_private_key
			);
		}

		return $this->encode_saml_message( $xml, $destination, $binding, $relay_state, 'SAMLRequest' );
	}

	/**
	 * Create a LogoutResponse to send back to the IdP.
	 *
	 * Used after processing an IdP-initiated LogoutRequest to acknowledge
	 * the SLO operation. The response references the original request ID
	 * and reports a success status.
	 *
	 * @since 1.4.0
	 *
	 * @param string $idp_slug      The slug of the Identity Provider.
	 * @param string $in_response_to The ID from the original LogoutRequest.
	 * @param string $relay_state   Optional RelayState to echo back.
	 *
	 * @return array{binding:string,url:string,form:string}
	 *
	 * @throws \RuntimeException If the IdP configuration cannot be loaded or has no SLO URL.
	 */
	public function create_logout_response( string $idp_slug, string $in_response_to, string $relay_state = '' ): array {
		$idp = $this->load_idp_config( $idp_slug );

		if ( empty( $idp['slo_url'] ) ) {
			throw new \RuntimeException(
				__( 'IdP does not have a Single Logout URL configured.', 'open-access-sso' )
			);
		}

		$response_id   = $this->generate_request_id();
		$issue_instant = $this->generate_timestamp();
		$entity_id     = $this->get_sp_entity_id();
		$destination   = $idp['slo_url'];

		$xml  = '<?xml version="1.0" encoding="UTF-8"?>';
		$xml .= '<samlp:LogoutResponse';
		$xml .= ' xmlns:samlp="' . self::NS_SAMLP . '"';
		$xml .= ' xmlns:saml="' . self::NS_SAML . '"';
		$xml .= ' ID="' . esc_attr( $response_id ) . '"';
		$xml .= ' Version="2.0"';
		$xml .= ' IssueInstant="' . esc_attr( $issue_instant ) . '"';
		$xml .= ' Destination="' . esc_attr( $destination ) . '"';
		$xml .= ' InResponseTo="' . esc_attr( $in_response_to ) . '">';
		$xml .= '<saml:Issuer>' . esc_html( $entity_id ) . '</saml:Issuer>';
		$xml .= '<samlp:Status>';
		$xml .= '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>';
		$xml .= '</samlp:Status>';
		$xml .= '</samlp:LogoutResponse>';

		$binding = $idp['slo_binding'] ?? 'redirect';

		// Sign the response if signing is enabled.
		$sign_requests  = oasso_get_setting( 'sign_authn_requests', false );
		$sp_private_key = oasso_get_setting( 'sp_private_key', '' );
		$sp_certificate = oasso_get_setting( 'sp_certificate', '' );

		if ( $sign_requests && ! empty( $sp_private_key ) && ! empty( $sp_certificate ) ) {
			if ( 'post' === $binding ) {
				$xml = $this->sign_xml_message( $xml, $sp_private_key, $sp_certificate );
			}

			return $this->encode_saml_message_signed(
				$xml,
				$destination,
				$binding,
				$relay_state,
				'SAMLResponse',
				$sp_private_key
			);
		}

		return $this->encode_saml_message( $xml, $destination, $binding, $relay_state, 'SAMLResponse' );
	}

	/*
	|----------------------------------------------------------------------
	| Logout Response Processing
	|----------------------------------------------------------------------
	*/

	/**
	 * Process and validate a SAML LogoutResponse from the Identity Provider.
	 *
	 * Validates the response status and InResponseTo field to ensure
	 * the logout was acknowledged by the IdP.
	 *
	 * @since 1.0.0
	 *
	 * @param string $saml_response_b64 The base64-encoded SAML LogoutResponse.
	 * @param string $idp_slug          The slug of the Identity Provider.
	 * @param string $binding           Binding type: 'post' or 'redirect'.
	 *
	 * @return bool True if the logout was successful.
	 *
	 * @throws \RuntimeException On any validation failure.
	 */
	public function complete_logout( string $idp_slug, array $request ): bool {
		$saml_response_b64 = (string) ( $request['SAMLResponse'] ?? '' );
		$binding           = (string) ( $request['binding'] ?? 'post' );
		$relay_state       = (string) ( $request['RelayState'] ?? '' );
		$sig_alg           = (string) ( $request['SigAlg'] ?? '' );
		$signature_b64     = (string) ( $request['Signature'] ?? '' );

		// Reject an oversized message before any decode/parse work (DoS guard).
		if ( oasso_saml_message_too_large( $saml_response_b64 ) ) {
			throw new \RuntimeException(
				__( 'SAML LogoutResponse exceeds the maximum allowed size.', 'open-access-sso' )
			);
		}

		$idp = $this->load_idp_config( $idp_slug );

		// Redirect binding: the IdP signs the query string, not the XML. Until
		// 3.1.2 that signature was never looked at for a LogoutResponse.
		$redirect_signature_validated = false;

		if ( 'redirect' === $binding && ( '' !== $sig_alg || '' !== $signature_b64 ) ) {
			$this->validate_redirect_binding_signature( 'SAMLResponse', $saml_response_b64, $relay_state, $sig_alg, $signature_b64, $idp );
			$redirect_signature_validated = true;
		}

		// Decode and parse.
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Required for SAML protocol.
		$xml_string = base64_decode( $saml_response_b64, true );

		if ( false === $xml_string || empty( $xml_string ) ) {
			throw new \RuntimeException(
				__( 'Invalid base64 encoding in SAML LogoutResponse.', 'open-access-sso' )
			);
		}

		// Redirect binding uses DEFLATE compression. Inflate with a bounded
		// output buffer so a decompression bomb cannot exhaust memory.
		if ( 'redirect' === $binding ) {
			$inflated = oasso_gzinflate_safely( $xml_string );
			if ( false !== $inflated ) {
				$xml_string = $inflated;
			}
		}

		$doc = $this->parse_xml_safely( $xml_string );

		$xpath = new \DOMXPath( $doc );
		$xpath->registerNamespace( 'samlp', self::NS_SAMLP );
		$xpath->registerNamespace( 'saml', self::NS_SAML );
		$xpath->registerNamespace( 'ds', self::NS_DS );

		// It has to BE a LogoutResponse. The IdP signs login Responses with the
		// same key, they too carry a Status and an InResponseTo, and login and
		// logout request IDs live in one store — so without this a replayed
		// login Response passed as "the IdP confirmed the logout".
		$root_element = $doc->documentElement;

		if ( ! $root_element instanceof \DOMElement || 'LogoutResponse' !== $root_element->localName || self::NS_SAMLP !== $root_element->namespaceURI ) {
			throw new \RuntimeException(
				__( 'The SAML message is not a valid LogoutResponse.', 'open-access-sso' )
			);
		}

		// The message must be signed, one way or the other: an XML signature on
		// the root element, or the redirect-binding query signature verified
		// above. Checked before anything in the message is acted on. Until
		// 3.1.2 an unsigned LogoutResponse passed, and was logged as validated.
		$root = $doc->documentElement;
		$sig_xpath = new \DOMXPath( $doc );
		$sig_xpath->registerNamespace( 'ds', self::NS_DS );
		$has_signature = $sig_xpath->query( './ds:Signature', $root )->length > 0;

		if ( $has_signature ) {
			$pem_cert = $this->get_idp_pem_certificate( $idp );
			$this->verify_signature_on_element( $root, $pem_cert );
		} elseif ( ! $redirect_signature_validated ) {
			throw new \RuntimeException(
				__( 'LogoutResponse is not signed. A signature on the message, or on the redirect URL, is required.', 'open-access-sso' )
			);
		}

		// Validate Status.
		$this->validate_response_status( $xpath, $doc );

		// The response must name the logout request it answers, and that
		// request must be one this site sent and has not seen answered yet.
		if ( '' === $root->getAttribute( 'InResponseTo' ) ) {
			throw new \RuntimeException(
				__( 'LogoutResponse has no InResponseTo, so it cannot be matched to a logout request.', 'open-access-sso' )
			);
		}

		$in_response_to = '';

		if ( $root->hasAttribute( 'InResponseTo' ) ) {
			$in_response_to = $root->getAttribute( 'InResponseTo' );

			// Check replay store first, fall back to transient.
			$found = Replay_Store::exists( 'request:' . $in_response_to );

			if ( ! $found ) {
				$stored = get_transient( 'oasso_req_' . $in_response_to );

				if ( false === $stored ) {
					// DIAG (diag/inresponseto-tracking): record the rejected
					// InResponseTo so it can be compared byte-for-byte against
					// the request_id captured at slo_request_issued time.
					Debug_Logger::log(
						'slo_in_response_to_unmatched',
						'LogoutResponse InResponseTo not found in replay store or transient backstop',
						array(
							'in_response_to'  => $in_response_to,
							'store_checked'   => false === $found,
							'transient_check' => false === $stored,
						)
					);
					throw new \RuntimeException(
						__( 'LogoutResponse InResponseTo does not match any pending logout request (possible replay or expired request).', 'open-access-sso' )
					);
				}

				delete_transient( 'oasso_req_' . $in_response_to );
			} else {
				// Consume the request entry so it cannot be reused.
				Replay_Store::delete( 'request:' . $in_response_to );
			}
		}

		// A completed SLO round trip previously left no trace: only the outgoing
		// request (slo_request_issued) and the failure path (slo_response_error)
		// were logged, so "did logout actually reach the IdP?" could only be
		// answered by inspecting replay-store rows directly. On a managed host
		// these logs are the only diagnostic surface there is.
		Debug_Logger::log(
			'slo_response_validated',
			'LogoutResponse validated — SLO round trip complete',
			array(
				'idp_slug'       => $idp_slug,
				'in_response_to' => $in_response_to,
				'binding'        => $binding,
				'signed'         => $has_signature || $redirect_signature_validated,
			)
		);

		return true;
	}

	/**
	 * @since 3.0.0
	 * @return string
	 */
	public function get_protocol(): string {
		return 'saml';
	}

	/**
	 * @since 3.0.0
	 * @return string
	 */
	public function get_callback_query_var(): string {
		return 'oasso_acs';
	}

	/**
	 * Determine the issuing IdP from the response's Issuer element.
	 *
	 * @since 3.0.0
	 *
	 * @param array $request Normalised request parameters.
	 *
	 * @return string IdP slug, or '' if no configured IdP matches.
	 */
	public function resolve_idp_from_callback( array $request ): string {
		$b64 = (string) ( $request['SAMLResponse'] ?? '' );

		if ( '' === $b64 ) {
			return '';
		}

		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Required for SAML protocol.
		$xml = base64_decode( $b64, true );

		if ( false === $xml || '' === $xml ) {
			return '';
		}

		try {
			$doc = $this->parse_xml_safely( $xml );
		} catch ( \Throwable $e ) {
			return '';
		}

		$xpath = new \DOMXPath( $doc );
		$xpath->registerNamespace( 'saml', self::NS_SAML );

		$issuer_node = $xpath->query( '//saml:Issuer' )->item( 0 );

		if ( ! $issuer_node ) {
			return '';
		}

		$issuer = trim( $issuer_node->textContent );

		foreach ( oasso_get_idp_list() as $slug ) {
			$config = oasso_get_idp_config( $slug );

			if ( is_array( $config ) && ( $config['entity_id'] ?? '' ) === $issuer ) {
				return (string) $slug;
			}
		}

		return '';
	}

	/*
	|----------------------------------------------------------------------
	| Deprecated method names (pre-2.8.0)
	|----------------------------------------------------------------------
	|
	| Retained so a third-party integration calling the old names does not
	| fatal on upgrade. The no-rename rule formally covers hooks, not
	| methods, but the cost of keeping these is twelve lines.
	*/

	/**
	 * @since      1.0.0
	 * @deprecated 3.0.0 Use start_login().
	 *
	 * @param string $idp_slug    Target IdP slug.
	 * @param string $relay_state URL to return to after login.
	 * @return array
	 */
	public function create_authn_request( string $idp_slug, string $relay_state = '' ): array {
		return $this->start_login( $idp_slug, $relay_state );
	}

	/**
	 * @since      1.0.0
	 * @deprecated 3.0.0 Use complete_login().
	 *
	 * @param string $saml_response_b64 Base64 SAML Response.
	 * @param string $idp_slug          Issuing IdP slug.
	 * @return array
	 */
	public function process_response( string $saml_response_b64, string $idp_slug ): array {
		return $this->complete_login( $idp_slug, array( 'SAMLResponse' => $saml_response_b64 ) );
	}

	/**
	 * @since      1.0.0
	 * @deprecated 3.0.0 Use start_logout().
	 *
	 * @param string $idp_slug      Target IdP slug.
	 * @param string $name_id       Subject NameID.
	 * @param string $session_index Session index from the assertion.
	 * @param string $relay_state   Post-logout return URL.
	 * @return array
	 */
	public function create_logout_request( string $idp_slug, string $name_id, string $session_index = '', string $relay_state = '' ): array {
		return $this->start_logout(
			$idp_slug,
			array(
				'name_id'       => $name_id,
				'session_index' => $session_index,
				'relay_state'   => $relay_state,
			)
		);
	}

	/**
	 * @since      1.0.0
	 * @deprecated 3.0.0 Use complete_logout().
	 *
	 * @param string $saml_response_b64 Base64 SAML LogoutResponse.
	 * @param string $idp_slug          Issuing IdP slug.
	 * @param string $binding           'post' or 'redirect'.
	 * @return bool
	 */
	public function process_logout_response( string $saml_response_b64, string $idp_slug, string $binding = 'post', string $relay_state = '', string $sig_alg = '', string $signature_b64 = '' ): bool {
		return $this->complete_logout(
			$idp_slug,
			array(
				'SAMLResponse' => $saml_response_b64,
				'binding'      => $binding,
				'RelayState'   => $relay_state,
				'SigAlg'       => $sig_alg,
				'Signature'    => $signature_b64,
			)
		);
	}

	/**
	 * Process an IdP-initiated LogoutRequest.
	 *
	 * Decodes and parses the LogoutRequest, validates the signature
	 * (either redirect-binding query string signature or embedded XML
	 * signature), validates Destination and Issuer, and returns the
	 * NameID and request ID for session termination and LogoutResponse.
	 *
	 * @since 1.0.0
	 *
	 * @param string $saml_request_b64 Base64-encoded SAMLRequest parameter.
	 * @param string $idp_slug         The slug of the Identity Provider.
	 * @param string $binding          Binding type: 'post' or 'redirect'.
	 * @param string $relay_state      Raw RelayState value (for redirect signature validation).
	 * @param string $sig_alg          Raw SigAlg URI (for redirect signature validation).
	 * @param string $signature_b64    Raw Signature parameter value (for redirect signature validation).
	 *
	 * @return array{name_id:string,request_id:string}
	 *
	 * @throws \RuntimeException On any validation failure.
	 */
	public function process_logout_request( string $saml_request_b64, string $idp_slug, string $binding = 'post', string $relay_state = '', string $sig_alg = '', string $signature_b64 = '' ): array {
		// Reject an oversized message before any decode/parse work (DoS guard).
		if ( oasso_saml_message_too_large( $saml_request_b64 ) ) {
			throw new \RuntimeException(
				__( 'SAML LogoutRequest exceeds the maximum allowed size.', 'open-access-sso' )
			);
		}

		$idp = $this->load_idp_config( $idp_slug );
		$redirect_signature_validated = false;

		if ( 'redirect' === $binding && ( '' !== $sig_alg || '' !== $signature_b64 ) ) {
			$this->validate_redirect_binding_signature( 'SAMLRequest', $saml_request_b64, $relay_state, $sig_alg, $signature_b64, $idp );
			$redirect_signature_validated = true;
		}

		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Required for SAML protocol.
		$xml_string = base64_decode( $saml_request_b64, true );

		if ( false === $xml_string || empty( $xml_string ) ) {
			throw new \RuntimeException(
				__( 'Invalid base64 encoding in SAML LogoutRequest.', 'open-access-sso' )
			);
		}

		// Inflate with a bounded output buffer so a decompression bomb cannot
		// exhaust memory. Non-redirect (uncompressed) messages fall through to the
		// raw bytes, preserving the original "try inflate, else use as-is" behaviour.
		$inflated = oasso_gzinflate_safely( $xml_string );
		if ( false !== $inflated && ! empty( $inflated ) ) {
			$xml_string = $inflated;
		}

		$doc  = $this->parse_xml_safely( $xml_string );
		$root = $doc->documentElement;

		if ( ! $root instanceof \DOMElement || 'LogoutRequest' !== $root->localName || self::NS_SAMLP !== $root->namespaceURI ) {
			throw new \RuntimeException(
				__( 'The SAML message is not a valid LogoutRequest.', 'open-access-sso' )
			);
		}

		if ( ! $redirect_signature_validated ) {
			$this->validate_root_signature( $root, $idp );
		}

		// Validate NotOnOrAfter — reject expired LogoutRequests.
		$clock_skew      = $this->get_clock_skew();
		$not_on_or_after = null;

		if ( $root->hasAttribute( 'NotOnOrAfter' ) ) {
			$not_on_or_after = $this->parse_saml_timestamp( $root->getAttribute( 'NotOnOrAfter' ) );

			if ( $not_on_or_after <= ( time() - $clock_skew ) ) {
				throw new \RuntimeException(
					__( 'LogoutRequest has expired (NotOnOrAfter exceeded).', 'open-access-sso' )
				);
			}
		}

		// Bound the request's age by its own IssueInstant. NotOnOrAfter is
		// optional, so without this a request that omits it is dated by nothing
		// and becomes acceptable again once its replay row expires.
		$this->validate_logout_request_freshness( $root, $clock_skew );

		// Destination is required (3.1.2). Every LogoutRequest accepted here is
		// signed, and SAML requires a signed message to name the endpoint it
		// was sent to. While it was optional, a request the IdP had signed for
		// a different service provider was a valid request here as well.
		$destination = $root->getAttribute( 'Destination' );

		if ( '' === $destination ) {
			throw new \RuntimeException(
				__( 'LogoutRequest has no Destination, so it cannot be tied to this site. Destination is required by SAML 2.0 on a signed message.', 'open-access-sso' )
			);
		}

		if ( untrailingslashit( $destination ) !== untrailingslashit( $this->get_slo_url() ) ) {
			throw new \RuntimeException(
				__( 'LogoutRequest Destination does not match the configured SP SLO URL.', 'open-access-sso' )
			);
		}

		$xpath = new \DOMXPath( $doc );
		$xpath->registerNamespace( 'samlp', self::NS_SAMLP );
		$xpath->registerNamespace( 'saml', self::NS_SAML );
		$xpath->registerNamespace( 'ds', self::NS_DS );

		$issuer_nodes = $xpath->query( '/samlp:LogoutRequest/saml:Issuer' );
		if ( $issuer_nodes->length > 0 ) {
			$issuer = trim( $issuer_nodes->item( 0 )->textContent );

			if ( ! empty( $idp['entity_id'] ) && $issuer !== $idp['entity_id'] ) {
				throw new \RuntimeException(
					__( 'LogoutRequest issuer does not match the configured IdP entity ID.', 'open-access-sso' )
				);
			}
		} else {
			Debug_Logger::log( 'logout_missing_issuer', 'LogoutRequest received without Issuer element.' );
		}

		$name_id_nodes = $xpath->query( '/samlp:LogoutRequest/saml:NameID' );
		$name_id       = $name_id_nodes->length > 0 ? trim( $name_id_nodes->item( 0 )->textContent ) : '';

		// Single-use, like an assertion at the ACS. Consumed only after every
		// other check has passed, so a forged or expired request cannot burn
		// a legitimate ID. Own key prefix: the SP's outbound request IDs live
		// under 'request:'.
		//
		// The ID is required (it is mandatory in SAML 2.0). Until 3.1.2 a
		// request without one skipped the consume below and so could be
		// delivered any number of times.
		$request_id = $root->getAttribute( 'ID' );
		if ( '' === $request_id ) {
			throw new \RuntimeException(
				__( 'LogoutRequest has no ID, so it cannot be made single-use. ID is required by SAML 2.0.', 'open-access-sso' )
			);
		}

		if ( ! Replay_Store::consume( 'logoutreq:' . $request_id, $this->derive_logout_request_replay_ttl( $not_on_or_after, $clock_skew, time() ) ) ) {
			throw new \RuntimeException(
				__( 'This SAML LogoutRequest has already been processed (replay detected).', 'open-access-sso' )
			);
		}

		return array(
			'name_id'    => $name_id,
			'request_id' => $request_id,
		);
	}

	/*
	|----------------------------------------------------------------------
	| Private: XML Security & Validation
	|----------------------------------------------------------------------
	*/

	/**
	 * Decrypt an EncryptedAssertion element within a SAML Response.
	 *
	 * Uses the SP's configured private key to unwrap the symmetric key
	 * embedded in the EncryptedKey element, then decrypts the assertion
	 * data. The decrypted Assertion node replaces the EncryptedAssertion
	 * node in the document.
	 *
	 * @since 1.0.0
	 *
	 * @param \DOMDocument         $doc      The SAML Response document containing an EncryptedAssertion.
	 * @param string               $idp_slug The slug of the Identity Provider (for error context).
	 * @param array<string, mixed> $idp      The IdP configuration array (for the per-IdP filter).
	 *
	 * @return \DOMDocument The modified document with the decrypted Assertion.
	 *
	 * @throws \RuntimeException If the SP private key is not configured or decryption fails.
	 */
	private function decrypt_assertion( \DOMDocument $doc, string $idp_slug, array $idp ): \DOMDocument {
		// Reset for this attempt. Only consume_wrapped_key()'s reuse throw, below, sets
		// this true — every other failure path in this method leaves it false, so
		// process_response()'s catch counts it as an ordinary decryption failure.
		$this->last_decrypt_failure_was_key_reuse = false;

		// Use separate encryption key if configured, otherwise fall back to signing key.
		$sp_private_key = oasso_get_setting( 'sp_encryption_private_key', '' );

		if ( empty( $sp_private_key ) ) {
			$sp_private_key = oasso_get_setting( 'sp_private_key', '' );
		}

		if ( empty( $sp_private_key ) ) {
			throw new \RuntimeException(
				__( 'The IdP sent an encrypted SAML assertion, but no SP private key is configured. Please add your private key in the plugin settings.', 'open-access-sso' )
			);
		}

		$xpath = new \DOMXPath( $doc );
		$xpath->registerNamespace( 'saml', self::NS_SAML );

		$encrypted_assertions = $xpath->query( '//saml:EncryptedAssertion' );

		if ( 0 === $encrypted_assertions->length ) {
			return $doc;
		}

		$encrypted_assertion = $encrypted_assertions->item( 0 );

		// Locate the EncryptedData element within the EncryptedAssertion.
		$encrypted_data_nodes = $encrypted_assertion->getElementsByTagNameNS(
			'http://www.w3.org/2001/04/xmlenc#',
			'EncryptedData'
		);

		if ( 0 === $encrypted_data_nodes->length ) {
			throw new \RuntimeException(
				__( 'EncryptedAssertion found but no EncryptedData element present.', 'open-access-sso' )
			);
		}

		$encrypted_data_node = $encrypted_data_nodes->item( 0 );

		// Set up XMLSecEnc for the encrypted data.
		$enc = new XMLSecEnc();
		$enc->setNode( $encrypted_data_node );
		$enc->type = $encrypted_data_node->getAttribute( 'Type' );

		// Locate the symmetric encryption algorithm from the EncryptedData/EncryptionMethod.
		$sym_key = $enc->locateKey();

		if ( null === $sym_key ) {
			throw new \RuntimeException(
				__( 'Unable to determine the encryption algorithm from the encrypted assertion.', 'open-access-sso' )
			);
		}

		// Locate the EncryptedKey element and build an encrypted key object.
		$enc_key_obj = $enc->locateKeyInfo( $sym_key );

		if ( null === $enc_key_obj || ! $enc_key_obj->isEncrypted ) {
			// Fall back to searching within the EncryptedAssertion element directly.
			$enc_key_nodes = $encrypted_assertion->getElementsByTagNameNS(
				'http://www.w3.org/2001/04/xmlenc#',
				'EncryptedKey'
			);

			if ( 0 === $enc_key_nodes->length ) {
				throw new \RuntimeException(
					__( 'No EncryptedKey found within the encrypted assertion. Cannot determine the symmetric key.', 'open-access-sso' )
				);
			}

			$enc_key_obj = XMLSecurityKey::fromEncryptedKeyElement( $enc_key_nodes->item( 0 ) );
		}

		// Pin the encryption algorithms BEFORE any unwrap/decrypt (CWE-780/327) — the
		// $type fields were read from attacker-controlled XML by xmlseclibs above.
		$this->assert_decryption_algorithms_allowed( (string) $enc_key_obj->type, (string) $sym_key->type, 'assertion' );

		// A5: single use, enforced BEFORE the RSA unwrap — the SP private key must never
		// be applied to a ciphertext that has been seen before. Placed after the
		// algorithm allowlist because that check is cheap and reads only attacker-declared
		// URIs, and before anything that touches the key.
		$this->consume_wrapped_key( $encrypted_assertion, $idp_slug, $idp );

		// Kept for the response_validated diagnostic below: NAM's data cipher comes from
		// a per-IdP-cluster web.xml setting, so it can change from aes128-cbc to
		// aes256-cbc without our metadata changing and without any other signal.
		$this->decryption_summary = array(
			'data_cipher'  => (string) $sym_key->type,
			'keytransport' => (string) $enc_key_obj->type,
		);

		// Diagnostic (debug_mode): record the key-transport algorithm + OAEP digest the IdP used.
		Debug_Logger::log( 'decrypt_attempt', 'Decrypting EncryptedAssertion key', $this->describe_key_encryption( $encrypted_assertion, (string) $sym_key->type ) );

		// Unwrap the session key with phpseclib so ANY OAEP digest works — including
		// SHA-256, which PHP's openssl_private_decrypt cannot do (it is SHA-1-only). Then
		// hand the recovered key to xmlseclibs for the (AES) data decryption.
		$sym_key->loadKey( $this->unwrap_session_key( $encrypted_assertion, $sp_private_key ) );

		// Decrypt the assertion data — replace the EncryptedData node in-place.
		$decrypted_node = $enc->decryptNode( $sym_key, true );

		// If the decrypted Assertion is now inside the EncryptedAssertion wrapper,
		// replace the EncryptedAssertion with its child Assertion.
		if ( 'EncryptedAssertion' === $encrypted_assertion->localName ) {
			$assertion_node = null;
			foreach ( $encrypted_assertion->childNodes as $child ) {
				if ( $child->nodeType === XML_ELEMENT_NODE && 'Assertion' === $child->localName ) {
					$assertion_node = $child;
					break;
				}
			}

			if ( $assertion_node ) {
				$encrypted_assertion->parentNode->replaceChild( $assertion_node, $encrypted_assertion );
			}
		}

		return $doc;
	}

	/**
	 * Decrypt an EncryptedID element within a SAML Assertion's Subject.
	 *
	 * Replaces the EncryptedID element with the decrypted NameID.
	 *
	 * @since 1.0.0
	 *
	 * @param \DOMDocument $doc          The SAML Response document.
	 * @param \DOMElement  $encrypted_id The EncryptedID element.
	 *
	 * @return void
	 *
	 * @throws \RuntimeException If decryption fails.
	 */
	private function decrypt_encrypted_id( \DOMDocument $doc, \DOMElement $encrypted_id ): void { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundBeforeLastUsed -- $doc kept for consistency with decrypt_assertion.
		// Use separate encryption key if configured, otherwise fall back to signing key.
		$sp_private_key = oasso_get_setting( 'sp_encryption_private_key', '' );

		if ( empty( $sp_private_key ) ) {
			$sp_private_key = oasso_get_setting( 'sp_private_key', '' );
		}

		if ( empty( $sp_private_key ) ) {
			throw new \RuntimeException(
				__( 'The IdP sent an encrypted NameID, but no SP private key is configured.', 'open-access-sso' )
			);
		}

		$encrypted_data_nodes = $encrypted_id->getElementsByTagNameNS(
			'http://www.w3.org/2001/04/xmlenc#',
			'EncryptedData'
		);

		if ( 0 === $encrypted_data_nodes->length ) {
			throw new \RuntimeException(
				__( 'EncryptedID found but no EncryptedData element present.', 'open-access-sso' )
			);
		}

		$encrypted_data_node = $encrypted_data_nodes->item( 0 );

		$enc = new XMLSecEnc();
		$enc->setNode( $encrypted_data_node );
		$enc->type = $encrypted_data_node->getAttribute( 'Type' );

		$sym_key = $enc->locateKey();

		if ( null === $sym_key ) {
			throw new \RuntimeException(
				__( 'Unable to determine the encryption algorithm from the encrypted NameID.', 'open-access-sso' )
			);
		}

		$enc_key_obj = $enc->locateKeyInfo( $sym_key );

		if ( null === $enc_key_obj || ! $enc_key_obj->isEncrypted ) {
			$enc_key_nodes = $encrypted_id->getElementsByTagNameNS(
				'http://www.w3.org/2001/04/xmlenc#',
				'EncryptedKey'
			);

			if ( 0 === $enc_key_nodes->length ) {
				throw new \RuntimeException(
					__( 'No EncryptedKey found within the encrypted NameID.', 'open-access-sso' )
				);
			}

			$enc_key_obj = XMLSecurityKey::fromEncryptedKeyElement( $enc_key_nodes->item( 0 ) );
		}

		// Pin the encryption algorithms BEFORE any unwrap/decrypt (CWE-780/327).
		$this->assert_decryption_algorithms_allowed( (string) $enc_key_obj->type, (string) $sym_key->type, 'NameID' );

		// Diagnostic (debug_mode): see decrypt_assertion — names the OAEP digest on failure.
		Debug_Logger::log( 'decrypt_attempt', 'Decrypting EncryptedID key', $this->describe_key_encryption( $encrypted_id, (string) $sym_key->type ) );

		// Unwrap via phpseclib (handles any OAEP digest, incl. SHA-256).
		$sym_key->loadKey( $this->unwrap_session_key( $encrypted_id, $sp_private_key ) );

		// Decrypt in-place.
		$enc->decryptNode( $sym_key, true );

		// Replace the EncryptedID with the decrypted NameID child.
		foreach ( $encrypted_id->childNodes as $child ) {
			if ( $child->nodeType === XML_ELEMENT_NODE && 'NameID' === $child->localName ) {
				$encrypted_id->parentNode->replaceChild( $child, $encrypted_id );
				return;
			}
		}
	}

	/**
	 * Reject encrypted-message algorithms that are not on the allowlist.
	 *
	 * Both the symmetric data cipher (xenc:EncryptedData/EncryptionMethod) and the
	 * RSA key-transport algorithm (xenc:EncryptedKey/EncryptionMethod) are read
	 * straight from attacker-controlled XML by xmlseclibs. Without a guard the SP
	 * would unwrap the session key with RSA-PKCS#1 v1.5 — a Bleichenbacher
	 * decryption oracle — or decrypt the body with TripleDES, turning the SP private
	 * key into an oracle (CWE-780 / CWE-327). This mirrors the signature path's
	 * {@see resolve_signature_algorithm()}: a fixed allowlist of strong algorithms,
	 * checked BEFORE any unwrap/decrypt, with the weak/legacy ones (RSA-1.5,
	 * TripleDES) accepted only when the operator opts in via
	 * `allow_legacy_decryption_algorithms`. Key transport is restricted to RSA-OAEP;
	 * data to AES-CBC/GCM (CBC kept for interop with IdPs that don't emit GCM).
	 *
	 * @since 2.1.3
	 *
	 * @param string $keytransport_algo The EncryptedKey EncryptionMethod algorithm URI.
	 * @param string $data_algo         The EncryptedData EncryptionMethod algorithm URI.
	 * @param string $context           'assertion' or 'NameID' — for the audit log.
	 *
	 * @throws \RuntimeException If either declared algorithm is not allowed.
	 */
	private function assert_decryption_algorithms_allowed( string $keytransport_algo, string $data_algo, string $context ): void {
		$allow_legacy = (bool) oasso_get_setting( 'allow_legacy_decryption_algorithms', false );

		// Key transport: RSA-OAEP only. RSA-1.5 (Bleichenbacher-prone) needs opt-in.
		$allowed_keytransport = array(
			XMLSecurityKey::RSA_OAEP_MGF1P,
			XMLSecurityKey::RSA_OAEP,
		);

		// Data cipher: AES in CBC or GCM. TripleDES needs opt-in.
		$allowed_data = array(
			XMLSecurityKey::AES128_GCM,
			XMLSecurityKey::AES192_GCM,
			XMLSecurityKey::AES256_GCM,
			XMLSecurityKey::AES128_CBC,
			XMLSecurityKey::AES192_CBC,
			XMLSecurityKey::AES256_CBC,
		);

		if ( $allow_legacy ) {
			$allowed_keytransport[] = XMLSecurityKey::RSA_1_5;
			$allowed_data[]         = XMLSecurityKey::TRIPLEDES_CBC;
		}

		if ( ! in_array( $keytransport_algo, $allowed_keytransport, true ) ) {
			throw new \RuntimeException(
				__( 'The IdP encrypted the SAML message with an unsupported or insecure key-transport algorithm. RSA-OAEP is required.', 'open-access-sso' )
			);
		}

		if ( ! in_array( $data_algo, $allowed_data, true ) ) {
			throw new \RuntimeException(
				__( 'The IdP encrypted the SAML message with an unsupported or insecure cipher. AES (CBC or GCM) is required.', 'open-access-sso' )
			);
		}

		// Audit when a weak algorithm is honoured under the explicit legacy opt-in.
		if ( $allow_legacy
			&& ( XMLSecurityKey::RSA_1_5 === $keytransport_algo || XMLSecurityKey::TRIPLEDES_CBC === $data_algo ) ) {
			Debug_Logger::log(
				'legacy_decryption_algorithm_accepted',
				'Accepted a legacy/weak SAML encryption algorithm because allow_legacy_decryption_algorithms is enabled. Upgrade the IdP to RSA-OAEP + AES-GCM.',
				array(
					'context'      => $context,
					'keytransport' => $keytransport_algo,
					'data'         => $data_algo,
				)
			);
		}
	}

	/**
	 * Summarise the encryption algorithms declared in an encrypted element, for
	 * diagnostics (debug log). The key bit is the OAEP DigestMethod under the
	 * EncryptedKey's EncryptionMethod: PHP's openssl_private_decrypt unwraps OAEP
	 * with SHA-1 only, so an IdP that declares an OAEP digest of SHA-256 produces a
	 * session key we cannot decrypt — and this surfaces that digest in the log.
	 *
	 * @since 2.1.3
	 *
	 * @param \DOMElement $context     The EncryptedAssertion / EncryptedID element.
	 * @param string      $data_cipher Already-resolved data-cipher URI (for the log).
	 *
	 * @return array{keytransport:string,oaep_digest:string,mgf:string,data_cipher:string}
	 */
	private function describe_key_encryption( \DOMElement $context, string $data_cipher = '' ): array {
		$info = array(
			'keytransport' => '',
			'oaep_digest'  => '(default sha1)',
			'mgf'          => '(default mgf1sha1)',
			'data_cipher'  => $data_cipher,
		);

		$enc_key = $context->getElementsByTagNameNS( 'http://www.w3.org/2001/04/xmlenc#', 'EncryptedKey' )->item( 0 );
		if ( ! $enc_key instanceof \DOMElement ) {
			return $info;
		}

		$method = $enc_key->getElementsByTagNameNS( 'http://www.w3.org/2001/04/xmlenc#', 'EncryptionMethod' )->item( 0 );
		if ( ! $method instanceof \DOMElement ) {
			return $info;
		}

		$info['keytransport'] = $method->getAttribute( 'Algorithm' );

		// OAEP digest (ds:DigestMethod) — the load-bearing detail when unwrap fails.
		$digest = $method->getElementsByTagNameNS( 'http://www.w3.org/2000/09/xmldsig#', 'DigestMethod' )->item( 0 );
		if ( $digest instanceof \DOMElement ) {
			$info['oaep_digest'] = $digest->getAttribute( 'Algorithm' );
		}

		$mgf = $method->getElementsByTagNameNS( 'http://www.w3.org/2009/xmlenc11#', 'MGF' )->item( 0 );
		if ( $mgf instanceof \DOMElement ) {
			$info['mgf'] = $mgf->getAttribute( 'Algorithm' );
		}

		return $info;
	}

	/**
	 * Locate the single EncryptedKey element inside an encrypted SAML element.
	 *
	 * Shared by {@see unwrap_session_key()} and {@see consume_wrapped_key()} so that
	 * the node fingerprinted for single-use enforcement is provably the node that gets
	 * decrypted. A second copy of this lookup would let the two drift apart — the same
	 * class of failure the more-than-one guard below exists to prevent.
	 *
	 * @since 2.7.0
	 *
	 * @param \DOMElement $context EncryptedAssertion / EncryptedID element.
	 *
	 * @return \DOMElement The one EncryptedKey element.
	 *
	 * @throws \RuntimeException If there is no EncryptedKey, or more than one.
	 */
	private function locate_encrypted_key( \DOMElement $context ): \DOMElement {
		$enc_keys = $context->getElementsByTagNameNS( 'http://www.w3.org/2001/04/xmlenc#', 'EncryptedKey' );

		if ( 0 === $enc_keys->length ) {
			throw new \RuntimeException( __( 'No EncryptedKey element present to unwrap the session key.', 'open-access-sso' ) );
		}

		// Refuse a message carrying more than one EncryptedKey. Otherwise the node the
		// allowlist validated (resolved by xmlseclibs via KeyInfo/RetrievalMethod) could
		// differ from the document-first node decrypted here — letting a crafted second
		// EncryptedKey route into the legacy PKCS#1 path the allowlist meant to gate.
		// A SAML SP SSO message encrypts exactly one session key (to this SP).
		if ( $enc_keys->length > 1 ) {
			throw new \RuntimeException( __( 'The SAML message contains more than one EncryptedKey, which is not supported.', 'open-access-sso' ) );
		}

		$enc_key = $enc_keys->item( 0 );

		if ( ! $enc_key instanceof \DOMElement ) {
			throw new \RuntimeException( __( 'No EncryptedKey element present to unwrap the session key.', 'open-access-sso' ) );
		}

		return $enc_key;
	}

	/**
	 * Enforce single use of the wrapped session key, before any RSA operation.
	 *
	 * AES-CBC is not authenticated encryption, and on an IdP that signs only the
	 * Assertion the SP has to decrypt before it can verify — so without this the SP
	 * private key answers an unlimited number of adaptive queries (the
	 * Jager–Somorovsky XML-encryption attack). That attack depends on replaying ONE
	 * captured EncryptedKey with mutated ciphertext, because RSA-OAEP is randomised and
	 * an attacker cannot re-wrap a session key they do not hold. Consuming the wrapped
	 * key therefore caps the oracle at a single query — without requiring the IdP to
	 * sign the Response or to emit AES-GCM, neither of which NetIQ Access Manager can
	 * do.
	 *
	 * A conforming IdP generates a fresh random session key for every Response, so a
	 * repeat is never legitimate. A browser re-POSTing the same Response was already
	 * rejected by the assertion-ID replay check; it is now rejected earlier, here.
	 *
	 * @since 2.7.0
	 *
	 * @param \DOMElement          $context    The EncryptedAssertion element.
	 * @param string               $idp_slug   The IdP slug.
	 * @param array<string, mixed> $idp_config The IdP configuration array.
	 *
	 * @return void
	 *
	 * @throws \RuntimeException If the wrapped key has been seen before, or cannot be read.
	 */
	private function consume_wrapped_key( \DOMElement $context, string $idp_slug, array $idp_config ): void {
		/**
		 * Filters whether a wrapped SAML session key must be single-use.
		 *
		 * An IdP that reuses a wrapped session key across Responses is broken, so this
		 * exists to satisfy the "never lock out a conforming IdP" rule rather than
		 * because any known IdP needs it. Returning false reopens the decryption oracle
		 * for that IdP.
		 *
		 * @since 2.7.0
		 *
		 * @param bool                 $required   Whether to enforce single use.
		 * @param string               $idp_slug   The IdP slug.
		 * @param array<string, mixed> $idp_config The IdP configuration array.
		 */
		$required = (bool) apply_filters( 'oasso_require_single_use_session_key', true, $idp_slug, $idp_config );

		if ( ! $required ) {
			return;
		}

		$enc_key      = $this->locate_encrypted_key( $context );
		$cipher_value = $enc_key->getElementsByTagNameNS( 'http://www.w3.org/2001/04/xmlenc#', 'CipherValue' )->item( 0 );

		if ( ! $cipher_value instanceof \DOMElement ) {
			throw new \RuntimeException( __( 'EncryptedKey has no CipherValue.', 'open-access-sso' ) );
		}

		// Fingerprint the DECODED bytes, never the text node. Base64 is not a canonical
		// encoding: line breaks, surrounding whitespace and padding variants all decode
		// to identical ciphertext, so fingerprinting the text would let an attacker mint
		// an unlimited supply of "fresh" wrapped keys from one captured ciphertext by
		// re-wrapping the same base64 differently — which defeats the whole control.
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Required for SAML protocol.
		$ciphertext = base64_decode( trim( $cipher_value->textContent ), true );

		if ( false === $ciphertext ) {
			throw new \RuntimeException( __( 'EncryptedKey CipherValue is not valid base64.', 'open-access-sso' ) );
		}

		// '' decodes cleanly to zero bytes, so it is not a base64 failure —
		// name the real problem so the debug log points at the IdP's output.
		if ( '' === $ciphertext ) {
			throw new \RuntimeException( __( 'EncryptedKey CipherValue is empty.', 'open-access-sso' ) );
		}

		$fingerprint = hash( 'sha256', $ciphertext );

		if ( ! Replay_Store::consume( 'enckey:' . $fingerprint, $this->derive_wrapped_key_ttl( $idp_slug, $idp_config ) ) ) {
			// Deliberately NOT force-written past debug mode: this entry is reachable as
			// often as an attacker cares to re-post one captured ciphertext, so forcing
			// it would hand them a log-flood primitive. The rate-limited
			// encrypted_key_reuse_burst entry (see record_key_reuse()) is the one that
			// reaches a live site.
			Debug_Logger::log(
				'encrypted_key_reused',
				'Refused an encrypted SAML assertion whose wrapped session key has already been processed.',
				array(
					'idp_slug'        => $idp_slug,
					// Enough to correlate two sightings, short enough to keep the row small.
					'key_fingerprint' => substr( $fingerprint, 0, 16 ),
					'context'         => 'assertion',
				)
			);

			// Own bucket, own (much higher) threshold — see record_key_reuse() and
			// KEY_REUSE_BURST_THRESHOLD's docblock for why this must not share
			// record_decrypt_failure()'s counter.
			$this->record_key_reuse( $idp_slug );

			// This is the ONLY branch that means "wrapped key already consumed" — set the
			// flag immediately before throwing so process_response()'s catch does not also
			// count it as an ordinary decryption failure.
			$this->last_decrypt_failure_was_key_reuse = true;

			throw new \RuntimeException(
				__( 'This encrypted SAML message reuses a session key that was already processed — most often a browser resubmitting the same sign-in response (e.g. the user pressed Back, or double-submitted). It can also indicate an attempt to use this Service Provider as a decryption oracle. A conforming identity provider generates a new session key for every response.', 'open-access-sso' )
			);
		}
	}

	/**
	 * How long a consumed wrapped-key fingerprint is retained.
	 *
	 * Replay_Store::consume() is an INSERT IGNORE against a UNIQUE hash and never
	 * consults expires_at, so a consumed row blocks reuse until the daily cleanup cron
	 * deletes it. This value is therefore a storage-retention knob, not the security
	 * boundary — a short TTL cannot silently reopen the attack. It reuses A4's
	 * assertion_max_age so the row outlives the window in which the assertion could
	 * still have been accepted downstream.
	 *
	 * @since 2.7.0
	 *
	 * @param string               $idp_slug   The IdP slug.
	 * @param array<string, mixed> $idp_config The IdP configuration array.
	 *
	 * @return int TTL in seconds.
	 */
	private function derive_wrapped_key_ttl( string $idp_slug, array $idp_config ): int {
		$max_age = $this->resolve_assertion_bound( 'assertion_max_age', 600, $idp_slug, $idp_config );

		// 0 means the operator disabled the freshness check. Fall back to an hour rather
		// than to no retention at all.
		$ttl = ( 0 === $max_age ) ? 3600 : ( $this->get_clock_skew() + $max_age );

		// Cap the upper bound the same way derive_replay_ttl() does: clock_skew and
		// assertion_max_age are only absint()-ed at the edges (save handler, settings
		// import, the oasso_assertion_max_age filter), so an operator or filter can push
		// $ttl past what fits in Replay_Store's INT UNSIGNED expires_at column. An
		// overflowed insert fails under MySQL strict mode, Replay_Store::consume()
		// returns false, and consume_wrapped_key() would then reject every encrypted
		// login as a "reused" key — a self-inflicted, undiagnosable SSO outage.
		return min( max( 300, $ttl ), self::REPLAY_TTL_MAX );
	}

	/**
	 * Count a decryption failure and record one entry when the burst threshold is crossed.
	 *
	 * Detection only — nothing is blocked. Throttling was considered and rejected: on an
	 * IdP whose every login is encrypted, an attacker who trips a blocking threshold
	 * takes down all SSO, and the single-use session key already caps the symmetric
	 * attack far more precisely.
	 *
	 * The window is tracked inside the transient's own value rather than relying on the
	 * transient's expiry, so the behaviour does not depend on the object cache honouring
	 * a TTL.
	 *
	 * @since 2.7.0
	 *
	 * @param string $idp_slug The IdP slug.
	 *
	 * @return void
	 */
	private function record_decrypt_failure( string $idp_slug ): void {
		$slug  = sanitize_key( $idp_slug );
		$key   = 'oasso_decrypt_fail_' . ( '' === $slug ? 'unknown' : $slug );
		$now   = time();
		$state = get_transient( $key );

		if ( ! is_array( $state )
			|| ! isset( $state['started'], $state['count'] )
			|| ( $now - (int) $state['started'] ) > self::DECRYPT_FAILURE_WINDOW ) {
			$state = array(
				'started'  => $now,
				'count'    => 0,
				'reported' => false,
			);
		}

		++$state['count'];

		if ( $state['count'] >= self::DECRYPT_FAILURE_THRESHOLD && empty( $state['reported'] ) ) {
			$state['reported'] = true;

			// Force-written past debug mode, unlike encrypted_key_reused: this entry is
			// rate-limited to one per window by $state['reported'], so it cannot be used
			// to flood the log — and a live site runs with debug mode off, where this is
			// the only signal an operator would ever see of an oracle attempt.
			Debug_Logger::log(
				'decrypt_failure_burst',
				'Repeated SAML decryption failures. This can mean a misconfigured Service Provider key or an algorithm mismatch with the identity provider, or an attempt to use this Service Provider as a decryption oracle. Nothing has been blocked; check the preceding entries for the specific failures.',
				array(
					'idp_slug'       => $idp_slug,
					'failures'       => (int) $state['count'],
					'window_seconds' => self::DECRYPT_FAILURE_WINDOW,
				),
				true
			);
		}

		set_transient( $key, $state, self::DECRYPT_FAILURE_WINDOW );
	}

	/**
	 * Count a wrapped-key reuse and record one entry when the burst threshold is crossed.
	 *
	 * Modelled closely on {@see record_decrypt_failure()} — same value-tracked window,
	 * same one-report-per-window rate limit, same slug sanitisation and 'unknown'
	 * fallback — but kept in its own transient bucket with its own, much higher
	 * threshold (KEY_REUSE_BURST_THRESHOLD). A benign re-POST of the same SAML Response
	 * (a user hitting back, or double-submitting) now fails inside consume_wrapped_key()
	 * rather than at the later assertion-replay check, and a busy login peak can produce
	 * a handful of those within one window; folding that into
	 * record_decrypt_failure()'s counter would force-write decrypt_failure_burst on
	 * ordinary traffic and train the operator to ignore the one alert a live site
	 * actually depends on. Detection only — nothing is blocked here either.
	 *
	 * @since 2.7.0
	 *
	 * @param string $idp_slug The IdP slug.
	 *
	 * @return void
	 */
	private function record_key_reuse( string $idp_slug ): void {
		$slug  = sanitize_key( $idp_slug );
		$key   = 'oasso_key_reuse_' . ( '' === $slug ? 'unknown' : $slug );
		$now   = time();
		$state = get_transient( $key );

		if ( ! is_array( $state )
			|| ! isset( $state['started'], $state['count'] )
			|| ( $now - (int) $state['started'] ) > self::DECRYPT_FAILURE_WINDOW ) {
			$state = array(
				'started'  => $now,
				'count'    => 0,
				'reported' => false,
			);
		}

		++$state['count'];

		if ( $state['count'] >= self::KEY_REUSE_BURST_THRESHOLD && empty( $state['reported'] ) ) {
			$state['reported'] = true;

			// Force-written past debug mode, unlike encrypted_key_reused: this entry is
			// rate-limited to one per window by $state['reported'], so it cannot be used
			// to flood the log — and a live site runs with debug mode off, where this is
			// the only signal an operator would ever see of sustained key reuse.
			Debug_Logger::log(
				'encrypted_key_reuse_burst',
				'Repeated reuse of encrypted SAML session keys. Most often this is benign — browsers resubmitting the same sign-in response — but sustained reuse of the SAME wrapped key is unusual, since post-2.7.0 a captured key answers only one query, and can indicate an attempt to use this Service Provider as a decryption oracle. Nothing has been blocked; check the preceding entries for the specific fingerprints.',
				array(
					'idp_slug'       => $idp_slug,
					'reuses'         => (int) $state['count'],
					'window_seconds' => self::DECRYPT_FAILURE_WINDOW,
				),
				true
			);
		}

		set_transient( $key, $state, self::DECRYPT_FAILURE_WINDOW );
	}

	/**
	 * Decrypt (unwrap) the RSA-OAEP-wrapped session key inside an encrypted element.
	 *
	 * We use phpseclib rather than xmlseclibs/openssl here because PHP's
	 * openssl_private_decrypt with OPENSSL_PKCS1_OAEP_PADDING can only unwrap OAEP
	 * with a SHA-1 digest — it exposes no API to select the OAEP hash. Real IdPs
	 * (NetIQ Access Manager) increasingly encrypt the session key with OAEP-SHA-256,
	 * which then fails with "oaep decoding error". phpseclib lets us honour the exact
	 * OAEP digest and MGF the IdP declared in the XML, including SHA-256/384/512.
	 *
	 * The recovered key is fed back to xmlseclibs for the symmetric (AES) data
	 * decryption. The error is deliberately generic and uniform so it cannot act as a
	 * padding (Manger) oracle — and handle_acs() already collapses everything to one
	 * user-facing message.
	 *
	 * @since 2.1.3
	 *
	 * @param \DOMElement $context        EncryptedAssertion / EncryptedID element.
	 * @param string      $sp_private_key SP private key (PEM).
	 *
	 * @return string Raw symmetric session-key bytes.
	 *
	 * @throws \RuntimeException If no EncryptedKey/CipherValue is present, the SP key is
	 *                           not RSA, the OAEP digest is unsupported, or the unwrap fails.
	 */
	private function unwrap_session_key( \DOMElement $context, string $sp_private_key ): string {
		$enc_key = $this->locate_encrypted_key( $context );

		$cipher_value = $enc_key->getElementsByTagNameNS( 'http://www.w3.org/2001/04/xmlenc#', 'CipherValue' )->item( 0 );

		if ( ! $cipher_value instanceof \DOMElement ) {
			throw new \RuntimeException( __( 'EncryptedKey has no CipherValue.', 'open-access-sso' ) );
		}

		$ciphertext = base64_decode( trim( $cipher_value->textContent ), true );

		if ( false === $ciphertext ) {
			throw new \RuntimeException( __( 'EncryptedKey CipherValue is not valid base64.', 'open-access-sso' ) );
		}

		// '' decodes cleanly to zero bytes, so it is not a base64 failure —
		// name the real problem so the debug log points at the IdP's output.
		if ( '' === $ciphertext ) {
			throw new \RuntimeException( __( 'EncryptedKey CipherValue is empty.', 'open-access-sso' ) );
		}

		// Read the key-transport algorithm + (for OAEP) the digest/MGF the IdP declared.
		$keytransport = '';
		$oaep_digest  = '';
		$mgf_uri      = '';
		$method       = $enc_key->getElementsByTagNameNS( 'http://www.w3.org/2001/04/xmlenc#', 'EncryptionMethod' )->item( 0 );

		if ( $method instanceof \DOMElement ) {
			$keytransport = $method->getAttribute( 'Algorithm' );

			$digest_node = $method->getElementsByTagNameNS( 'http://www.w3.org/2000/09/xmldsig#', 'DigestMethod' )->item( 0 );
			if ( $digest_node instanceof \DOMElement ) {
				$oaep_digest = $digest_node->getAttribute( 'Algorithm' );
			}

			$mgf_node = $method->getElementsByTagNameNS( 'http://www.w3.org/2009/xmlenc11#', 'MGF' )->item( 0 );
			if ( $mgf_node instanceof \DOMElement ) {
				$mgf_uri = $mgf_node->getAttribute( 'Algorithm' );
			}
		}

		// Re-gate the key-transport algorithm on the EXACT node we are about to decrypt
		// (not just the one the allowlist resolved earlier). RSA-1.5 stays opt-in here too,
		// so a divergent/second EncryptedKey cannot smuggle the PKCS#1 path past a
		// legacy-OFF SP; anything other than RSA-OAEP / (opt-in) RSA-1.5 is refused.
		$is_rsa15 = ( false !== strpos( $keytransport, 'rsa-1_5' ) );
		$is_oaep  = ( false !== strpos( $keytransport, 'rsa-oaep' ) );

		if ( $is_rsa15 && ! oasso_get_setting( 'allow_legacy_decryption_algorithms', false ) ) {
			throw new \RuntimeException(
				__( 'The IdP encrypted the SAML message with an unsupported or insecure key-transport algorithm. RSA-OAEP is required.', 'open-access-sso' )
			);
		}

		if ( ! $is_rsa15 && ! $is_oaep ) {
			throw new \RuntimeException(
				__( 'Unsupported key-transport algorithm for the encrypted SAML session key.', 'open-access-sso' )
			);
		}

		try {
			$key = PublicKeyLoader::load( $sp_private_key );

			if ( ! $key instanceof RSAPrivateKey ) {
				throw new \RuntimeException( 'SP private key is not an RSA key.' );
			}

			if ( $is_rsa15 ) {
				// Legacy PKCS#1 v1.5 key transport — reached only under the explicit
				// allow_legacy_decryption_algorithms opt-in (re-checked just above), for
				// parity with the pre-phpseclib behaviour.
				$session_key = $key->withPadding( RSA::ENCRYPTION_PKCS1 )->decrypt( $ciphertext );
			} else {
				// RSA-OAEP with the IdP-declared digest + MGF (both default to SHA-1).
				$session_key = $key
					->withPadding( RSA::ENCRYPTION_OAEP )
					->withHash( $this->oaep_hash_from_uri( $oaep_digest ) )
					->withMGFHash( $this->oaep_hash_from_uri( $mgf_uri ) )
					->decrypt( $ciphertext );
			}
		} catch ( \Throwable $e ) {
			// Uniform, generic error — never surface a padding/decryption (Manger) oracle.
			throw new \RuntimeException(
				__( 'Failed to decrypt the SAML session key (RSA key unwrap failed). Verify the IdP encrypts to the SP certificate and uses a supported algorithm.', 'open-access-sso' )
			);
		}

		if ( ! is_string( $session_key ) || '' === $session_key ) {
			throw new \RuntimeException( __( 'RSA key unwrap produced an empty session key.', 'open-access-sso' ) );
		}

		return $session_key;
	}

	/**
	 * Map an XML digest / MGF algorithm URI to a phpseclib hash name.
	 *
	 * Used for the OAEP digest (DigestMethod) and the MGF1 hash. An empty URI means
	 * the algorithm was unspecified, which for RSA-OAEP defaults to SHA-1.
	 *
	 * @since 2.1.3
	 *
	 * @param string $uri Algorithm URI, or '' when unspecified.
	 *
	 * @return string phpseclib hash name (sha1|sha256|sha384|sha512).
	 *
	 * @throws \RuntimeException If the URI names a digest we do not support.
	 */
	private function oaep_hash_from_uri( string $uri ): string {
		if ( '' === $uri ) {
			return 'sha1';
		}

		foreach ( array( 'sha512', 'sha384', 'sha256', 'sha1' ) as $hash ) {
			if ( false !== strpos( $uri, $hash ) ) {
				return $hash;
			}
		}

		throw new \RuntimeException(
			sprintf(
				/* translators: %s: the unsupported digest/MGF algorithm URI */
				__( 'Unsupported OAEP digest algorithm: %s.', 'open-access-sso' ),
				esc_html( $uri )
			)
		);
	}

	/**
	 * Parse an XML string into a DOMDocument with XXE prevention.
	 *
	 * Disables external entity loading on PHP < 8.0 and uses LIBXML_NONET
	 * to prevent network access during parsing.
	 *
	 * @since 1.0.0
	 *
	 * @param string $xml_string Raw XML string.
	 *
	 * @return \DOMDocument The parsed document.
	 *
	 * @throws \RuntimeException If the XML cannot be parsed.
	 */
	private function parse_xml_safely( string $xml_string ): \DOMDocument {
		// All SAML XML is parsed through the shared hardened helper, which rejects
		// DOCTYPE/DTD declarations (internal-entity-expansion DoS, CWE-776) on top
		// of libxml's external-entity defenses. See oasso_parse_xml_safely() in
		// includes/helpers.php.
		return oasso_parse_xml_safely( $xml_string );
	}

	/**
	 * Validate the Status element in a SAML Response or LogoutResponse.
	 *
	 * The StatusCode must be `urn:oasis:names:tc:SAML:2.0:status:Success`.
	 *
	 * @since 1.0.0
	 *
	 * @param \DOMXPath    $xpath XPath instance registered with SAML namespaces.
	 * @param \DOMDocument $doc   The SAML document.
	 *
	 * @throws \RuntimeException If the status is not Success or is missing.
	 */
	private function validate_response_status( \DOMXPath $xpath, \DOMDocument $doc ): void { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- $doc kept for API consistency.
		$status_codes = $xpath->query( '//samlp:Status/samlp:StatusCode' );

		if ( 0 === $status_codes->length ) {
			throw new \RuntimeException(
				__( 'Missing Status element in SAML Response.', 'open-access-sso' )
			);
		}

		$status_code = $status_codes->item( 0 )->getAttribute( 'Value' );

		if ( 'urn:oasis:names:tc:SAML:2.0:status:Success' !== $status_code ) {
			// Surface the nested (second-level) StatusCode: IdPs such as NetIQ wrap a
			// more specific reason (e.g. RequestDenied / AuthnFailed / InvalidNameIDPolicy)
			// inside the top-level Responder/Requester code. Without it the operator only
			// sees the generic top-level code and can't tell why the IdP refused.
			$nested       = '';
			$nested_nodes = $xpath->query( '//samlp:Status/samlp:StatusCode/samlp:StatusCode' );

			if ( $nested_nodes->length > 0 ) {
				$nested = trim( $nested_nodes->item( 0 )->getAttribute( 'Value' ) );
			}

			// Try to extract a StatusMessage for a more descriptive error.
			$status_messages = $xpath->query( '//samlp:Status/samlp:StatusMessage' );
			$message         = '';

			if ( $status_messages->length > 0 ) {
				$message = trim( $status_messages->item( 0 )->textContent );
			}

			$detail = ( '' !== $nested ) ? $status_code . ' > ' . $nested : $status_code;

			throw new \RuntimeException(
				sprintf(
					/* translators: 1: SAML status code chain (top-level, optionally "> nested"), 2: optional status message */
					__( 'SAML Response status is not Success. StatusCode: %1$s. %2$s', 'open-access-sso' ),
					esc_html( $detail ),
					esc_html( $message )
				)
			);
		}
	}

	/**
	 * Validate XML signature on the SAML Response or Assertion.
	 *
	 * Checks for a signature on the Response element first, then on the
	 * Assertion element. At least one must be present and valid. Uses the
	 * IdP's configured X.509 certificate for verification.
	 *
	 * Supports RSA-SHA256 (preferred) with RSA-SHA1 fallback based on the
	 * algorithm declared in the signature.
	 *
	 * @since 1.0.0
	 *
	 * @param \DOMDocument $doc   The SAML document.
	 * @param \DOMXPath    $xpath XPath instance with registered namespaces.
	 * @param array        $idp   The IdP configuration array.
	 *
	 * @throws \RuntimeException If no valid signature is found or verification fails.
	 */
	/**
	 * Enforce certificate pinning for an IdP.
	 *
	 * Compares the stored certificate against the independent pin anchor
	 * (`pinned_fingerprint`). The anchor is only ever written by explicit
	 * admin actions, so a certificate swapped by unattended rotation (or a
	 * tampered option) fails closed here. Configs saved before v2.3.0 may
	 * be pinned without an anchor yet (the migration runs admin-side); for
	 * those we keep the legacy `cert_fingerprint` comparison so behavior
	 * never regresses during the upgrade window.
	 *
	 * @since 2.3.0
	 *
	 * @param array $idp The IdP configuration.
	 *
	 * @throws \RuntimeException If the certificate does not match the pin.
	 */
	private function assert_certificate_pin( array $idp ): void {
		if ( empty( $idp['cert_pinned'] ) ) {
			return;
		}

		$anchor = (string) ( $idp['pinned_fingerprint'] ?? '' );
		if ( '' === $anchor ) {
			$anchor = (string) ( $idp['cert_fingerprint'] ?? '' );
		}
		if ( '' === $anchor ) {
			return;
		}

		if ( IdP_Config::compute_cert_fingerprint( $idp['certificate'] ?? '' ) !== $anchor ) {
			throw new \RuntimeException(
				__( 'Certificate pinning validation failed. The IdP certificate does not match the pinned fingerprint. This may indicate an unauthorized certificate change.', 'open-access-sso' )
			);
		}
	}

	/**
	 * Verify a Response-level XML signature before any decryption.
	 *
	 * Called from {@see process_response()} as step 2b. If the SAML Response
	 * element has a direct <ds:Signature> child, it is verified against the
	 * IdP certificate so that the Response wrapper (including any
	 * EncryptedAssertion) is trusted before decryption. Returns true on a
	 * successful verification, false when no Response-level signature is
	 * present — in which case the caller must verify the Assertion signature
	 * after decryption.
	 *
	 * @since 1.4.9
	 *
	 * @param \DOMDocument $doc   The SAML Response document (pre-decryption).
	 * @param \DOMXPath    $xpath XPath with samlp/saml/ds namespaces registered.
	 * @param array        $idp   The IdP configuration (must contain certificate).
	 *
	 * @throws \RuntimeException If a Response-level signature exists but fails validation.
	 *
	 * @return bool True if a Response-level signature was verified.
	 */
	private function validate_response_level_signature( \DOMDocument $doc, \DOMXPath $xpath, array $idp ): bool {
		$root = $doc->documentElement;
		if ( ! $root instanceof \DOMElement ) {
			return false;
		}

		$sig_nodes = $xpath->query( './ds:Signature', $root );
		if ( 0 === $sig_nodes->length ) {
			return false;
		}

		if ( empty( $idp['certificate'] ) ) {
			throw new \RuntimeException(
				__( 'IdP certificate is not configured. Cannot verify SAML Response signature.', 'open-access-sso' )
			);
		}

		$this->assert_certificate_pin( $idp );

		$pem_cert = "-----BEGIN CERTIFICATE-----\n"
			. chunk_split( $idp['certificate'], 64, "\n" )
			. "-----END CERTIFICATE-----\n";

		$this->verify_signature_on_element( $root, $pem_cert );
		return true;
	}

	/**
	 * Refuse to decrypt when the operator requires a verified Response-level signature.
	 *
	 * Opt-in, default off. On an IdP that signs only the Assertion — NetIQ Access
	 * Manager, for one — the SP has no choice but to decrypt before it can verify, and
	 * enabling this would break every login. On an IdP that does sign the Response
	 * (Okta, Entra, Auth0) it removes the decrypt-before-verify ordering entirely, which
	 * is the only complete fix for it.
	 *
	 * @since 2.7.0
	 *
	 * @param bool                 $response_signature_verified Whether a Response-level signature verified.
	 * @param string               $idp_slug                    The IdP slug.
	 * @param array<string, mixed> $idp_config                  The IdP configuration array.
	 *
	 * @return void
	 *
	 * @throws \RuntimeException If a signature is required and none was verified.
	 */
	private function assert_response_signature_for_encrypted( bool $response_signature_verified, string $idp_slug, array $idp_config ): void {
		if ( $response_signature_verified ) {
			return;
		}

		$required = (bool) oasso_get_setting( 'require_signed_response_for_encrypted', false );

		/**
		 * Filters whether a verified Response-level signature is required before decrypting.
		 *
		 * Lets a multi-IdP site require it of a conforming IdP while leaving an
		 * Assertion-only signer alone.
		 *
		 * @since 2.7.0
		 *
		 * @param bool                 $required   Whether a verified Response signature is required.
		 * @param string               $idp_slug   The IdP slug.
		 * @param array<string, mixed> $idp_config The IdP configuration array.
		 */
		$required = (bool) apply_filters( 'oasso_require_signed_response_for_encrypted', $required, $idp_slug, $idp_config );

		if ( ! $required ) {
			return;
		}

		throw new \RuntimeException(
			__( 'The identity provider sent an encrypted assertion inside an unsigned SAML Response, and this Service Provider is configured to require a verified Response-level signature before decrypting. Either enable Response signing on the identity provider, or turn off "Require a signed Response before decrypting".', 'open-access-sso' )
		);
	}

	private function validate_signature( \DOMDocument $doc, \DOMXPath $xpath, array $idp ): void {
		if ( empty( $idp['certificate'] ) ) {
			throw new \RuntimeException(
				__( 'IdP certificate is not configured. Cannot verify SAML Response signature.', 'open-access-sso' )
			);
		}

		// Certificate pinning: fail closed if the stored cert no longer matches
		// the admin-anchored fingerprint.
		$this->assert_certificate_pin( $idp );

		// Build PEM certificate from the stored base64 body.
		$pem_cert = "-----BEGIN CERTIFICATE-----\n"
			. chunk_split( $idp['certificate'], 64, "\n" )
			. "-----END CERTIFICATE-----\n";

		// Try to validate signature on the Response element, then on the Assertion.
		$response_element  = $doc->documentElement;
		$assertion_nodes   = $xpath->query( '//saml:Assertion' );
		$assertion_element = ( $assertion_nodes->length > 0 ) ? $assertion_nodes->item( 0 ) : null;

		$signature_verified = false;

		// Attempt validation on Response level.
		$response_sig = $xpath->query( './ds:Signature', $response_element );

		if ( $response_sig->length > 0 ) {
			$this->verify_signature_on_element( $response_element, $pem_cert );
			$signature_verified = true;
		}

		// Attempt validation on Assertion level.
		if ( null !== $assertion_element ) {
			$assertion_sig = $xpath->query( './ds:Signature', $assertion_element );

			if ( $assertion_sig->length > 0 ) {
				$this->verify_signature_on_element( $assertion_element, $pem_cert );
				$signature_verified = true;
			}
		}

		if ( ! $signature_verified ) {
			throw new \RuntimeException(
				__( 'No signature found on either the SAML Response or Assertion.', 'open-access-sso' )
			);
		}
	}

	/**
	 * Verify the XML digital signature on a specific DOM element.
	 *
	 * Uses XMLSecurityDSig to canonicalize, validate the digest reference,
	 * confirm the signed element matches the target, and verify the
	 * cryptographic signature against the IdP's public key.
	 *
	 * @since 1.0.0
	 *
	 * @param \DOMElement $element  The signed DOM element (Response or Assertion).
	 * @param string      $pem_cert PEM-encoded X.509 certificate.
	 *
	 * @throws \RuntimeException If signature verification fails at any step.
	 */
	private function verify_signature_on_element( \DOMElement $element, string $pem_cert ): void {
		$dsig = new XMLSecurityDSig();

		// Both SAML Response and Assertion use the 'ID' attribute as their XML ID.
		$dsig->idKeys[] = 'ID';

		// Locate the Signature element — direct child only to prevent signature wrapping attacks.
		$sig_xpath = new \DOMXPath( $element->ownerDocument );
		$sig_xpath->registerNamespace( 'ds', self::NS_DS );
		$signature_nodes = $sig_xpath->query( './ds:Signature', $element );

		if ( 0 === $signature_nodes->length ) {
			throw new \RuntimeException(
				__( 'Signature element not found within the signed element.', 'open-access-sso' )
			);
		}

		$dsig->sigNode = $signature_nodes->item( 0 );

		// Read and validate the signature algorithm from the message BEFORE
		// validateReference() runs the enveloped-signature transform, which
		// strips the <ds:Signature> node out of the live DOM (after that the
		// SignatureMethod can no longer be read). Validating against an explicit
		// allowlist of asymmetric RSA algorithms is defence-in-depth against
		// algorithm confusion: a hostile response naming an HMAC algorithm would
		// otherwise have xmlseclibs "verify" it using the IdP's PUBLIC certificate
		// as a shared secret. Reading it here also lets a legitimate IdP use
		// RSA-SHA384/512 instead of being silently forced to SHA-256.
		$algorithm = $this->resolve_signature_algorithm( $dsig->sigNode );

		// Canonicalize the SignedInfo.
		$dsig->canonicalizeSignedInfo();

		// Validate the digest references.
		if ( ! $dsig->validateReference() ) {
			throw new \RuntimeException(
				__( 'SAML signature digest validation failed.', 'open-access-sso' )
			);
		}

		// Confirm that the element itself is one of the signed nodes.
		$root_signed = false;

		foreach ( $dsig->getValidatedNodes() as $signed_node ) {
			if ( $signed_node->isSameNode( $element ) ) {
				$root_signed = true;
				break;
			}

			// Handle case where the signed node is the ownerDocument.
			if ( $element->parentNode instanceof \DOMDocument && $signed_node->isSameNode( $element->ownerDocument ) ) {
				$root_signed = true;
				break;
			}
		}

		if ( ! $root_signed ) {
			throw new \RuntimeException(
				__( 'The signed element does not match the expected SAML element (possible signature wrapping attack).', 'open-access-sso' )
			);
		}

		// Build the security key with the algorithm validated above and verify.
		$key = new XMLSecurityKey( $algorithm, array( 'type' => 'public' ) );
		$key->loadKey( $pem_cert );

		if ( ! $dsig->verify( $key ) ) {
			throw new \RuntimeException(
				__( 'SAML signature verification failed.', 'open-access-sso' )
			);
		}
	}

	/**
	 * Resolve and validate the signature algorithm declared in a Signature node.
	 *
	 * Reads `SignedInfo/SignatureMethod/@Algorithm` and checks it against an
	 * allowlist of asymmetric RSA algorithms. This is the algorithm-confusion
	 * guard: a symmetric/HMAC (or otherwise unknown) URI must never reach the
	 * verifier, because xmlseclibs would key an HMAC check with the IdP's public
	 * certificate — turning public material into a forgeable shared secret.
	 *
	 * Must be called BEFORE XMLSecurityDSig::validateReference(), whose
	 * enveloped-signature transform removes the Signature node from the live DOM.
	 *
	 * @since 2.1.1
	 *
	 * @param \DOMNode $sig_node The ds:Signature element.
	 *
	 * @return string The validated algorithm URI (an XMLSecurityKey::RSA_* constant).
	 *
	 * @throws \RuntimeException If the declared algorithm is HMAC, unknown, or
	 *                           SHA-1 without the admin opt-in.
	 */
	private function resolve_signature_algorithm( \DOMNode $sig_node ): string {
		$xpath = new \DOMXPath( $sig_node->ownerDocument );
		$xpath->registerNamespace( 'ds', self::NS_DS );
		$nodes = $xpath->query( './ds:SignedInfo/ds:SignatureMethod', $sig_node );

		$algo_uri = ( $nodes->length > 0 ) ? $nodes->item( 0 )->getAttribute( 'Algorithm' ) : '';

		// Allowlisted asymmetric RSA algorithms — accepted unconditionally.
		$allowed = array(
			XMLSecurityKey::RSA_SHA256,
			XMLSecurityKey::RSA_SHA384,
			XMLSecurityKey::RSA_SHA512,
		);

		if ( in_array( $algo_uri, $allowed, true ) ) {
			return $algo_uri;
		}

		// RSA-SHA1 is cryptographically weak — honoured only when the admin has
		// explicitly opted in via the allow_sha1_fallback setting.
		if ( XMLSecurityKey::RSA_SHA1 === $algo_uri && oasso_get_setting( 'allow_sha1_fallback', false ) ) {
			Debug_Logger::log(
				'sha1_signature_accepted',
				'Accepted an RSA-SHA1 SAML signature because allow_sha1_fallback is enabled. Upgrade the IdP to SHA-256.',
				array()
			);

			return XMLSecurityKey::RSA_SHA1;
		}

		// Backward compatibility: an IdP that omits SignatureMethod entirely is
		// verified as RSA-SHA256 (the historical default). The RSA signature
		// check against the IdP certificate still has to pass, so this cannot be
		// abused — it only preserves behaviour for well-formed RSA responses.
		if ( '' === $algo_uri ) {
			return XMLSecurityKey::RSA_SHA256;
		}

		// HMAC, DSA, unknown, or SHA-1-without-opt-in: refuse outright.
		throw new \RuntimeException(
			sprintf(
				/* translators: %s: the rejected SignatureMethod algorithm URI */
				__( 'Unsupported or insecure SAML signature algorithm: %s.', 'open-access-sso' ),
				esc_html( $algo_uri )
			)
		);
	}

	/**
	 * Validate the Destination attribute on the SAML Response.
	 *
	 * The SAML spec (3.2.2) requires SPs to verify that Destination
	 * matches the URL to which the response was delivered.
	 *
	 * @since 1.2.2
	 *
	 * @param \DOMDocument $doc The SAML Response document.
	 *
	 * @throws \RuntimeException If Destination is present and does not match ACS URL.
	 */
	private function validate_destination( \DOMDocument $doc ): void {
		$root = $doc->documentElement;

		if ( ! $root->hasAttribute( 'Destination' ) ) {
			return; // Destination is optional per spec.
		}

		$destination = $root->getAttribute( 'Destination' );

		if ( empty( $destination ) ) {
			return;
		}

		$acs_url = $this->get_acs_url();

		// Normalize trailing slashes for consistent comparison (matches LogoutRequest handling).
		if ( untrailingslashit( $destination ) !== untrailingslashit( $acs_url ) ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: 1: received Destination URL, 2: expected ACS URL */
					__( 'SAML Response Destination (%1$s) does not match the ACS URL (%2$s).', 'open-access-sso' ),
					$destination,
					$acs_url
				)
			);
		}
	}

	/**
	 * Validate the Issuer elements on the SAML Response and Assertion.
	 *
	 * The Response-level Issuer is optional (SAML 2.0 Core §3.2.2) and is only
	 * checked when present. The Assertion-level Issuer is REQUIRED (§2.3.3): it
	 * identifies who vouches for the credential, so it must be present and must
	 * match the configured IdP. Validating it (rather than passing when absent)
	 * binds the asserted identity to the IdP whose certificate verified the
	 * signature — defence-in-depth against a response routed to the wrong IdP
	 * config in a multi-IdP install.
	 *
	 * @since 1.2.2
	 * @since 2.1.1 Assertion-level Issuer is now mandatory.
	 *
	 * @param \DOMXPath   $xpath     XPath instance with SAML namespaces registered.
	 * @param \DOMElement $assertion The Assertion element.
	 * @param array       $idp       The IdP configuration array.
	 *
	 * @throws \RuntimeException If a present Issuer does not match the expected
	 *                           IdP entity ID, or the Assertion Issuer is absent.
	 */
	private function validate_issuer( \DOMXPath $xpath, \DOMElement $assertion, array $idp ): void {
		$expected = $idp['entity_id'] ?? '';

		// Response-level Issuer — optional; validated only when present.
		$response_issuer = $xpath->query( '/samlp:Response/saml:Issuer' );

		if ( $response_issuer->length > 0 ) {
			$issuer = trim( $response_issuer->item( 0 )->textContent );

			if ( ! empty( $expected ) && $issuer !== $expected ) {
				throw new \RuntimeException(
					sprintf(
						/* translators: 1: received Issuer, 2: expected entity ID */
						__( 'SAML Response Issuer (%1$s) does not match expected IdP entity ID (%2$s).', 'open-access-sso' ),
						$issuer,
						$expected
					)
				);
			}
		}

		// Assertion-level Issuer — mandatory.
		$assertion_issuer = $xpath->query( './saml:Issuer', $assertion );

		if ( 0 === $assertion_issuer->length ) {
			throw new \RuntimeException(
				__( 'SAML assertion is missing the required Issuer element.', 'open-access-sso' )
			);
		}

		$a_issuer = trim( $assertion_issuer->item( 0 )->textContent );

		if ( ! empty( $expected ) && $a_issuer !== $expected ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: 1: received assertion Issuer, 2: expected entity ID */
					__( 'SAML assertion Issuer (%1$s) does not match expected IdP entity ID (%2$s).', 'open-access-sso' ),
					$a_issuer,
					$expected
				)
			);
		}
	}

	/**
	 * Validate assertion Conditions (NotBefore and NotOnOrAfter).
	 *
	 * Applies the configured clock skew tolerance when comparing timestamps.
	 *
	 * @since 1.0.0
	 *
	 * @param \DOMXPath   $xpath      XPath instance with SAML namespaces.
	 * @param \DOMElement $assertion  The Assertion element.
	 * @param int         $clock_skew Allowed clock skew in seconds.
	 *
	 * @throws \RuntimeException If the assertion is not yet valid or has expired.
	 */
	private function validate_conditions( \DOMXPath $xpath, \DOMElement $assertion, int $clock_skew ): void {
		$conditions = $xpath->query( './saml:Conditions', $assertion );

		if ( 0 === $conditions->length ) {
			// No conditions to validate — some IdPs omit this.
			return;
		}

		$condition_node = $conditions->item( 0 );
		$now            = time();

		// NotBefore check.
		if ( $condition_node->hasAttribute( 'NotBefore' ) ) {
			$not_before = $this->parse_saml_timestamp( $condition_node->getAttribute( 'NotBefore' ) );

			if ( $not_before > ( $now + $clock_skew ) ) {
				throw new \RuntimeException(
					sprintf(
						/* translators: 1: NotBefore timestamp, 2: current server time */
						__( 'SAML assertion is not yet valid. NotBefore: %1$s, server time: %2$s. Check clock synchronization.', 'open-access-sso' ),
						esc_html( $condition_node->getAttribute( 'NotBefore' ) ),
						esc_html( gmdate( 'Y-m-d\TH:i:s\Z', $now ) )
					)
				);
			}
		}

		// NotOnOrAfter check.
		if ( $condition_node->hasAttribute( 'NotOnOrAfter' ) ) {
			$not_on_or_after = $this->parse_saml_timestamp( $condition_node->getAttribute( 'NotOnOrAfter' ) );

			if ( $not_on_or_after <= ( $now - $clock_skew ) ) {
				throw new \RuntimeException(
					sprintf(
						/* translators: 1: NotOnOrAfter timestamp, 2: current server time */
						__( 'SAML assertion has expired. NotOnOrAfter: %1$s, server time: %2$s. Check clock synchronization.', 'open-access-sso' ),
						esc_html( $condition_node->getAttribute( 'NotOnOrAfter' ) ),
						esc_html( gmdate( 'Y-m-d\TH:i:s\Z', $now ) )
					)
				);
			}
		}
	}

	/**
	 * Validate SubjectConfirmationData timing and recipient.
	 *
	 * Checks `@NotOnOrAfter` and `@Recipient` on SubjectConfirmationData
	 * elements within the assertion's Subject. Some IdPs set tighter
	 * windows here than on Conditions.
	 *
	 * @since 1.4.0
	 *
	 * @param \DOMXPath   $xpath      XPath instance with SAML namespaces.
	 * @param \DOMElement $assertion  The Assertion element.
	 * @param int         $clock_skew Allowed clock skew in seconds.
	 *
	 * @throws \RuntimeException If SubjectConfirmationData has expired or Recipient mismatches.
	 */
	private function validate_subject_confirmation( \DOMXPath $xpath, \DOMElement $assertion, int $clock_skew ): void {
		// Validate SubjectConfirmation Method — Web SSO requires bearer (SAML 2.0 §2.4.1.2).
		$sc_nodes = $xpath->query( './saml:Subject/saml:SubjectConfirmation', $assertion );

		for ( $i = 0; $i < $sc_nodes->length; $i++ ) {
			$method = $sc_nodes->item( $i )->getAttribute( 'Method' );

			if ( ! empty( $method ) && 'urn:oasis:names:tc:SAML:2.0:cm:bearer' !== $method ) {
				throw new \RuntimeException(
					sprintf(
						/* translators: %s: the SubjectConfirmation Method URI */
						__( 'Unsupported SubjectConfirmation Method: %s. Only bearer is supported.', 'open-access-sso' ),
						esc_html( $method )
					)
				);
			}
		}

		$scd_nodes = $xpath->query( './saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData', $assertion );

		if ( 0 === $scd_nodes->length ) {
			return; // No SubjectConfirmationData — pass.
		}

		$now     = time();
		$acs_url = $this->get_acs_url();

		for ( $i = 0; $i < $scd_nodes->length; $i++ ) {
			$scd = $scd_nodes->item( $i );

			// Validate NotOnOrAfter.
			if ( $scd->hasAttribute( 'NotOnOrAfter' ) ) {
				$not_on_or_after = $this->parse_saml_timestamp( $scd->getAttribute( 'NotOnOrAfter' ) );

				if ( $not_on_or_after <= ( $now - $clock_skew ) ) {
					throw new \RuntimeException(
						__( 'SAML SubjectConfirmationData has expired (NotOnOrAfter exceeded).', 'open-access-sso' )
					);
				}
			}

			// Validate Recipient — must match ACS URL. Normalize trailing
			// slashes on both sides so that cosmetic differences between
			// "/acs" and "/acs/" don't cause false rejects (mirrors the
			// validate_destination() comparison).
			if ( $scd->hasAttribute( 'Recipient' ) ) {
				$recipient = $scd->getAttribute( 'Recipient' );

				if ( ! empty( $recipient )
					&& untrailingslashit( $recipient ) !== untrailingslashit( $acs_url ) ) {
					throw new \RuntimeException(
						__( 'SAML SubjectConfirmationData Recipient does not match the ACS URL.', 'open-access-sso' )
					);
				}
			}
		}
	}

	/**
	 * Require at least one enforceable expiry boundary on the assertion.
	 *
	 * {@see validate_conditions()} and {@see validate_subject_confirmation()} only
	 * check `NotOnOrAfter` *when it is present*. An assertion that carries neither a
	 * `Conditions/@NotOnOrAfter` nor a bearer `SubjectConfirmationData/@NotOnOrAfter`
	 * therefore has no expiry at all and — signature aside — would be honoured
	 * indefinitely (bounded only by the short replay row). This rejects such an
	 * assertion by default (CWE-613). A SAML-conforming IdP always sends a bearer
	 * `NotOnOrAfter`, so this only bites on non-conforming IdPs; operators whose IdP
	 * genuinely omits both can relax it via `require_assertion_expiry` — the same
	 * default-on / opt-out shape as {@see validate_audience()}'s `require_audience`.
	 *
	 * @since 2.1.3
	 *
	 * @param \DOMXPath   $xpath     XPath instance with SAML namespaces.
	 * @param \DOMElement $assertion The Assertion element.
	 *
	 * @throws \RuntimeException If no expiry boundary is present and the requirement is on.
	 */
	private function validate_expiry_present( \DOMXPath $xpath, \DOMElement $assertion ): void {
		$conditions            = $xpath->query( './saml:Conditions', $assertion );
		$has_conditions_expiry = $conditions->length > 0 && $conditions->item( 0 )->hasAttribute( 'NotOnOrAfter' );

		// Any SubjectConfirmationData carrying a NotOnOrAfter (the validate_subject_confirmation
		// step has already rejected any non-bearer SubjectConfirmation Method).
		$scd_expiry_nodes = $xpath->query(
			'./saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData[@NotOnOrAfter]',
			$assertion
		);
		$has_scd_expiry = $scd_expiry_nodes->length > 0;

		if ( $has_conditions_expiry || $has_scd_expiry ) {
			return;
		}

		if ( oasso_get_setting( 'require_assertion_expiry', true ) ) {
			throw new \RuntimeException(
				__( 'SAML assertion has no expiry boundary (neither a Conditions NotOnOrAfter nor a SubjectConfirmationData NotOnOrAfter), so it cannot be safely time-limited. If your IdP genuinely omits both, disable "Require assertion expiry" in the Service Provider settings.', 'open-access-sso' )
			);
		}
	}
	/**
	 * Reject an assertion that is stale, future-dated, or carries no IssueInstant.
	 *
	 * Closes the freshness half of the CWE-294 residual. {@see validate_conditions()}
	 * only asks whether `NotOnOrAfter` has passed, so an IdP that mints a long window
	 * leaves a captured-but-undelivered assertion replayable for that entire window.
	 * This bounds the age instead, which is the control that actually shrinks that
	 * window: once an assertion must be presented within `$max_age` of issue, a long
	 * `NotOnOrAfter` buys an attacker nothing, because Replay_Store refuses the second
	 * use of an Assertion ID.
	 *
	 * A missing `IssueInstant` is a rejection rather than a skip. It is mandatory under
	 * SAML 2.0 Core section 2.3.3, and skipping on absence would let any IdP opt out of
	 * this check by omission. Operators whose IdP genuinely omits it set
	 * `assertion_max_age` to 0 — the same default-on / opt-out shape as
	 * `require_audience` and `require_assertion_expiry`.
	 *
	 * A future-dated `IssueInstant` is rejected for {@see validate_assertion_lifetime()}'s
	 * sake, not its own: that check measures the declared lifetime FROM `IssueInstant`,
	 * so a future-dated value shrinks the measured window and would slip an over-long
	 * assertion past the cap.
	 *
	 * An unparseable timestamp needs no branch here — parse_saml_timestamp() already
	 * throws on one.
	 *
	 * @since 2.6.0
	 *
	 * @param \DOMElement $assertion  The Assertion element.
	 * @param int         $max_age    Maximum permitted age in seconds; 0 disables the check.
	 * @param int         $clock_skew Allowed clock skew in seconds.
	 *
	 * @throws \RuntimeException If the assertion is stale, future-dated, or has no IssueInstant.
	 */
	private function validate_issue_instant( \DOMElement $assertion, int $max_age, int $clock_skew ): void {
		if ( $max_age <= 0 ) {
			return;
		}

		if ( ! $assertion->hasAttribute( 'IssueInstant' ) ) {
			throw new \RuntimeException(
				__( 'SAML assertion has no IssueInstant, so its age cannot be checked. IssueInstant is required by SAML 2.0. If your IdP genuinely omits it, set "Maximum assertion age" to 0 in the Service Provider settings.', 'open-access-sso' )
			);
		}

		$issue_instant = $this->parse_saml_timestamp( $assertion->getAttribute( 'IssueInstant' ) );
		$now           = time();

		if ( $issue_instant > ( $now + $clock_skew ) ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: 1: IssueInstant timestamp, 2: current server time */
					__( 'SAML assertion is dated in the future. IssueInstant: %1$s, server time: %2$s. Check clock synchronization.', 'open-access-sso' ),
					esc_html( $assertion->getAttribute( 'IssueInstant' ) ),
					esc_html( gmdate( 'Y-m-d\TH:i:s\Z', $now ) )
				)
			);
		}

		$age = $now - $issue_instant;

		if ( $age > ( $max_age + $clock_skew ) ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: 1: assertion age in seconds, 2: configured maximum age in seconds */
					__( 'SAML assertion is too old: issued %1$d seconds ago, but the maximum accepted age is %2$d seconds. If your IdP is slow to deliver assertions, raise "Maximum assertion age" in the Service Provider settings.', 'open-access-sso' ),
					(int) $age,
					(int) $max_age
				)
			);
		}
	}


	/**
	 * Reject an assertion declaring more validity than an IdP could legitimately need.
	 *
	 * Closes the second half of the CWE-294 residual: the timing validators accept any
	 * future `NotOnOrAfter`, so a non-conforming or compromised IdP can mint an
	 * assertion valid for years and every existing check passes it.
	 *
	 * The window is measured from `IssueInstant`, NOT from `NotBefore`. Some identity
	 * providers backdate `NotBefore` substantially — a production NetIQ Access Manager
	 * deployment was measured backdating it by a full 300 s — so a `NotBefore`-anchored
	 * check reads 600 s where the assertion is really valid for 300 s from issue.
	 * Anchoring on `NotBefore` would force the cap to be twice as loose for such an IdP,
	 * and one that backdates further could loosen it without bound.
	 *
	 * Uses the LATEST of the `Conditions` and `SubjectConfirmationData` boundaries — the
	 * same rule {@see derive_replay_ttl()} applies, so the two never disagree about which
	 * boundary governs an assertion.
	 *
	 * This is a bound on what the IdP declared, not a comparison against wall-clock time,
	 * so no clock skew is added.
	 *
	 * @since 2.6.0
	 *
	 * @param \DOMXPath   $xpath        XPath instance with SAML namespaces.
	 * @param \DOMElement $assertion    The Assertion element.
	 * @param int         $max_lifetime Maximum permitted declared lifetime in seconds; 0 disables.
	 *
	 * @throws \RuntimeException If the declared validity window exceeds the cap.
	 */
	private function validate_assertion_lifetime( \DOMXPath $xpath, \DOMElement $assertion, int $max_lifetime ): void {
		if ( $max_lifetime <= 0 || ! $assertion->hasAttribute( 'IssueInstant' ) ) {
			// No cap, or no anchor to measure from — validate_issue_instant() owns
			// the missing-IssueInstant rejection.
			return;
		}

		$issue_instant = $this->parse_saml_timestamp( $assertion->getAttribute( 'IssueInstant' ) );
		$expiry        = 0;
		$source        = '';

		$queries = array(
			'Conditions'              => './saml:Conditions/@NotOnOrAfter',
			'SubjectConfirmationData' => './saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData/@NotOnOrAfter',
		);

		foreach ( $queries as $label => $query ) {
			$nodes = $xpath->query( $query, $assertion );

			if ( ! $nodes || 0 === $nodes->length ) {
				continue;
			}

			try {
				$candidate = $this->parse_saml_timestamp( $nodes->item( 0 )->nodeValue );
			} catch ( \RuntimeException $e ) {
				// Unparseable boundary — validate_conditions() / validate_subject_confirmation()
				// already rejected it if it mattered. Ignore it here.
				continue;
			}

			if ( $candidate > $expiry ) {
				$expiry = $candidate;
				$source = $label;
			}
		}

		if ( 0 === $expiry ) {
			// No expiry boundary at all — validate_expiry_present() owns that case.
			return;
		}

		$lifetime = $expiry - $issue_instant;

		if ( $lifetime > $max_lifetime ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: 1: declared lifetime in seconds, 2: configured maximum in seconds, 3: the XML element the boundary came from */
					__( 'SAML assertion declares a validity window of %1$d seconds (from %3$s), but the maximum accepted is %2$d seconds. If your IdP legitimately issues long-lived assertions, raise "Maximum assertion lifetime" in the Service Provider settings.', 'open-access-sso' ),
					(int) $lifetime,
					(int) $max_lifetime,
					esc_html( $source )
				)
			);
		}
	}

	/**
	 * Resolve one of the A4 timing bounds for a specific IdP.
	 *
	 * A single global bound has to accommodate the loosest IdP in a multi-IdP install,
	 * which is exactly wrong for the strict one. Rather than add per-IdP UI, the global
	 * setting passes through a filter carrying the IdP's slug and config, so an
	 * integrator can tighten or loosen it per trust.
	 *
	 * @since 2.6.0
	 *
	 * @param string               $setting     Setting key (`assertion_max_age` or `assertion_max_lifetime`).
	 * @param int                  $default_val Default when the setting is unset.
	 * @param string               $idp_slug    The IdP slug.
	 * @param array<string, mixed> $idp_config  The IdP configuration array.
	 *
	 * @return int Bound in seconds; 0 means the corresponding check is disabled.
	 */
	private function resolve_assertion_bound( string $setting, int $default_val, string $idp_slug, array $idp_config ): int {
		$seconds = (int) oasso_get_setting( $setting, $default_val );

		/**
		 * Filters an assertion timing bound for a specific IdP.
		 *
		 * Fires as `oasso_assertion_max_age` and `oasso_assertion_max_lifetime`.
		 *
		 * @since 2.6.0
		 *
		 * @param int                  $seconds    The bound in seconds; 0 disables the check.
		 * @param string               $idp_slug   The IdP slug.
		 * @param array<string, mixed> $idp_config The IdP configuration array.
		 */
		// Literal hook names, not "oasso_$setting" — a dynamically-built hook name is
		// invisible to grep, and this project's Hook API rule turns on being able to
		// find and never rename a hook.
		$seconds = match ( $setting ) {
			'assertion_max_age'      => apply_filters( 'oasso_assertion_max_age', $seconds, $idp_slug, $idp_config ),
			'assertion_max_lifetime' => apply_filters( 'oasso_assertion_max_lifetime', $seconds, $idp_slug, $idp_config ),
			default                  => $seconds,
		};

		// absint() so a filter can never hand a negative bound to the validators,
		// where it would silently disable the check.
		return absint( $seconds );
	}

	/**
	 * Measure an assertion's declared validity window, for diagnostics.
	 *
	 * Same latest-boundary rule as {@see validate_assertion_lifetime()}, but returns the
	 * measurement instead of enforcing it, and never throws — a diagnostic must not be
	 * able to fail a login that has already validated.
	 *
	 * @since 2.6.0
	 *
	 * @param \DOMXPath   $xpath     XPath instance with SAML namespaces.
	 * @param \DOMElement $assertion The Assertion element.
	 *
	 * @return int|null Declared lifetime in seconds, or null when it cannot be measured.
	 */
	private function measure_declared_lifetime( \DOMXPath $xpath, \DOMElement $assertion ): ?int {
		if ( ! $assertion->hasAttribute( 'IssueInstant' ) ) {
			return null;
		}

		try {
			$issue_instant = $this->parse_saml_timestamp( $assertion->getAttribute( 'IssueInstant' ) );
		} catch ( \RuntimeException $e ) {
			return null;
		}

		$expiry = 0;

		$queries = array(
			'./saml:Conditions/@NotOnOrAfter',
			'./saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData/@NotOnOrAfter',
		);

		foreach ( $queries as $query ) {
			$nodes = $xpath->query( $query, $assertion );

			if ( ! $nodes || 0 === $nodes->length ) {
				continue;
			}

			try {
				$expiry = max( $expiry, $this->parse_saml_timestamp( $nodes->item( 0 )->nodeValue ) );
			} catch ( \RuntimeException $e ) {
				continue;
			}
		}

		return 0 === $expiry ? null : $expiry - $issue_instant;
	}

	/**
	 * Measure an assertion's age at receipt, for diagnostics. Never throws.
	 *
	 * @since 2.6.0
	 *
	 * @param \DOMElement $assertion The Assertion element.
	 *
	 * @return int|null Age in seconds, or null when it cannot be measured.
	 */
	private function measure_assertion_age( \DOMElement $assertion ): ?int {
		if ( ! $assertion->hasAttribute( 'IssueInstant' ) ) {
			return null;
		}

		try {
			return time() - $this->parse_saml_timestamp( $assertion->getAttribute( 'IssueInstant' ) );
		} catch ( \RuntimeException $e ) {
			return null;
		}
	}

	/**
	 * Validate the Audience restriction in the assertion.
	 *
	 * The SP's entity ID must be listed as a valid audience. An assertion with
	 * no AudienceRestriction could have been minted for a different SP, so by
	 * default a missing restriction is rejected. Operators whose IdP legitimately
	 * omits the audience can relax this with the `require_audience` setting.
	 *
	 * @since 1.0.0
	 * @since 2.1.1 A missing AudienceRestriction is rejected unless require_audience is off.
	 *
	 * @param \DOMXPath   $xpath     XPath instance with SAML namespaces.
	 * @param \DOMElement $assertion The Assertion element.
	 *
	 * @throws \RuntimeException If the SP entity ID is not in the audience list,
	 *                           or the restriction is absent while required.
	 */
	private function validate_audience( \DOMXPath $xpath, \DOMElement $assertion ): void {
		$audience_nodes = $xpath->query( './saml:Conditions/saml:AudienceRestriction/saml:Audience', $assertion );

		if ( 0 === $audience_nodes->length ) {
			// Reject by default: without an AudienceRestriction we cannot confirm
			// the assertion was issued for this SP. Opt-out for non-conforming IdPs.
			if ( oasso_get_setting( 'require_audience', true ) ) {
				throw new \RuntimeException(
					__( 'SAML assertion has no AudienceRestriction, so it cannot be confirmed as issued for this Service Provider. If your IdP does not send an audience, disable "Require audience restriction" in the Service Provider settings.', 'open-access-sso' )
				);
			}

			return;
		}

		$sp_entity_id     = $this->get_sp_entity_id();
		$audience_matched = false;

		for ( $i = 0; $i < $audience_nodes->length; $i++ ) {
			$audience = trim( $audience_nodes->item( $i )->textContent );

			if ( $audience === $sp_entity_id ) {
				$audience_matched = true;
				break;
			}
		}

		if ( ! $audience_matched ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: %s: SP entity ID */
					__( 'SP entity ID "%s" is not in the SAML assertion audience list.', 'open-access-sso' ),
					esc_html( $sp_entity_id )
				)
			);
		}
	}

	/**
	 * Upper bound for a derived replay-store TTL (7 days). Caps a far-future or
	 * malformed assertion NotOnOrAfter so it can never overflow Replay_Store's
	 * INT UNSIGNED expires_at column; far longer than any legitimate assertion
	 * window, so it never shortens protection for real assertions (CWE-294).
	 *
	 * @since 2.1.5
	 */
	private const REPLAY_TTL_MAX = 604800;

	/**
	 * Oldest inbound LogoutRequest accepted, in seconds, before clock skew.
	 *
	 * A constant, not the "Maximum assertion age" setting: that setting can be
	 * 0 (check off), which would reopen the replay gap this bound closes, and
	 * a logout request has no reason to travel slowly.
	 *
	 * @since 3.1.2
	 */
	private const LOGOUT_REQUEST_MAX_AGE = 300;

	/**
	 * Reject an inbound LogoutRequest that is stale, future-dated, or carries
	 * no IssueInstant.
	 *
	 * The same three refusals validate_issue_instant() applies to an assertion,
	 * with a fixed bound ({@see self::LOGOUT_REQUEST_MAX_AGE}). Without it, a
	 * captured request with no NotOnOrAfter could be delivered again as soon
	 * as its replay row expired, ending the user's sessions each time.
	 *
	 * @since 3.1.2
	 *
	 * @param \DOMElement $root       The LogoutRequest element.
	 * @param int         $clock_skew Allowed clock skew in seconds.
	 *
	 * @throws \RuntimeException If the request is stale, future-dated, or has no IssueInstant.
	 */
	private function validate_logout_request_freshness( \DOMElement $root, int $clock_skew ): void {
		if ( ! $root->hasAttribute( 'IssueInstant' ) ) {
			throw new \RuntimeException(
				__( 'LogoutRequest has no IssueInstant, so its age cannot be checked. IssueInstant is required by SAML 2.0.', 'open-access-sso' )
			);
		}

		$issue_instant = $this->parse_saml_timestamp( $root->getAttribute( 'IssueInstant' ) );
		$now           = time();

		if ( $issue_instant > ( $now + $clock_skew ) ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: 1: IssueInstant timestamp, 2: current server time */
					__( 'LogoutRequest is dated in the future. IssueInstant: %1$s, server time: %2$s. Check clock synchronization.', 'open-access-sso' ),
					esc_html( $root->getAttribute( 'IssueInstant' ) ),
					esc_html( gmdate( 'Y-m-d\TH:i:s\Z', $now ) )
				)
			);
		}

		$age = $now - $issue_instant;

		if ( $age > ( self::LOGOUT_REQUEST_MAX_AGE + $clock_skew ) ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: 1: request age in seconds, 2: maximum accepted age in seconds, clock skew included */
					__( 'LogoutRequest is too old: issued %1$d seconds ago, but the maximum accepted age is %2$d seconds (clock skew included).', 'open-access-sso' ),
					(int) $age,
					(int) ( self::LOGOUT_REQUEST_MAX_AGE + $clock_skew )
				)
			);
		}
	}

	/**
	 * Replay-store TTL for an inbound LogoutRequest ID.
	 *
	 * Same shape as derive_replay_ttl(): at least the floor, long enough to
	 * outlive the request's own NotOnOrAfter plus skew, capped so a far-future
	 * timestamp cannot overflow the store's INT UNSIGNED column. Separate from
	 * derive_replay_ttl() because that one reads assertion-shaped XPaths, which
	 * a LogoutRequest does not have.
	 *
	 * @since 3.1.1
	 *
	 * @param int|null $not_on_or_after Parsed NotOnOrAfter, or null when absent.
	 * @param int      $clock_skew      Configured skew tolerance in seconds.
	 * @param int      $now             Current time.
	 *
	 * @return int TTL in seconds.
	 */
	private function derive_logout_request_replay_ttl( ?int $not_on_or_after, int $clock_skew, int $now ): int {
		// The third term (3.1.2) is the longest a request can stay acceptable
		// after it is first seen: it may be dated one skew ahead and is taken
		// up to one skew late. The row must not expire inside that window.
		$floor = max( $clock_skew * 3, 600, self::LOGOUT_REQUEST_MAX_AGE + 2 * $clock_skew );

		if ( null !== $not_on_or_after && $not_on_or_after > $now ) {
			return min( max( $floor, ( $not_on_or_after - $now ) + $clock_skew ), self::REPLAY_TTL_MAX );
		}

		// Capped like the branch above. The cap only bites for a clock skew of
		// days, a setting under which no timing check means anything.
		return min( $floor, self::REPLAY_TTL_MAX );
	}

	/**
	 * Derive the replay-store TTL for a consumed Assertion ID from the
	 * assertion's own expiry, so the dedupe row always outlives the assertion's
	 * validity window (CWE-294). Uses the latest of the Conditions and bearer
	 * SubjectConfirmationData NotOnOrAfter boundaries plus the clock-skew
	 * tolerance, and never returns less than the historical floor — protection
	 * is only ever extended, never shortened.
	 *
	 * @since 2.1.5
	 *
	 * @param \DOMXPath   $xpath      XPath bound to the response document (saml ns registered).
	 * @param \DOMElement $assertion  The Assertion element.
	 * @param int         $clock_skew Configured clock-skew tolerance in seconds.
	 * @param int         $now        Current Unix time (injected for testability).
	 *
	 * @return int TTL in seconds.
	 */
	private function derive_replay_ttl( \DOMXPath $xpath, \DOMElement $assertion, int $clock_skew, int $now ): int {
		$floor  = max( $clock_skew * 3, 600 );
		$expiry = 0;

		$queries = array(
			'./saml:Conditions/@NotOnOrAfter',
			'./saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData/@NotOnOrAfter',
		);

		foreach ( $queries as $query ) {
			$nodes = $xpath->query( $query, $assertion );
			if ( $nodes && $nodes->length > 0 ) {
				try {
					$expiry = max( $expiry, $this->parse_saml_timestamp( $nodes->item( 0 )->nodeValue ) );
				} catch ( \RuntimeException $e ) {
					// Unparseable timestamp — ignore; the floor still applies.
					continue;
				}
			}
		}

		if ( $expiry > $now ) {
			// Cap the upper bound so an absurd/malformed far-future NotOnOrAfter
			// cannot overflow the replay store's INT UNSIGNED expires_at column.
			return min( max( $floor, ( $expiry - $now ) + $clock_skew ), self::REPLAY_TTL_MAX );
		}

		return $floor;
	}

	/**
	 * Validate the InResponseTo attribute for replay protection.
	 *
	 * Checks that the response's InResponseTo value matches a stored
	 * request ID (set during AuthnRequest creation), then deletes the
	 * stored ID to prevent reuse.
	 *
	 * @since 1.0.0
	 *
	 * @param \DOMDocument $doc The SAML Response document.
	 *
	 * @throws \RuntimeException If the InResponseTo value is missing or unrecognised.
	 */
	private function validate_in_response_to( \DOMDocument $doc ): void {
		$root  = $doc->documentElement;
		$xpath = new \DOMXPath( $doc );
		$xpath->registerNamespace( 'saml', self::NS_SAML );

		// Always consume the Assertion ID against the replay store. The
		// Assertion is the credential; an attacker who could reuse the same
		// Assertion ID with different InResponseTo values would otherwise be
		// able to mint multiple sessions from a single intercepted response.
		$assertions = $xpath->query( '//saml:Assertion' );

		if ( $assertions->length > 0 ) {
			$assertion_node = $assertions->item( 0 );
			$assertion_id   = $assertion_node->getAttribute( 'ID' );

			if ( ! empty( $assertion_id ) ) {
				$clock_skew = $this->get_clock_skew();
				// Keep the dedupe row alive at least until the assertion's own
				// validity window closes (CWE-294); a fixed TTL shorter than
				// NotOnOrAfter would let a captured response be replayed once
				// the row is cleaned up.
				$ttl = $this->derive_replay_ttl( $xpath, $assertion_node, $clock_skew, time() );

				if ( ! Replay_Store::consume( 'assertion:' . $assertion_id, $ttl ) ) {
					throw new \RuntimeException(
						__( 'SAML Assertion has already been consumed (replay detected).', 'open-access-sso' )
					);
				}
			}
		}

		// IdP-initiated SSO has no InResponseTo to validate further.
		if ( ! $root->hasAttribute( 'InResponseTo' ) ) {
			return;
		}

		$in_response_to = $root->getAttribute( 'InResponseTo' );

		if ( empty( $in_response_to ) ) {
			return;
		}

		// Check the replay store (new atomic approach).
		$found_in_store = Replay_Store::exists( 'request:' . $in_response_to );

		if ( ! $found_in_store ) {
			// Fall back to transient check for backward compatibility during upgrade.
			$stored = get_transient( 'oasso_req_' . $in_response_to );

			if ( false === $stored ) {
				// DIAG (diag/inresponseto-tracking): record the rejected
				// InResponseTo so it can be compared byte-for-byte against
				// the request_id captured at authn_request_issued time.
				Debug_Logger::log(
					'in_response_to_unmatched',
					'AuthnResponse InResponseTo not found in replay store or transient backstop',
					array(
						'in_response_to'  => $in_response_to,
						'store_checked'   => ! $found_in_store,
						'transient_check' => false === $stored,
					)
				);
				throw new \RuntimeException(
					__( 'SAML Response InResponseTo does not match any pending authentication request (possible replay attack or expired request).', 'open-access-sso' )
				);
			}

			// Consume via transient (legacy path).
			delete_transient( 'oasso_req_' . $in_response_to );
		} else {
			// Consume the request entry so it cannot be reused.
			Replay_Store::delete( 'request:' . $in_response_to );
		}
	}

	/**
	 * Validate a root element signature (e.g., on a LogoutRequest).
	 *
	 * @since 1.0.0
	 *
	 * @param \DOMElement $root_element The root SAML element.
	 * @param array       $idp          The IdP configuration array.
	 *
	 * @return void
	 *
	 * @throws \RuntimeException If the root signature is missing or invalid.
	 */
	private function validate_root_signature( \DOMElement $root_element, array $idp ): void {
		$xpath = new \DOMXPath( $root_element->ownerDocument );
		$xpath->registerNamespace( 'ds', self::NS_DS );

		if ( 0 === $xpath->query( './ds:Signature', $root_element )->length ) {
			throw new \RuntimeException(
				__( 'LogoutRequest must include a signed root SAML element.', 'open-access-sso' )
			);
		}

		$this->verify_signature_on_element( $root_element, $this->get_idp_pem_certificate( $idp ) );
	}

	/**
	 * Validate a Redirect-binding SAML query signature.
	 *
	 * @since 1.0.0
	 *
	 * @param string $param_name     Query parameter name (`SAMLRequest` or `SAMLResponse`).
	 * @param string $saml_message   Raw SAML message parameter value.
	 * @param string $relay_state    Raw RelayState value.
	 * @param string $sig_alg        Raw SigAlg URI.
	 * @param string $signature_b64  Raw Signature parameter value.
	 * @param array  $idp            The IdP configuration array.
	 *
	 * @return void
	 *
	 * @throws \RuntimeException If the signature is missing, unsupported, or invalid.
	 */
	private function validate_redirect_binding_signature( string $param_name, string $saml_message, string $relay_state, string $sig_alg, string $signature_b64, array $idp ): void {
		if ( empty( $sig_alg ) || empty( $signature_b64 ) ) {
			throw new \RuntimeException(
				__( 'Redirect-binding SAML message is missing SigAlg or Signature.', 'open-access-sso' )
			);
		}

		$raw_sig = base64_decode( $signature_b64, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Required for SAML protocol.

		if ( false === $raw_sig ) {
			throw new \RuntimeException(
				__( 'Redirect-binding SAML signature is not valid base64.', 'open-access-sso' )
			);
		}

		// SAML spec requires signature verification over the exact query
		// string as sent. Using raw $_SERVER['QUERY_STRING'] preserves the
		// original URL-encoding (case of hex digits, etc.) to avoid
		// interoperability failures with some IdPs.
		$data = $this->extract_signed_query_string( $param_name, $saml_message, $sig_alg, $relay_state );

		if ( '' === $data ) {
			// No raw query string on this server: rebuild the signed text from
			// the values in hand. Safe by construction — it is $saml_message
			// itself, the message being processed, that gets verified.
			$parts = array(
				$param_name . '=' . rawurlencode( $saml_message ),
			);

			if ( '' !== $relay_state ) {
				$parts[] = 'RelayState=' . rawurlencode( $relay_state );
			}

			$parts[] = 'SigAlg=' . rawurlencode( $sig_alg );
			$data    = implode( '&', $parts );
		}

		$algo   = $this->map_redirect_signature_algorithm( $sig_alg );
		$pem    = $this->get_idp_pem_certificate( $idp );
		$result = openssl_verify( $data, $raw_sig, $pem, $algo );

		if ( 1 !== $result ) {
			throw new \RuntimeException(
				__( 'Redirect-binding SAML signature verification failed.', 'open-access-sso' )
			);
		}
	}

	/**
	 * The exact text a redirect-binding signature covers, taken from the raw
	 * query string, and tied to the message that is about to be processed.
	 *
	 * The signature covers `SAMLRequest=…[&RelayState=…]&SigAlg=…` with each
	 * value byte-for-byte as the sender encoded it, so the values are read from
	 * the raw query rather than re-encoded.
	 *
	 * Until 3.1.2 this returned everything before the first `&Signature=`,
	 * while the message that was processed came from `$_GET`, where PHP keeps
	 * the LAST parameter of a given name. A query holding a genuinely signed
	 * request first and a forged one last verified the first and acted on the
	 * second. Two things now prevent that, each sufficient alone:
	 *
	 *  - a signature parameter that occurs more than once is refused. Names are
	 *    compared as PHP itself files them (parse_str() on each pair), which
	 *    folds percent-encoded letters, a leading space, array brackets and a
	 *    name cut short by a NUL byte onto the same key;
	 *  - the signed message, algorithm and RelayState, decoded the way PHP
	 *    decodes them, must be the very values passed in for processing.
	 *
	 * @since 1.4.0
	 * @since 3.1.2 Reads each signed parameter individually, refuses repeats,
	 *              and binds the signed message to the processed one. The signed
	 *              parameters no longer have to open the query string.
	 *
	 * @param string $param_name   The SAML parameter name (SAMLRequest or SAMLResponse).
	 * @param string $saml_message The message about to be processed, as parsed by PHP.
	 * @param string $sig_alg      The SigAlg about to be used, as parsed by PHP.
	 * @param string $relay_state  The RelayState about to be used ('' for none).
	 *
	 * @throws \RuntimeException If a signature parameter repeats, or the signed
	 *                           message, algorithm or RelayState is not the one
	 *                           being processed.
	 *
	 * @return string The signed text, or '' when the server exposes no raw query string.
	 */
	private function extract_signed_query_string( string $param_name, string $saml_message, string $sig_alg, string $relay_state = '' ): string {
		// WordPress adds slashes to $_SERVER (wp_magic_quotes), so a bare quote
		// or backslash in the URL arrives with a backslash the sender never
		// signed; wp_unslash() gives back the bytes as sent.
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Raw query string needed for signature verification per SAML spec.
		$query_string = isset( $_SERVER['QUERY_STRING'] ) ? (string) wp_unslash( $_SERVER['QUERY_STRING'] ) : '';

		if ( '' === $query_string ) {
			return ''; // The caller rebuilds the signed text from $saml_message.
		}

		$wanted = array( $param_name, 'RelayState', 'SigAlg', 'Signature' );
		$raw    = array();

		foreach ( explode( '&', $query_string ) as $pair ) {
			// The name as PHP files it in $_GET. Asking PHP's own parser, one
			// pair at a time, instead of re-implementing its rules (decoding,
			// leading spaces, "[" array syntax, a NUL byte ending the name).
			$parsed = array();
			parse_str( $pair, $parsed );
			if ( empty( $parsed ) ) {
				continue; // An empty pair, e.g. a trailing "&".
			}
			$name = (string) array_key_first( $parsed );
			$eq   = strpos( $pair, '=' );

			if ( ! in_array( $name, $wanted, true ) ) {
				continue;
			}

			if ( isset( $raw[ $name ] ) ) {
				throw new \RuntimeException(
					__( 'Redirect-binding SAML message carries a signature parameter more than once.', 'open-access-sso' )
				);
			}

			$raw[ $name ] = false === $eq ? '' : substr( $pair, $eq + 1 );
		}

		// Same clean-up the endpoint applies to the message before passing it in.
		$strip = static function ( string $value ): string {
			return (string) preg_replace( '/[^A-Za-z0-9+\/=]/', '', $value );
		};

		if ( ! isset( $raw[ $param_name ], $raw['SigAlg'] )
			|| $strip( urldecode( $raw[ $param_name ] ) ) !== $strip( $saml_message )
			|| urldecode( $raw['SigAlg'] ) !== $sig_alg
			// Compared after the same clean-up the endpoint applies, so a signed
			// value that sanitising alters is not refused for it.
			|| sanitize_text_field( isset( $raw['RelayState'] ) ? urldecode( $raw['RelayState'] ) : '' ) !== sanitize_text_field( $relay_state ) ) {
			throw new \RuntimeException(
				__( 'The signed redirect-binding SAML message is not the message being processed.', 'open-access-sso' )
			);
		}

		$signed = $param_name . '=' . $raw[ $param_name ];

		if ( isset( $raw['RelayState'] ) ) {
			$signed .= '&RelayState=' . $raw['RelayState'];
		}

		return $signed . '&SigAlg=' . $raw['SigAlg'];
	}

	/**
	 * Map a SAML Redirect-binding SigAlg URI to an OpenSSL algorithm.
	 *
	 * @since 1.0.0
	 *
	 * @param string $sig_alg Signature algorithm URI.
	 *
	 * @return string|int
	 *
	 * @throws \RuntimeException If the algorithm is unsupported.
	 */
	private function map_redirect_signature_algorithm( string $sig_alg ) {
		switch ( $sig_alg ) {
			case 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256':
				return OPENSSL_ALGO_SHA256;
			case 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384':
				return OPENSSL_ALGO_SHA384;
			case 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512':
				return OPENSSL_ALGO_SHA512;
			case 'http://www.w3.org/2000/09/xmldsig#rsa-sha1':
				// SHA-1 is cryptographically weak — accept it only when the admin
				// has explicitly opted in, matching the POST/XML verification path.
				if ( ! oasso_get_setting( 'allow_sha1_fallback', false ) ) {
					break;
				}

				Debug_Logger::log(
					'sha1_signature_warning',
					'SHA-1 Redirect-binding signature accepted because allow_sha1_fallback is enabled. Upgrade the IdP to SHA-256.',
					array(
						'sig_alg' => $sig_alg,
					)
				);
				return OPENSSL_ALGO_SHA1;
		}

		throw new \RuntimeException(
			__( 'Unsupported or insecure Redirect-binding signature algorithm.', 'open-access-sso' )
		);
	}

	/**
	 * Build a PEM-formatted certificate string from the stored base64 IdP certificate.
	 *
	 * @since 1.0.0
	 *
	 * @param array $idp The IdP configuration array.
	 *
	 * @return string PEM certificate string.
	 *
	 * @throws \RuntimeException If the IdP certificate is missing.
	 * @throws \RuntimeException If certificate pinning validation fails.
	 */
	private function get_idp_pem_certificate( array $idp ): string {
		// Single choke point: this method backs LogoutResponse validation,
		// validate_root_signature() (LogoutRequest), and redirect-binding
		// query verification — without the pin check here, a forged logout
		// with a swapped certificate would pass while login stays protected.
		$this->assert_certificate_pin( $idp );

		if ( empty( $idp['certificate'] ) ) {
			throw new \RuntimeException(
				__( 'IdP certificate is not configured. Cannot verify SAML Response signature.', 'open-access-sso' )
			);
		}

		return "-----BEGIN CERTIFICATE-----\n"
			. chunk_split( $idp['certificate'], 64, "\n" )
			. "-----END CERTIFICATE-----\n";
	}

	/*
	|----------------------------------------------------------------------
	| Private: Encoding & Transport
	|----------------------------------------------------------------------
	*/

	/**
	 * Encode a SAML XML message for the specified binding.
	 *
	 * For redirect binding: deflate, base64 encode, URL encode, and
	 * build the full redirect URL with the SAMLRequest/SAMLResponse
	 * parameter and optional RelayState.
	 *
	 * For POST binding: base64 encode (without deflation) and build
	 * an auto-submit HTML form.
	 *
	 * @since 1.0.0
	 *
	 * @param string $xml         The SAML XML message.
	 * @param string $destination The IdP endpoint URL.
	 * @param string $binding     Binding type: 'redirect' or 'post'.
	 * @param string $relay_state Optional RelayState value.
	 * @param string $param_name  Query parameter name: 'SAMLRequest' or 'SAMLResponse'.
	 *
	 * @return array {
	 *     @type string $binding 'redirect' or 'post'.
	 *     @type string $url     Redirect URL (empty for POST binding).
	 *     @type string $form    HTML form (empty for redirect binding).
	 * }
	 */
	private function encode_saml_message( string $xml, string $destination, string $binding, string $relay_state, string $param_name ): array {
		$result = array(
			'binding' => $binding,
			'url'     => '',
			'form'    => '',
		);

		if ( 'post' === $binding ) {
			// POST binding: base64 encode only (no deflation).
			// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Required for SAML protocol.
			$encoded = base64_encode( $xml );

			$result['url']          = $destination;
			$result['saml_request'] = $encoded;
			$result['form']         = $this->build_post_form( $destination, $param_name, $encoded, $relay_state );
		} else {
			// Redirect binding: deflate, base64 encode, URL encode.
			$deflated = gzdeflate( $xml );

			if ( false === $deflated ) {
				throw new \RuntimeException(
					__( 'Failed to DEFLATE-compress the SAML message for redirect binding.', 'open-access-sso' )
				);
			}

			// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Required for SAML protocol.
			$encoded = base64_encode( $deflated );

			// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.urlencode_urlencode -- Required for SAML redirect binding.
			$url_encoded = urlencode( $encoded );

			$url  = $destination;
			$url .= ( false === strpos( $destination, '?' ) ) ? '?' : '&';
			$url .= $param_name . '=' . $url_encoded;

			if ( ! empty( $relay_state ) ) {
				// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.urlencode_urlencode -- Required for SAML redirect binding.
				$url .= '&RelayState=' . urlencode( $relay_state );
			}

			$result['url'] = $url;
		}

		return $result;
	}

	/**
	 * Build an auto-submit HTML form for POST binding.
	 *
	 * The form includes a noscript fallback submit button for users
	 * with JavaScript disabled.
	 *
	 * @since 1.0.0
	 *
	 * @param string $destination The IdP endpoint URL (form action).
	 * @param string $param_name  The form field name ('SAMLRequest' or 'SAMLResponse').
	 * @param string $encoded     The base64-encoded SAML message.
	 * @param string $relay_state Optional RelayState value.
	 *
	 * @return string Complete HTML page with auto-submit form.
	 */
	private function build_post_form( string $destination, string $param_name, string $encoded, string $relay_state ): string {
		$html  = '<!DOCTYPE html>';
		$html .= '<html><head><meta charset="UTF-8"></head><body>';
		$html .= '<form id="oasso-saml-post-form" method="post" action="' . esc_url( $destination ) . '">';
		$html .= '<input type="hidden" name="' . esc_attr( $param_name ) . '" value="' . esc_attr( $encoded ) . '">';

		if ( ! empty( $relay_state ) ) {
			$html .= '<input type="hidden" name="RelayState" value="' . esc_attr( $relay_state ) . '">';
		}

		$html .= '<noscript><p>' . esc_html__( 'Redirecting to your Identity Provider. If you are not redirected, click the button below.', 'open-access-sso' ) . '</p>';
		$html .= '<input type="submit" value="' . esc_attr__( 'Continue', 'open-access-sso' ) . '"></noscript>';
		$html .= '</form>';
		// Auto-submit the form. wp_get_inline_script_tag() is the WordPress-sanctioned
		// way to emit an inline script (CSP-nonce aware) on a self-contained page that
		// is generated outside the normal wp_head()/wp_footer() enqueue pipeline.
		$html .= wp_get_inline_script_tag( 'document.getElementById( "oasso-saml-post-form" ).submit();' );
		$html .= '</body></html>';

		return $html;
	}

	/*
	|----------------------------------------------------------------------
	| Private: Request Signing
	|----------------------------------------------------------------------
	*/

	/**
	 * Sign a SAML XML message with an enveloped XML signature (for POST binding).
	 *
	 * Uses RSA-SHA256 with exclusive canonicalization. The signature is inserted
	 * as a child of the root element, after the Issuer element.
	 *
	 * @since 1.0.0
	 *
	 * @param string $xml            The SAML XML message to sign.
	 * @param string $sp_private_key The SP's private key (PEM format).
	 * @param string $sp_certificate The SP's X.509 certificate (PEM format).
	 *
	 * @return string The signed SAML XML message.
	 */
	private function sign_xml_message( string $xml, string $sp_private_key, string $sp_certificate ): string {
		$doc = new \DOMDocument();
		$doc->loadXML( $xml, LIBXML_NONET );

		$dsig = new XMLSecurityDSig();
		$dsig->setCanonicalMethod( XMLSecurityDSig::EXC_C14N );
		// 'overwrite' => false is REQUIRED. xmlseclibs' addReference() defaults to
		// overwrite_id=true, which silently replaces the existing ID attribute on
		// the signed element with a fresh `pfx<GUID>` value. That meant we stored
		// one ID for replay tracking at create_authn_request() but transmitted a
		// different ID on the wire — every SAML Response then failed InResponseTo
		// validation. Same bug applied to LogoutRequest and LogoutResponse signing.
		$dsig->addReference(
			$doc->documentElement,
			XMLSecurityDSig::SHA256,
			array( 'http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N ),
			array( 'id_name' => 'ID', 'overwrite' => false )
		);

		$key = new XMLSecurityKey( XMLSecurityKey::RSA_SHA256, array( 'type' => 'private' ) );
		$key->loadKey( $sp_private_key );

		$dsig->sign( $key );

		// Add the SP certificate to KeyInfo.
		$dsig->add509Cert( $sp_certificate );

		// Insert signature after the Issuer element (SAML spec requires Signature
		// immediately after Issuer). Fall back to first child if Issuer is absent.
		//
		// Use xmlseclibs' insertSignature() — it calls importNode() internally,
		// because $dsig->sigNode lives in xmlseclibs' own DOMDocument and PHP's
		// DOM refuses cross-document insertBefore() with "Wrong Document Error".
		$issuer = $doc->getElementsByTagNameNS( self::NS_SAML, 'Issuer' )->item( 0 );

		if ( null !== $issuer ) {
			$dsig->insertSignature( $doc->documentElement, $issuer->nextSibling );
		} else {
			$dsig->insertSignature( $doc->documentElement, $doc->documentElement->firstChild );
		}

		return $doc->saveXML();
	}

	/**
	 * Encode a SAML message with query string signing support (for redirect binding).
	 *
	 * For POST binding, the XML is assumed to already contain an enveloped signature
	 * and is simply base64-encoded. For redirect binding, the query string is signed
	 * per the SAML HTTP-Redirect binding specification using RSA-SHA256.
	 *
	 * @since 1.0.0
	 *
	 * @param string $xml            The SAML XML message (already signed for POST binding).
	 * @param string $destination    The IdP endpoint URL.
	 * @param string $binding        Binding type: 'redirect' or 'post'.
	 * @param string $relay_state    Optional RelayState value.
	 * @param string $param_name     Query parameter name: 'SAMLRequest' or 'SAMLResponse'.
	 * @param string $sp_private_key The SP's private key (PEM format).
	 *
	 * @return array {
	 *     @type string $binding 'redirect' or 'post'.
	 *     @type string $url     Redirect URL (empty for POST binding).
	 *     @type string $form    HTML form (empty for redirect binding).
	 * }
	 */
	private function encode_saml_message_signed( string $xml, string $destination, string $binding, string $relay_state, string $param_name, string $sp_private_key ): array {
		if ( 'post' === $binding ) {
			// POST binding: XML already contains the enveloped signature.
			return $this->encode_saml_message( $xml, $destination, $binding, $relay_state, $param_name );
		}

		// Redirect binding: sign the query string per SAML spec.
		$result = array(
			'binding' => 'redirect',
			'url'     => '',
			'form'    => '',
		);

		$deflated = gzdeflate( $xml );

		if ( false === $deflated ) {
			throw new \RuntimeException(
				__( 'Failed to DEFLATE-compress the SAML message for signed redirect binding.', 'open-access-sso' )
			);
		}

		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Required for SAML protocol.
		$encoded = base64_encode( $deflated );

		$sig_alg = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';

		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.urlencode_urlencode -- Required for SAML redirect binding.
		$query_string = $param_name . '=' . urlencode( $encoded );

		if ( ! empty( $relay_state ) ) {
			// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.urlencode_urlencode -- Required for SAML redirect binding.
			$query_string .= '&RelayState=' . urlencode( $relay_state );
		}

		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.urlencode_urlencode -- Required for SAML redirect binding.
		$query_string .= '&SigAlg=' . urlencode( $sig_alg );

		// Sign the query string with the SP private key.
		$key = new XMLSecurityKey( XMLSecurityKey::RSA_SHA256, array( 'type' => 'private' ) );
		$key->loadKey( $sp_private_key );
		$signature = $key->signData( $query_string );

		$url  = $destination;
		$url .= ( false === strpos( $destination, '?' ) ) ? '?' : '&';

		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode,WordPress.PHP.DiscouragedPHPFunctions.urlencode_urlencode -- Required for SAML protocol.
		$url .= $query_string . '&Signature=' . urlencode( base64_encode( $signature ) );

		$result['url'] = $url;

		return $result;
	}

	/*
	|----------------------------------------------------------------------
	| Private: Configuration & Utility Helpers
	|----------------------------------------------------------------------
	*/

	/**
	 * Load and validate an IdP configuration by slug.
	 *
	 * @since 1.0.0
	 *
	 * @param string $slug The IdP slug.
	 *
	 * @return array The IdP configuration array.
	 *
	 * @throws \RuntimeException If the IdP is not found or is disabled.
	 */
	private function load_idp_config( string $slug ): array {
		$config = $this->idp_config->get( $slug );

		if ( null === $config ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: %s: IdP slug */
					__( 'Identity Provider "%s" not found.', 'open-access-sso' ),
					esc_html( $slug )
				)
			);
		}

		if ( empty( $config['enabled'] ) ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: %s: IdP slug */
					__( 'Identity Provider "%s" is disabled.', 'open-access-sso' ),
					esc_html( $slug )
				)
			);
		}

		return $config;
	}

	/**
	 * Get the SP Entity ID.
	 *
	 * Uses the configured setting or falls back to the site URL.
	 *
	 * @since 1.0.0
	 *
	 * @return string The SP Entity ID.
	 */
	private function get_sp_entity_id(): string {
		return oasso_get_setting( 'sp_entity_id', site_url( '/' ) );
	}

	/**
	 * Get the Assertion Consumer Service (ACS) URL.
	 *
	 * @since 1.0.0
	 *
	 * @return string The ACS endpoint URL.
	 */
	private function get_acs_url(): string {
		return home_url( '?oasso_acs=1' );
	}

	/**
	 * Get the Single Logout (SLO) URL.
	 *
	 * @since 1.0.0
	 *
	 * @return string The SLO endpoint URL.
	 */
	private function get_slo_url(): string {
		return home_url( '?oasso_slo=1' );
	}

	/**
	 * Get the configured clock skew tolerance in seconds.
	 *
	 * @since 1.0.0
	 *
	 * @return int Clock skew tolerance in seconds.
	 */
	private function get_clock_skew(): int {
		return oasso_get_clock_skew();
	}

	/**
	 * Generate a unique SAML request/response ID.
	 *
	 * Prefixed with an underscore to comply with the XML ID specification
	 * (IDs must not start with a digit). Uses WordPress's secure random
	 * password generator.
	 *
	 * @since 1.0.0
	 *
	 * @return string A unique ID string (e.g., '_a3f9b2c8e1d4...').
	 */
	private function generate_request_id(): string {
		return '_' . wp_generate_password( 42, false );
	}

	/**
	 * Generate a SAML-formatted UTC timestamp.
	 *
	 * @since 1.0.0
	 *
	 * @return string ISO 8601 timestamp in UTC (e.g., '2024-01-15T10:30:00Z').
	 */
	private function generate_timestamp(): string {
		return gmdate( 'Y-m-d\TH:i:s\Z' );
	}

	/**
	 * Parse a SAML timestamp string into a Unix timestamp.
	 *
	 * Accepts the ISO 8601 format used in SAML: `YYYY-MM-DDTHH:MM:SSZ`.
	 *
	 * @since 1.0.0
	 *
	 * @param string $time The SAML timestamp string.
	 *
	 * @return int Unix timestamp.
	 *
	 * @throws \RuntimeException If the timestamp format is invalid.
	 */
	private function parse_saml_timestamp( string $time ): int {
		$matches = array();
		$regex   = '/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?Z$/D';

		if ( ! preg_match( $regex, $time, $matches ) ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: %s: invalid timestamp string */
					__( 'Invalid SAML timestamp format: %s', 'open-access-sso' ),
					esc_html( $time )
				)
			);
		}

		$year   = (int) $matches[1];
		$month  = (int) $matches[2];
		$day    = (int) $matches[3];
		$hour   = (int) $matches[4];
		$minute = (int) $matches[5];
		$second = (int) $matches[6];

		return gmmktime( $hour, $minute, $second, $month, $day, $year );
	}
}

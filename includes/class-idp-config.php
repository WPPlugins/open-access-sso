<?php
/**
 * IdP Configuration Model.
 *
 * Manages Identity Provider configurations stored in `wp_options`.
 * Each IdP is stored as a separate option (`oasso_idp_{slug}`) with an
 * ordered index in `oasso_idp_list`. This class provides CRUD operations,
 * metadata import (XML and URL), and convenience query methods.
 *
 * @package OpenAccessSSO
 * @since   1.0.0
 */

namespace OpenAccessSSO; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedNamespaceFound -- OpenAccessSSO is the plugin's unique namespace (a valid prefix per the WP plugin guidelines).

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class IdP_Config
 *
 * CRUD and metadata import for Identity Provider configurations.
 *
 * @since 1.0.0
 */
class IdP_Config {

	/**
	 * Default configuration keys and their initial values.
	 *
	 * @since 1.0.0
	 * @since 3.0.0 Added `protocol`; visibility widened to public so views
	 *              and tests can read the schema from one place.
	 * @var array
	 */
	public const DEFAULTS = array(
		'protocol'         => 'saml',
		'name'             => '',
		'entity_id'        => '',
		'metadata_url'     => '',
		'sso_url'          => '',
		'slo_url'          => '',
		'certificate'      => '',
		'cert_fingerprint' => '',
		'cert_pinned'      => false,
		'pinned_fingerprint' => '',
		'sso_binding'      => 'redirect',
		'slo_binding'      => 'redirect',
		'nameid_format'    => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
		'enabled'          => true,
		'button_text'     => '',
		'button_bg_color' => '',
		'button_icon_url' => '',
		'cert_rotation_strategy' => 'manual',
		'cert_rotation_cron'     => 'disabled',
		'cert_grace_days'        => 7,
		'pending_certificates'   => array(),
		'last_cert_check'        => '',
	);

	/**
	 * OIDC-specific configuration, nested under the `oidc` key.
	 *
	 * Nested rather than flattened so no OIDC key can ever shadow a SAML
	 * one, and so sanitisation branches exactly once.
	 *
	 * @since 3.0.0
	 * @var array
	 */
	public const OIDC_DEFAULTS = array(
		'issuer'                       => '',
		'discovery_url'                => '',
		'client_id'                    => '',
		'client_secret'                => '',
		'client_auth'                  => 'client_secret_basic',
		'scopes'                       => 'openid profile email',
		'authorization_endpoint'       => '',
		'token_endpoint'               => '',
		'userinfo_endpoint'            => '',
		'jwks_uri'                     => '',
		'end_session_endpoint'         => '',
		'jwks_cache'                   => array(),
		'jwks_cache_ttl'               => 43200,
		'jwks_last_refresh'            => 0,
		'discovery_fetched_at'         => 0,
		'id_token_signed_response_alg' => '',
		'fetch_userinfo'               => true,
		'claim_source_priority'        => 'userinfo',
		'nameid_claim'                 => 'sub',
		'pkce_method'                  => 'S256',
	);

	/**
	 * Protocols this plugin can drive.
	 *
	 * @since 3.0.0
	 * @var string[]
	 */
	public const VALID_PROTOCOLS = array( 'saml', 'oidc' );

	/**
	 * OIDC client authentication methods.
	 *
	 * @since 3.0.0
	 * @var string[]
	 */
	public const VALID_CLIENT_AUTH = array( 'client_secret_basic', 'client_secret_post', 'none' );

	/**
	 * Valid binding types.
	 *
	 * @since 1.0.0
	 * @var string[]
	 */
	private const VALID_BINDINGS = array( 'redirect', 'post' );

	/**
	 * Keys inside the `oidc` block that are encrypted at rest.
	 *
	 * Only genuine secrets. client_id is not one — it travels in the
	 * authorization URL in plain sight, and encrypting it would obscure
	 * diagnostics for no gain. Same reasoning that keeps the IdP's public
	 * certificate out of ENCRYPTED_SETTING_KEYS.
	 *
	 * @since 3.0.0
	 * @var string[]
	 */
	public const SECRET_OIDC_KEYS = array( 'client_secret' );

	/**
	 * Retrieve the configuration for a single IdP.
	 *
	 * @since 1.0.0
	 *
	 * @param string $slug The IdP slug.
	 *
	 * @return array|null The IdP configuration array, or null if not found.
	 */
	public function get( string $slug ): ?array {
		$config = get_option( 'oasso_idp_' . $slug );

		if ( ! is_array( $config ) ) {
			return null;
		}

		// A config saved before 2.8.0 has no `protocol` key. Reading it as
		// SAML here IS the migration — there is no upgrade routine, and an
		// upgrade routine that never runs cannot fail.
		if ( ! isset( $config['protocol'] ) || ! in_array( $config['protocol'], self::VALID_PROTOCOLS, true ) ) {
			$config['protocol'] = 'saml';
		}

		// Since 2.8.0: the stored option may hold an encrypted client_secret.
		// Every reader — including oasso_get_idp_config() and
		// Protocol_Registry::for_idp() via that helper — goes through this
		// accessor, so this is the one place plaintext needs to reappear.
		$config = self::decrypt_secrets( $config, $slug );

		return $config;
	}

	/**
	 * Save an IdP configuration.
	 *
	 * Validates and sanitises the data, stores it in `wp_options`, and
	 * adds the slug to the IdP list if it is not already present.
	 *
	 * @since 1.0.0
	 * @since 3.0.0 Locks `protocol` to its stored value for an existing IdP,
	 *              regardless of what `$data` carries — the single choke
	 *              point every caller (form save, import, and any future
	 *              one) funnels through.
	 *
	 * @since 3.1.1 Added `$replace`. A config import is a replace, not an
	 *              edit: with `$replace` true the merge base is DEFAULTS, so a
	 *              key absent from the payload resets instead of inheriting the
	 *              value it is supposed to be replacing. The protocol lock
	 *              applies either way.
	 *
	 * @param string $slug The IdP slug.
	 * @param array  $data Configuration data (see DEFAULTS for valid keys).
	 * @param bool   $replace Merge over DEFAULTS instead of the stored config.
	 *
	 * @return bool True on success, false on failure.
	 */
	public function save( string $slug, array $data, bool $replace = false ): bool {
		$slug = sanitize_key( $slug );

		if ( empty( $slug ) ) {
			return false;
		}

		// Merge with existing config (if updating) or defaults (if new).
		$existing = $this->get( $slug );

		// Protocol is immutable once an IdP exists. Admin::handle_save_idp()
		// already enforced this for its own form submission by reading
		// protocol from storage rather than $_POST — but that guard lived in
		// one caller, and Admin::apply_import_payload() passed an imported
		// config's protocol straight through, letting an import flip an
		// existing SAML IdP to OIDC (or back). That strands fields the other
		// protocol never populates (sso_url/certificate vs.
		// client_id/endpoints) and lets a user previously linked by
		// (name_id, idp_slug) become matchable under the other protocol's
		// identity claim — the half-migrated state this plugin's design
		// deliberately disallows. Locking it here, in the one place every
		// caller's save() call funnels through, closes it for every caller
		// at once rather than requiring each one to remember its own guard.
		if ( is_array( $existing ) ) {
			$data['protocol'] = $existing['protocol'];
		}

		$base   = ( is_array( $existing ) && ! $replace ) ? $existing : self::DEFAULTS;
		$config = $this->sanitize_config( wp_parse_args( $data, $base ) );

		// Encrypt secrets at the single choke point rather than through
		// per-slug option filters: save() is what ADDS a new slug to the
		// list, so a filter registered from that list at boot would not yet
		// exist for a brand-new IdP — and the very first save would write
		// the secret in plaintext.
		$config = self::encrypt_secrets( $config );

		$saved = update_option( 'oasso_idp_' . $slug, $config );

		// Ensure the slug is in the master list.
		$list = oasso_get_idp_list();

		if ( ! in_array( $slug, $list, true ) ) {
			$list[] = $slug;
			oasso_update_option( 'idp_list', $list );
		}

		return $saved || true; // update_option returns false when value unchanged.
	}

	/**
	 * Delete an IdP configuration.
	 *
	 * Removes both the IdP option and its entry from the master list.
	 *
	 * @since 1.0.0
	 *
	 * @param string $slug The IdP slug.
	 *
	 * @return bool True on success, false on failure.
	 */
	public function delete( string $slug ): bool {
		$slug = sanitize_key( $slug );

		if ( empty( $slug ) ) {
			return false;
		}

		$deleted = delete_option( 'oasso_idp_' . $slug );

		// Remove from the master list.
		$list = oasso_get_idp_list();
		$list = array_values(
			array_filter(
				$list,
				function ( $item ) use ( $slug ) {
					return $item !== $slug;
				}
			)
		);

		oasso_update_option( 'idp_list', $list );

		// Clean up related options.
		delete_option( 'oasso_redirect_rules_' . $slug );
		delete_option( 'oasso_redirect_default_' . $slug );

		return $deleted;
	}

	/**
	 * Retrieve all configured IdPs.
	 *
	 * @since 1.0.0
	 *
	 * @return array Associative array of [ slug => config_array ].
	 */
	public function list_all(): array {
		$list   = oasso_get_idp_list();
		$result = array();

		foreach ( $list as $slug ) {
			$config = $this->get( $slug );

			if ( null !== $config ) {
				$result[ $slug ] = $config;
			}
		}

		return $result;
	}

	/**
	 * Retrieve only enabled IdPs.
	 *
	 * @since 1.0.0
	 *
	 * @return array Associative array of [ slug => config_array ] for enabled IdPs.
	 */
	public function get_enabled(): array {
		$all     = $this->list_all();
		$enabled = array();

		foreach ( $all as $slug => $config ) {
			if ( ! empty( $config['enabled'] ) ) {
				$enabled[ $slug ] = $config;
			}
		}

		return $enabled;
	}

	/**
	 * Import IdP configuration from a SAML metadata XML string.
	 *
	 * Parses the XML to extract entity_id, sso_url, slo_url, and
	 * certificate. Returns a configuration array but does NOT save it.
	 *
	 * @since 1.0.0
	 *
	 * @param string $xml  The SAML metadata XML string.
	 * @param string $slug Optional. A preferred slug; auto-generated from entity_id if empty.
	 *
	 * @return array Parsed IdP configuration array.
	 *
	 * @throws \RuntimeException If the XML is invalid or missing required elements.
	 */
	public function import_metadata_xml( string $xml, string $slug = '' ): array { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- $slug reserved for future use in API.
		// Parse via the shared hardened helper, which rejects DOCTYPE/DTD
		// declarations (internal-entity-expansion DoS) in addition to libxml's
		// external-entity defenses. See oasso_parse_xml_safely() in includes/helpers.php.
		try {
			$doc = oasso_parse_xml_safely( $xml );
		} catch ( \RuntimeException $e ) {
			throw new \RuntimeException(
				esc_html__( 'Invalid XML in SAML metadata.', 'open-access-sso' )
			);
		}

		$xpath = new \DOMXPath( $doc );
		$xpath->registerNamespace( 'md', 'urn:oasis:names:tc:SAML:2.0:metadata' );
		$xpath->registerNamespace( 'ds', 'http://www.w3.org/2000/09/xmldsig#' );

		// Try EntityDescriptor directly or inside EntitiesDescriptor.
		$entity_nodes = $xpath->query( '//md:EntityDescriptor' );

		if ( 0 === $entity_nodes->length ) {
			throw new \RuntimeException(
				esc_html__( 'No EntityDescriptor found in SAML metadata.', 'open-access-sso' )
			);
		}

		$entity_node = $entity_nodes->item( 0 );
		$entity_id   = $entity_node->getAttribute( 'entityID' );

		// IDPSSODescriptor.
		$idp_descriptor = $xpath->query( 'md:IDPSSODescriptor', $entity_node );

		if ( 0 === $idp_descriptor->length ) {
			throw new \RuntimeException(
				esc_html__( 'No IDPSSODescriptor found in SAML metadata.', 'open-access-sso' )
			);
		}

		$idp_node = $idp_descriptor->item( 0 );

		// SSO URL (prefer redirect binding, fall back to POST).
		$sso_url     = '';
		$sso_binding = 'redirect';
		$sso_nodes   = $xpath->query( 'md:SingleSignOnService', $idp_node );

		foreach ( $this->iterate_dom_nodes( $sso_nodes ) as $node ) {
			$binding_uri = $node->getAttribute( 'Binding' );

			if ( false !== strpos( $binding_uri, 'HTTP-Redirect' ) ) {
				$sso_url     = $node->getAttribute( 'Location' );
				$sso_binding = 'redirect';
				break;
			}

			if ( false !== strpos( $binding_uri, 'HTTP-POST' ) && empty( $sso_url ) ) {
				$sso_url     = $node->getAttribute( 'Location' );
				$sso_binding = 'post';
			}
		}

		// SLO URL (prefer redirect binding, fall back to POST).
		$slo_url     = '';
		$slo_binding = 'redirect';
		$slo_nodes   = $xpath->query( 'md:SingleLogoutService', $idp_node );

		foreach ( $this->iterate_dom_nodes( $slo_nodes ) as $node ) {
			$binding_uri = $node->getAttribute( 'Binding' );

			if ( false !== strpos( $binding_uri, 'HTTP-Redirect' ) ) {
				$slo_url     = $node->getAttribute( 'Location' );
				$slo_binding = 'redirect';
				break;
			}

			if ( false !== strpos( $binding_uri, 'HTTP-POST' ) && empty( $slo_url ) ) {
				$slo_url     = $node->getAttribute( 'Location' );
				$slo_binding = 'post';
			}
		}

		// Certificate — use signing key if specified, otherwise first available.
		$certificate = '';
		$key_nodes   = $xpath->query( 'md:KeyDescriptor', $idp_node );

		foreach ( $this->iterate_dom_nodes( $key_nodes ) as $key_node ) {
			$use = $key_node->getAttribute( 'use' );

			// Skip encryption-only keys.
			if ( 'encryption' === $use ) {
				continue;
			}

			$cert_nodes = $xpath->query( 'ds:KeyInfo/ds:X509Data/ds:X509Certificate', $key_node );

			if ( $cert_nodes->length > 0 ) {
				$raw_cert = $cert_nodes->item( 0 )->textContent;
				$raw_cert = preg_replace( '/\s+/', '', $raw_cert );

				$certificate = $raw_cert;
				break;
			}
		}

		// Build the config array.
		$config = array(
			'name'          => '',
			'entity_id'     => $entity_id,
			'sso_url'       => $sso_url,
			'slo_url'       => $slo_url,
			'certificate'   => $certificate,
			'sso_binding'   => $sso_binding,
			'slo_binding'   => $slo_binding,
			'nameid_format' => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
			'enabled'       => true,
		);

		// Auto-generate a name from entity_id if none given.
		$parsed_url = wp_parse_url( $entity_id );

		if ( ! empty( $parsed_url['host'] ) ) {
			$config['name'] = $parsed_url['host'];
		} else {
			$config['name'] = $entity_id;
		}

		return $config;
	}

	/**
	 * Import IdP configuration from a SAML metadata URL.
	 *
	 * Fetches the metadata via `wp_remote_get()` and delegates to
	 * `import_metadata_xml()`.
	 *
	 * @since 1.0.0
	 *
	 * @param string $url  The metadata URL.
	 * @param string $slug Optional. A preferred slug; auto-generated if empty.
	 *
	 * @return array Parsed IdP configuration array.
	 *
	 * @throws \RuntimeException If the URL cannot be fetched or returns an error.
	 */
	public function import_metadata_url( string $url, string $slug = '' ): array {
		// Only allow http/https to prevent SSRF via exotic schemes (gopher, ftp, etc.).
		$scheme = wp_parse_url( $url, PHP_URL_SCHEME );
		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
			throw new \RuntimeException(
				esc_html__( 'Metadata URL must use http:// or https://.', 'open-access-sso' )
			);
		}

		$response = wp_remote_get(
			$url,
			array(
				'timeout' => 15,
				'headers' => array(
					'Accept' => 'application/xml, text/xml',
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: %s: error message from wp_remote_get */
					esc_html__( 'Failed to fetch metadata: %s', 'open-access-sso' ),
					esc_html( $response->get_error_message() )
				)
			);
		}

		$status_code = wp_remote_retrieve_response_code( $response );

		if ( 200 !== $status_code ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: %d: HTTP status code */
					esc_html__( 'Metadata URL returned HTTP %d.', 'open-access-sso' ),
					(int) $status_code
				)
			);
		}

		$body = wp_remote_retrieve_body( $response );

		if ( empty( $body ) ) {
			throw new \RuntimeException(
				esc_html__( 'Metadata URL returned an empty response.', 'open-access-sso' )
			);
		}

		$config                 = $this->import_metadata_xml( $body, $slug );
		$config['metadata_url'] = $url;

		return $config;
	}

	/**
	 * Generate a unique, URL-safe slug from a human-readable name.
	 *
	 * If the resulting slug already exists in the IdP list, a numeric
	 * suffix is appended (e.g. `my-idp-2`).
	 *
	 * @since 1.0.0
	 *
	 * @param string $name The human-readable IdP name.
	 *
	 * @return string A unique IdP slug.
	 */
	public function generate_slug( string $name ): string {
		$slug = oasso_sanitize_slug( $name );

		if ( empty( $slug ) ) {
			$slug = 'idp';
		}

		$list      = oasso_get_idp_list();
		$base_slug = $slug;
		$counter   = 1;

		while ( in_array( $slug, $list, true ) ) {
			++$counter;
			$slug = $base_slug . '-' . $counter;
		}

		return $slug;
	}

	/*
	|----------------------------------------------------------------------
	| Private Helpers
	|----------------------------------------------------------------------
	*/

	/**
	 * Sanitize and normalize an IdP configuration array.
	 *
	 * @since 1.0.0
	 *
	 * @param array $config Raw configuration data.
	 *
	 * @return array Sanitized configuration.
	 */
	private function sanitize_config( array $config ): array {
		$sanitized = array();

		$protocol              = (string) ( $config['protocol'] ?? 'saml' );
		$sanitized['protocol'] = in_array( $protocol, self::VALID_PROTOCOLS, true ) ? $protocol : 'saml';

		$sanitized['name']         = sanitize_text_field( $config['name'] ?? '' );
		$sanitized['entity_id']    = sanitize_text_field( $config['entity_id'] ?? '' );
		$sanitized['metadata_url'] = esc_url_raw( $config['metadata_url'] ?? '' );
		$sanitized['sso_url']      = esc_url_raw( $config['sso_url'] ?? '' );
		$sanitized['slo_url']     = esc_url_raw( $config['slo_url'] ?? '' );
		$sanitized['certificate'] = $this->sanitize_certificate( $config['certificate'] ?? '' );

		// Auto-compute SHA-256 fingerprint from the certificate.
		$sanitized['cert_fingerprint'] = self::compute_cert_fingerprint( $sanitized['certificate'] );
		$sanitized['cert_pinned']      = (bool) ( $config['cert_pinned'] ?? false );

		// Certificate-pin anchor (CWE-295 fix): an INDEPENDENT fingerprint the
		// admin explicitly trusted. Unlike cert_fingerprint above it is never
		// derived from the stored certificate when already set — that derivation
		// was the bug that let auto-rotation silently move the pin. Empty +
		// pinned means the anchor predates this field (or an explicit admin
		// action just cleared it to re-anchor): seed it from the certificate
		// being saved. Unattended rotation never saves a new certificate for a
		// pinned IdP (Cert_Checker refuses), so seeding only ever anchors a
		// cert an admin supplied.
		$pinned_fp = strtoupper( sanitize_text_field( (string) ( $config['pinned_fingerprint'] ?? '' ) ) );
		// Exactly 32 colon-separated octets (SHA-256 length) — a shorter hex
		// string (e.g. a SHA-1 fingerprint) would still "look" colon-hex but
		// can never be a value compute_cert_fingerprint() produces, so reject
		// and re-seed rather than anchor to a malformed/foreign value.
		if ( ! preg_match( '/^[0-9A-F]{2}(:[0-9A-F]{2}){31}$/', $pinned_fp ) ) {
			$pinned_fp = '';
		}
		if ( ! $sanitized['cert_pinned'] ) {
			// The anchor only has meaning while pinned. Never let a stale anchor
			// linger on an unpinned IdP, so "non-empty anchor implies pinned"
			// holds for EVERY save path — not just the form handler that clears
			// it. (The guard already ignores the anchor when unpinned, so this
			// is defense in depth against a future reader that forgets to.)
			$pinned_fp = '';
		} elseif ( '' === $pinned_fp ) {
			$pinned_fp = self::compute_cert_fingerprint( $sanitized['certificate'] );
		}
		$sanitized['pinned_fingerprint'] = $pinned_fp;

		$sanitized['sso_binding'] = in_array( $config['sso_binding'] ?? '', self::VALID_BINDINGS, true )
			? $config['sso_binding']
			: 'redirect';

		$sanitized['slo_binding'] = in_array( $config['slo_binding'] ?? '', self::VALID_BINDINGS, true )
			? $config['slo_binding']
			: 'redirect';

		$sanitized['nameid_format'] = sanitize_text_field( $config['nameid_format'] ?? '' );
		$sanitized['enabled']       = (bool) ( $config['enabled'] ?? true );

		$sanitized['button_text']     = sanitize_text_field( $config['button_text'] ?? '' );

		// Validate hex color: must match #RRGGBB format.
		$bg_color = sanitize_text_field( $config['button_bg_color'] ?? '' );
		$sanitized['button_bg_color'] = preg_match( '/^#[0-9a-fA-F]{6}$/', $bg_color ) ? $bg_color : '';

		$sanitized['button_icon_url'] = esc_url_raw( $config['button_icon_url'] ?? '' );

		// Cert rotation fields.
		$valid_strategies = array( 'manual', 'auto_trust', 'grace_period', 'require_approval' );
		$strategy         = $config['cert_rotation_strategy'] ?? 'manual';
		$sanitized['cert_rotation_strategy'] = in_array( $strategy, $valid_strategies, true ) ? $strategy : 'manual';

		$valid_cron_schedules = array( 'disabled', 'daily', 'weekly' );
		$cron_schedule        = $config['cert_rotation_cron'] ?? 'disabled';
		$sanitized['cert_rotation_cron'] = in_array( $cron_schedule, $valid_cron_schedules, true ) ? $cron_schedule : 'disabled';

		$grace_days                    = absint( $config['cert_grace_days'] ?? 7 );
		$sanitized['cert_grace_days']  = max( 1, min( 90, $grace_days ) );

		// Validate pending certificates array structure.
		$pending   = $config['pending_certificates'] ?? array();
		$sanitized['pending_certificates'] = array();
		if ( is_array( $pending ) ) {
			foreach ( $pending as $entry ) {
				if ( is_array( $entry )
					&& isset( $entry['cert'], $entry['fingerprint'], $entry['detected_at'] )
					&& is_string( $entry['cert'] )
					&& is_string( $entry['fingerprint'] )
					&& is_string( $entry['detected_at'] )
					&& false !== base64_decode( $entry['cert'], true ) // Validate base64 encoding.
				) {
					$sanitized['pending_certificates'][] = array(
						'cert'        => $entry['cert'],
						'fingerprint' => sanitize_text_field( $entry['fingerprint'] ),
						'detected_at' => sanitize_text_field( $entry['detected_at'] ),
						'expires_at'  => isset( $entry['expires_at'] ) ? sanitize_text_field( $entry['expires_at'] ) : null,
					);
				}
			}
		}

		$last_check                    = sanitize_text_field( $config['last_cert_check'] ?? '' );
		$sanitized['last_cert_check']  = preg_match( '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/', $last_check ) ? $last_check : '';

		// Only an OIDC IdP carries an OIDC block; a SAML IdP must not grow
		// an empty one, or exports and diffs become noise.
		if ( 'oidc' === $sanitized['protocol'] ) {
			$sanitized['oidc'] = $this->sanitize_oidc_config( (array) ( $config['oidc'] ?? array() ) );
		}

		return $sanitized;
	}

	/**
	 * Sanitise the nested OIDC configuration.
	 *
	 * @since 3.0.0
	 *
	 * @param array $oidc Raw OIDC configuration.
	 *
	 * @return array Sanitised, with every OIDC_DEFAULTS key present.
	 */
	private function sanitize_oidc_config( array $oidc ): array {
		$in  = wp_parse_args( $oidc, self::OIDC_DEFAULTS );
		$out = array();

		// Issuer identity and endpoints. esc_url_raw keeps the scheme check
		// honest; the HTTPS requirement is enforced at fetch time so an
		// admin can still save a half-finished config.
		$out['issuer']        = esc_url_raw( (string) $in['issuer'] );
		$out['discovery_url'] = esc_url_raw( (string) $in['discovery_url'] );

		foreach ( array( 'authorization_endpoint', 'token_endpoint', 'userinfo_endpoint', 'jwks_uri', 'end_session_endpoint' ) as $endpoint ) {
			$out[ $endpoint ] = esc_url_raw( (string) $in[ $endpoint ] );
		}

		$out['client_id'] = sanitize_text_field( (string) $in['client_id'] );

		// NOT sanitised: a client secret is opaque bytes chosen by the OP.
		// sanitize_text_field() strips characters that are legal in one and
		// would silently corrupt it. Encrypted at rest in save() (Task 6).
		$out['client_secret'] = (string) $in['client_secret'];

		$client_auth        = (string) $in['client_auth'];
		$out['client_auth'] = in_array( $client_auth, self::VALID_CLIENT_AUTH, true ) ? $client_auth : 'client_secret_basic';

		// Scopes: space-delimited tokens, `openid` always present because
		// without it the OP is not doing OIDC at all.
		$scopes = preg_split( '/\s+/', (string) $in['scopes'], -1, PREG_SPLIT_NO_EMPTY );
		$scopes = array_values( array_unique( array_filter( (array) $scopes, static fn( $s ) => (bool) preg_match( '/^[\x21\x23-\x5B\x5D-\x7E]+$/', $s ) ) ) );
		if ( ! in_array( 'openid', $scopes, true ) ) {
			array_unshift( $scopes, 'openid' );
		}
		$out['scopes'] = implode( ' ', $scopes );

		// OIDC_Token::ALLOWED_ALGORITHMS is the single canonical allowlist —
		// asymmetric algorithms only, no HMAC, no `none`. Sanitisation here
		// must defer to it rather than keep its own copy, or the two can
		// drift and this form could accept an algorithm the verifier would
		// never implement (or vice versa).
		$alg                                  = strtoupper( sanitize_text_field( (string) $in['id_token_signed_response_alg'] ) );
		$out['id_token_signed_response_alg']  = in_array( $alg, OIDC_Token::ALLOWED_ALGORITHMS, true ) ? $alg : '';

		$priority                     = (string) $in['claim_source_priority'];
		$out['claim_source_priority'] = in_array( $priority, array( 'userinfo', 'id_token' ), true ) ? $priority : 'userinfo';

		$out['nameid_claim']   = sanitize_text_field( (string) $in['nameid_claim'] );
		$out['nameid_claim']   = '' !== $out['nameid_claim'] ? $out['nameid_claim'] : 'sub';
		$out['fetch_userinfo'] = (bool) $in['fetch_userinfo'];

		// S256 only. `plain` exists in RFC 7636 and is worthless against the
		// attack PKCE defends, so it is not offered.
		$out['pkce_method'] = 'S256';

		$out['jwks_cache']           = is_array( $in['jwks_cache'] ) ? $in['jwks_cache'] : array();
		$out['jwks_cache_ttl']       = max( 300, min( 604800, (int) $in['jwks_cache_ttl'] ) );
		$out['jwks_last_refresh']    = (int) $in['jwks_last_refresh'];
		$out['discovery_fetched_at'] = (int) $in['discovery_fetched_at'];

		return $out;
	}

	/**
	 * Compute a SHA-256 fingerprint from a base64-encoded certificate body.
	 *
	 * Returns a colon-delimited hex string (e.g. "AB:CD:EF:...") suitable
	 * for display and comparison.
	 *
	 * @since 1.1.0
	 *
	 * @param string $cert_base64 Base64-encoded certificate body (no PEM headers).
	 *
	 * @return string SHA-256 fingerprint, or empty string if certificate is empty.
	 */
	public static function compute_cert_fingerprint( string $cert_base64 ): string {
		if ( empty( $cert_base64 ) ) {
			return '';
		}

		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Required to decode X.509 certificate.
		$der = base64_decode( $cert_base64, true );

		if ( false === $der ) {
			return '';
		}

		$hash = hash( 'sha256', $der );

		return strtoupper( implode( ':', str_split( $hash, 2 ) ) );
	}

	/**
	 * One-time 2.3.0 migration: re-save every IdP config so sanitize_config()
	 * seeds the independent pin anchor for IdPs pinned before the anchor
	 * field existed. Idempotent — an anchor that is already set (even one
	 * deliberately mismatched with the live cert) is passed through.
	 *
	 * @since 2.3.0
	 *
	 * @return void
	 */
	public static function migrate_pin_anchors(): void {
		$model = new self();

		foreach ( oasso_get_idp_list() as $slug ) {
			$config = $model->get( $slug );
			if ( is_array( $config ) ) {
				$model->save( $slug, $config );
			}
		}
	}

	/**
	 * Sanitize an X.509 certificate string.
	 *
	 * Strips PEM headers/footers and whitespace, leaving only the
	 * base64-encoded certificate body.
	 *
	 * @since 1.0.0
	 *
	 * @param string $cert Raw certificate string.
	 *
	 * @return string Cleaned certificate body (base64 only).
	 */
	private function sanitize_certificate( string $cert ): string {
		$cert = str_replace(
			array( '-----BEGIN CERTIFICATE-----', '-----END CERTIFICATE-----' ),
			'',
			$cert
		);

		$cert = preg_replace( '/\s+/', '', $cert );

		return $cert;
	}

	/**
	 * Iterate over DOMNodeList as a generator for foreach compatibility.
	 *
	 * @since 1.0.0
	 *
	 * @param \DOMNodeList $nodes The node list to iterate.
	 *
	 * @return \Generator<\DOMNode>
	 */
	private function iterate_dom_nodes( \DOMNodeList $nodes ): \Generator {
		for ( $i = 0; $i < $nodes->length; $i++ ) {
			yield $nodes->item( $i );
		}
	}

	/**
	 * Encrypt every key in SECRET_OIDC_KEYS before the config is persisted.
	 *
	 * @since 3.0.0
	 *
	 * @param array $config IdP configuration.
	 * @return array
	 */
	private static function encrypt_secrets( array $config ): array {
		if ( ! isset( $config['oidc'] ) || ! is_array( $config['oidc'] ) ) {
			return $config;
		}

		foreach ( self::SECRET_OIDC_KEYS as $key ) {
			$value = $config['oidc'][ $key ] ?? '';

			// Crypto::encrypt() returns '' for '' and refuses to double-wrap,
			// so a read-modify-write round trip is stable.
			if ( is_string( $value ) && '' !== $value ) {
				$config['oidc'][ $key ] = Crypto::encrypt( $value );
			}
		}

		return $config;
	}

	/**
	 * Decrypt every key in SECRET_OIDC_KEYS when the config is read back.
	 *
	 * @since 3.0.0
	 *
	 * @param array  $config IdP configuration.
	 * @param string $slug   IdP slug, for the failure notice.
	 * @return array
	 */
	private static function decrypt_secrets( array $config, string $slug ): array {
		if ( ! isset( $config['oidc'] ) || ! is_array( $config['oidc'] ) ) {
			return $config;
		}

		foreach ( self::SECRET_OIDC_KEYS as $key ) {
			$value = $config['oidc'][ $key ] ?? '';

			if ( ! is_string( $value ) || '' === $value || ! Crypto::is_encrypted( $value ) ) {
				continue;
			}

			$plain = Crypto::decrypt( $value );

			if ( null === $plain ) {
				// Almost always a rotated AUTH_KEY/AUTH_SALT. Surface empty so
				// the token exchange fails loudly with a clear error rather
				// than sending ciphertext to the OP as if it were the secret.
				// Plugin::render_decrypt_failure_notice() checks this exact
				// transient key by name (it is not in ENCRYPTED_SETTING_KEYS,
				// which is oasso_settings-only) and names this IdP slug in an
				// admin notice — the same diagnostic surface the SP private
				// key has had since 1.4.9, now genuinely extended to cover it.
				set_transient( 'oasso_decrypt_failed_client_secret_' . $slug, 1, HOUR_IN_SECONDS );
				$config['oidc'][ $key ] = '';
				continue;
			}

			$config['oidc'][ $key ] = $plain;
		}

		return $config;
	}
}

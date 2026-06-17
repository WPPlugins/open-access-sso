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
	 * @var array
	 */
	private const DEFAULTS = array(
		'name'             => '',
		'entity_id'        => '',
		'metadata_url'     => '',
		'sso_url'          => '',
		'slo_url'          => '',
		'certificate'      => '',
		'cert_fingerprint' => '',
		'cert_pinned'      => false,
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
	 * Valid binding types.
	 *
	 * @since 1.0.0
	 * @var string[]
	 */
	private const VALID_BINDINGS = array( 'redirect', 'post' );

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

		return $config;
	}

	/**
	 * Save an IdP configuration.
	 *
	 * Validates and sanitises the data, stores it in `wp_options`, and
	 * adds the slug to the IdP list if it is not already present.
	 *
	 * @since 1.0.0
	 *
	 * @param string $slug The IdP slug.
	 * @param array  $data Configuration data (see DEFAULTS for valid keys).
	 *
	 * @return bool True on success, false on failure.
	 */
	public function save( string $slug, array $data ): bool {
		$slug = sanitize_key( $slug );

		if ( empty( $slug ) ) {
			return false;
		}

		// Merge with existing config (if updating) or defaults (if new).
		$existing = $this->get( $slug );
		$base     = is_array( $existing ) ? $existing : self::DEFAULTS;
		$config   = $this->sanitize_config( wp_parse_args( $data, $base ) );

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
		// XXE prevention: libxml >= 2.9 (bundled with PHP 8.1+, the plugin's floor)
		// does not load external entities by default, and LIBXML_NONET below blocks
		// network access. The pre-8.0 external-entity-loader call is therefore
		// unnecessary — it was removed/deprecated in PHP 8.0.
		$prev_use_errors = libxml_use_internal_errors( true );

		$doc = new \DOMDocument();
		$doc->loadXML( $xml, LIBXML_NONET );

		$errors = libxml_get_errors();
		libxml_clear_errors();
		libxml_use_internal_errors( $prev_use_errors );

		if ( ! empty( $errors ) ) {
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

		$sanitized['name']         = sanitize_text_field( $config['name'] ?? '' );
		$sanitized['entity_id']    = sanitize_text_field( $config['entity_id'] ?? '' );
		$sanitized['metadata_url'] = esc_url_raw( $config['metadata_url'] ?? '' );
		$sanitized['sso_url']      = esc_url_raw( $config['sso_url'] ?? '' );
		$sanitized['slo_url']     = esc_url_raw( $config['slo_url'] ?? '' );
		$sanitized['certificate'] = $this->sanitize_certificate( $config['certificate'] ?? '' );

		// Auto-compute SHA-256 fingerprint from the certificate.
		$sanitized['cert_fingerprint'] = self::compute_cert_fingerprint( $sanitized['certificate'] );
		$sanitized['cert_pinned']      = (bool) ( $config['cert_pinned'] ?? false );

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

		return $sanitized;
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
}

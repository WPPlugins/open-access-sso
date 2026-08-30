<?php
/**
 * OpenID Connect discovery and JWKS handling.
 *
 * Kept apart from OIDC_RP so the engine does not become another
 * 3,700-line file, and so these fetch paths can be tested without
 * standing up a login flow.
 *
 * @package OpenAccessSSO
 * @since   3.0.0
 */

namespace OpenAccessSSO; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedNamespaceFound -- OpenAccessSSO is the plugin's unique namespace.

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class OIDC_Discovery
 *
 * @since 3.0.0
 */
class OIDC_Discovery {

	/**
	 * Endpoints copied out of a discovery document.
	 *
	 * @since 3.0.0
	 * @var string[]
	 */
	public const ENDPOINT_KEYS = array(
		'authorization_endpoint',
		'token_endpoint',
		'userinfo_endpoint',
		'jwks_uri',
		'end_session_endpoint',
	);

	/**
	 * Endpoints without which a login cannot happen at all.
	 *
	 * userinfo_endpoint and end_session_endpoint are optional: an OP may
	 * legitimately offer neither.
	 *
	 * @since 3.0.0
	 * @var string[]
	 */
	public const REQUIRED_ENDPOINTS = array( 'authorization_endpoint', 'token_endpoint', 'jwks_uri' );

	/**
	 * Seconds to wait on a discovery or JWKS fetch.
	 *
	 * @since 3.0.0
	 * @var int
	 */
	private const TIMEOUT = 10;

	/**
	 * Fetch and validate an OP's discovery document.
	 *
	 * @since 3.0.0
	 *
	 * @param string $issuer        The issuer we require the document to claim.
	 * @param string $discovery_url Optional explicit document URL.
	 *
	 * @return array Endpoint map, keyed by ENDPOINT_KEYS (absent optional ones are '').
	 *
	 * @throws \RuntimeException On transport, HTTP, JSON, issuer or endpoint failure.
	 */
	public static function fetch( string $issuer, string $discovery_url = '' ): array {
		$issuer = untrailingslashit( trim( $issuer ) );

		if ( '' === $issuer ) {
			throw new \RuntimeException( esc_html__( 'An issuer URL is required.', 'open-access-sso' ) );
		}

		self::assert_https( $issuer, __( 'issuer', 'open-access-sso' ) );

		$url = '' !== $discovery_url
			? $discovery_url
			: $issuer . '/.well-known/openid-configuration';

		self::assert_https( $url, __( 'discovery URL', 'open-access-sso' ) );

		$document = self::get_json( $url );

		// The check that makes the rest of the document trustworthy. Without
		// it, a substituted document could relocate token_endpoint to a host
		// the attacker controls and harvest authorization codes.
		$claimed = untrailingslashit( (string) ( $document['issuer'] ?? '' ) );

		if ( $claimed !== $issuer ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: 1: issuer in the discovery document, 2: configured issuer */
					esc_html__( 'Discovery document issuer "%1$s" does not match the configured issuer "%2$s".', 'open-access-sso' ),
					esc_html( $claimed ),
					esc_html( $issuer )
				)
			);
		}

		$endpoints = array();

		foreach ( self::ENDPOINT_KEYS as $key ) {
			$value = isset( $document[ $key ] ) && is_string( $document[ $key ] ) ? trim( $document[ $key ] ) : '';

			if ( '' === $value ) {
				if ( in_array( $key, self::REQUIRED_ENDPOINTS, true ) ) {
					throw new \RuntimeException(
						sprintf(
							/* translators: %s: the missing discovery document field */
							esc_html__( 'Discovery document is missing the required field "%s".', 'open-access-sso' ),
							esc_html( $key )
						)
					);
				}

				$endpoints[ $key ] = '';
				continue;
			}

			// Fetched over TLS, but the document can still point anywhere.
			self::assert_https( $value, $key );

			$endpoints[ $key ] = $value;
		}

		return $endpoints;
	}

	/**
	 * Reject a non-HTTPS URL.
	 *
	 * Deliberately stricter than the SAML metadata fetch, which is
	 * admin-only and admin-initiated. These endpoints are used during an
	 * unauthenticated login.
	 *
	 * @since 3.0.0
	 *
	 * @param string $url     The URL to check.
	 * @param string $context Field name, for the error message.
	 *
	 * @return void
	 *
	 * @throws \RuntimeException If the URL is not HTTPS and the filter has not opted out.
	 */
	public static function assert_https( string $url, string $context ): void {
		// parse_url() preserves scheme case verbatim (it does not lowercase),
		// so an admin-entered or IdP-supplied "HTTPS://" would otherwise be
		// rejected with a confusing "must use https://" error. WordPress
		// core lowercases before comparing in wp_http_validate_url() for the
		// same reason.
		$scheme = strtolower( (string) wp_parse_url( $url, PHP_URL_SCHEME ) );

		if ( 'https' === $scheme ) {
			return;
		}

		/**
		 * Permit plain-HTTP OP endpoints.
		 *
		 * Exists for a containerised test OP on a private network. Never
		 * enable it on a site that handles real logins: the authorization
		 * code and the client secret both cross this connection.
		 *
		 * @since 3.0.0
		 *
		 * @param bool   $allow   Whether to allow non-HTTPS. Default false.
		 * @param string $url     The URL being checked.
		 * @param string $context The field name.
		 */
		if ( (bool) apply_filters( 'oasso_oidc_allow_insecure_transport', false, $url, $context ) ) {
			return;
		}

		throw new \RuntimeException(
			sprintf(
				/* translators: %s: the configuration field name */
				esc_html__( 'The OpenID Connect %s must use https://.', 'open-access-sso' ),
				esc_html( $context )
			)
		);
	}

	/**
	 * GET a URL and decode the JSON body.
	 *
	 * wp_safe_remote_get() rather than wp_remote_get(): reject_unsafe_urls
	 * blocks private and loopback ranges, which matters because this runs
	 * during an unauthenticated login.
	 *
	 * @since 3.0.0
	 *
	 * @param string $url The URL to fetch.
	 *
	 * @return array Decoded JSON.
	 *
	 * @throws \RuntimeException On transport, HTTP status or JSON failure.
	 */
	public static function get_json( string $url ): array {
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout' => self::TIMEOUT,
				'headers' => array( 'Accept' => 'application/json' ),
			)
		);

		if ( is_wp_error( $response ) ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: %s: HTTP error message */
					esc_html__( 'Request failed: %s', 'open-access-sso' ),
					esc_html( $response->get_error_message() )
				)
			);
		}

		$code = (int) wp_remote_retrieve_response_code( $response );

		if ( 200 !== $code ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: %d: HTTP status code */
					esc_html__( 'Request returned HTTP %d.', 'open-access-sso' ),
					// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- $code is already (int)-cast from wp_remote_retrieve_response_code() above and used only as a %d sprintf argument, not rendered as raw output.
					$code
				)
			);
		}

		$decoded = json_decode( wp_remote_retrieve_body( $response ), true );

		if ( ! is_array( $decoded ) ) {
			throw new \RuntimeException( esc_html__( 'Response was not valid JSON.', 'open-access-sso' ) );
		}

		return $decoded;
	}

	/**
	 * Minimum seconds between JWKS fetches for one IdP.
	 *
	 * `kid` arrives in the token, so it is attacker-chosen. Refreshing on
	 * every miss would let unauthenticated requests drive unbounded
	 * outbound traffic at a timing the attacker picks.
	 *
	 * @since 3.0.0
	 * @var int
	 */
	public const MIN_REFRESH_INTERVAL = 300;

	/**
	 * Resolve the signing key for a `kid`, refreshing the JWKS if allowed.
	 *
	 * @since 3.0.0
	 *
	 * @param string $idp_slug   IdP slug, for persisting a refreshed cache.
	 * @param array  $idp_config Full IdP configuration.
	 * @param string $kid        Key ID from the token header; '' if absent.
	 *
	 * @return array The matching JWK.
	 *
	 * @throws \RuntimeException If no key matches, or a refresh is needed but not permitted.
	 */
	public static function get_signing_key( string $idp_slug, array $idp_config, string $kid ): array {
		$oidc  = isset( $idp_config['oidc'] ) && is_array( $idp_config['oidc'] ) ? $idp_config['oidc'] : array();
		$cache = isset( $oidc['jwks_cache'] ) && is_array( $oidc['jwks_cache'] ) ? $oidc['jwks_cache'] : array();

		$last_refresh = (int) ( $oidc['jwks_last_refresh'] ?? 0 );
		$ttl          = (int) ( $oidc['jwks_cache_ttl'] ?? 43200 );
		$age          = time() - $last_refresh;

		$key = self::match_key( $cache, $kid );

		// Refresh when the key is missing OR the cache has aged out. The
		// second case is what picks up a rotation before a token signed with
		// the new key ever arrives.
		if ( null === $key || $age >= $ttl ) {
			if ( $age < self::MIN_REFRESH_INTERVAL ) {
				if ( null !== $key ) {
					return $key;
				}

				throw new \RuntimeException(
					esc_html__( 'No matching signing key, and the key set was refreshed too recently to try again.', 'open-access-sso' )
				);
			}

			$cache = self::refresh_jwks( $idp_slug, $oidc );
			$key   = self::match_key( $cache, $kid );
		}

		if ( null === $key ) {
			throw new \RuntimeException(
				esc_html__( 'The identity provider has no signing key matching this token.', 'open-access-sso' )
			);
		}

		return $key;
	}

	/**
	 * Find a JWK by `kid`.
	 *
	 * An empty `kid` matches only when the set holds exactly one key —
	 * some OPs omit it in that case. With several keys an empty kid is
	 * ambiguous, and guessing would mean trying keys until one verifies,
	 * which is how a confused-key bug starts.
	 *
	 * @since 3.0.0
	 *
	 * @param array  $jwks The key set.
	 * @param string $kid  Key ID, or ''.
	 *
	 * @return array|null
	 *
	 * @throws \RuntimeException If an empty kid is ambiguous.
	 */
	private static function match_key( array $jwks, string $kid ): ?array {
		$keys = isset( $jwks['keys'] ) && is_array( $jwks['keys'] ) ? $jwks['keys'] : array();

		if ( '' === $kid ) {
			$signing = array_values(
				array_filter(
					$keys,
					static fn( $k ) => is_array( $k ) && ( ! isset( $k['use'] ) || 'sig' === $k['use'] )
				)
			);

			if ( 1 === count( $signing ) ) {
				return $signing[0];
			}

			if ( count( $signing ) > 1 ) {
				throw new \RuntimeException(
					esc_html__( 'The token carries no key ID and the provider publishes several keys.', 'open-access-sso' )
				);
			}

			return null;
		}

		foreach ( $keys as $key ) {
			if ( is_array( $key ) && isset( $key['kid'] ) && hash_equals( (string) $key['kid'], $kid ) ) {
				return $key;
			}
		}

		return null;
	}

	/**
	 * Fetch the JWKS and persist it on the IdP config.
	 *
	 * @since 3.0.0
	 *
	 * @param string $idp_slug IdP slug.
	 * @param array  $oidc     The IdP's OIDC configuration block.
	 *
	 * @return array The fetched key set.
	 *
	 * @throws \RuntimeException On fetch failure or a malformed key set.
	 */
	private static function refresh_jwks( string $idp_slug, array $oidc ): array {
		$jwks_uri = (string) ( $oidc['jwks_uri'] ?? '' );

		if ( '' === $jwks_uri ) {
			throw new \RuntimeException( esc_html__( 'No JWKS URI is configured for this provider.', 'open-access-sso' ) );
		}

		// Read-modify-write through IdP_Config so client_secret round-trips
		// through its own encrypt/decrypt cycle undisturbed. $config->get()
		// (not the caller-supplied $idp_config) is what gets handed to
		// save(): save()'s merge is shallow, so persisting a partial array
		// would blank any sibling field the caller did not happen to carry.
		$config = new IdP_Config();
		$stored = $config->get( $idp_slug );

		// Populated only on a fully successful, well-formed fetch. Left
		// null on any failure so the `finally` below knows not to overwrite
		// the still-usable cached key set with nothing.
		$jwks = null;

		try {
			self::assert_https( $jwks_uri, 'jwks_uri' );

			$fetched = self::get_json( $jwks_uri );

			if ( ! isset( $fetched['keys'] ) || ! is_array( $fetched['keys'] ) || array() === $fetched['keys'] ) {
				throw new \RuntimeException( esc_html__( 'The provider returned an empty or malformed key set.', 'open-access-sso' ) );
			}

			$jwks = $fetched;
		} finally {
			// The rate-limit window has to start on the ATTEMPT, not on
			// success. Persisting jwks_last_refresh only when the fetch
			// succeeds would leave a down, unreachable, or garbage-serving
			// provider permanently "stale enough to retry" — unthrottling
			// the very endpoint MIN_REFRESH_INTERVAL exists to protect from
			// unauthenticated, attacker-timed requests. Bumping the
			// timestamp here, whether the try block above succeeded or
			// threw, is what keeps one failing fetch to one outbound
			// request per window instead of one per login attempt. The
			// accepted trade: a transient blip delays the next legitimate
			// refresh by up to MIN_REFRESH_INTERVAL, so a login can fail
			// once and then succeed on retry.
			if ( is_array( $stored ) ) {
				$stored['oidc']['jwks_last_refresh'] = time();

				// Only replace the cached key set on success. A blip must
				// not discard a still-usable cache — that would turn a
				// transient outage into a hard login failure for every
				// token whose kid was already cached.
				if ( null !== $jwks ) {
					$stored['oidc']['jwks_cache'] = $jwks;
				}

				$config->save( $idp_slug, $stored );
			}

			// A failed refresh was previously silent — only the success
			// path below ever logged anything. On a host with no server
			// logs, a persistently failing JWKS endpoint was invisible
			// until logins started failing signature verification against
			// a stale cache, with nothing pointing at why. Forced (unlike
			// most failures in this class) because get_signing_key() only
			// ever calls into this method once per MIN_REFRESH_INTERVAL
			// (300s) per IdP, so it cannot flood the shared debug log the
			// way an unthrottled, attacker-triggerable failure could.
			if ( null === $jwks ) {
				Debug_Logger::log(
					'oidc_jwks_refresh_failed',
					'Refreshing the provider key set failed; continuing on the cached key set, if one exists',
					array( 'idp_slug' => $idp_slug ),
					true
				);
			}
		}

		// Key material, not the secret material this class never touches —
		// safe to log for troubleshooting a rotation.
		Debug_Logger::log(
			'oidc_jwks_refreshed',
			'Refreshed the provider key set',
			array(
				'idp_slug' => $idp_slug,
				'key_ids'  => array_column( $jwks['keys'], 'kid' ),
			)
		);

		return $jwks;
	}
}

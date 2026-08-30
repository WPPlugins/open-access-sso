<?php
/**
 * OpenID Connect Relying Party engine.
 *
 * The OIDC peer of SAML_SP. Everything after a successful login is
 * handled by the existing protocol-blind chain — Attribute_Mapper,
 * Role_Mapper, Account_Linker, Login_Handler — so this class ends at
 * producing the same {name_id, attributes, session_index} shape.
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
 * Class OIDC_RP
 *
 * @since 3.0.0
 */
class OIDC_RP implements Protocol_Engine {

	/**
	 * Seconds a pending authorization transaction stays valid.
	 *
	 * @since 3.0.0
	 * @var int
	 */
	public const TRANSACTION_TTL = 600;

	/**
	 * Cookie that binds a transaction to the browser that started it.
	 *
	 * @since 3.0.0
	 * @var string
	 */
	public const STATE_COOKIE = 'oasso_oidc_state';

	/**
	 * How long an already-reported claim/attribute collision is remembered
	 * before being reported again.
	 *
	 * This is a diagnostic, not a security counter, so it needs no
	 * per-request precision. A same-provider collision recurs on every
	 * login by every affected user, indefinitely — see
	 * report_attribute_collision() for why that makes a long window the
	 * right choice rather than a short, burst-detection-style one like
	 * SAML_SP::DECRYPT_FAILURE_WINDOW.
	 *
	 * @since 3.0.0
	 * @var int
	 */
	private const ATTRIBUTE_COLLISION_REPORT_TTL = HOUR_IN_SECONDS * 24;

	/**
	 * @since 3.0.0
	 * @return string
	 */
	public function get_protocol(): string {
		return 'oidc';
	}

	/**
	 * @since 3.0.0
	 * @return string
	 */
	public function get_callback_query_var(): string {
		return 'oasso_oidc_cb';
	}

	/**
	 * Transient key for a transaction.
	 *
	 * Hashed because the raw state travels in a URL and therefore lands in
	 * access logs, browser history and Referer headers — the transient
	 * name must not be derivable from any of those.
	 *
	 * @since 3.0.0
	 *
	 * @param string $state The state value.
	 *
	 * @return string
	 */
	public static function transaction_key( string $state ): string {
		return 'oasso_oidc_tx_' . hash( 'sha256', $state );
	}

	/**
	 * The single callback URL, registered at every OP.
	 *
	 * @since 3.0.0
	 *
	 * @return string
	 */
	public static function get_redirect_uri(): string {
		return add_query_arg( 'oasso_oidc_cb', '1', site_url( '/' ) );
	}

	/**
	 * Build the authorization request.
	 *
	 * @since 3.0.0
	 * @since 3.0.0 Added $test_mode. Not part of the Protocol_Engine
	 *              interface — it is an OIDC-only extension, the same way
	 *              complete_login()'s `relay_state`/`id_token` return keys
	 *              are additive beyond the interface contract. It exists so
	 *              Login_Handler's admin-only "Test Connection" flow can run
	 *              through the ordinary authorization flow (PKCE, nonce,
	 *              browser-binding cookie — all unchanged) while still being
	 *              able to tell, once the callback comes back, that this
	 *              particular round trip must never create or sign in a
	 *              user. When true, the flag is written into the
	 *              transaction transient below and nowhere else: not into
	 *              `state`, not into any redirect URL, not into a cookie.
	 *              `state` is the one value here that both the provider and
	 *              the browser do see, but it carries only an unguessable
	 *              random token — never the flag itself — so the transient
	 *              it keys into (readable only from this site's own
	 *              transient store) is the sole place `test_mode` lives
	 *              until complete_login() reads it back. Neither the OP
	 *              nor the user's browser has any way to set or discover
	 *              it, unlike SAML's test mode, which travels round-trip
	 *              inside RelayState (see is_test_mode_relay_state() in
	 *              Login_Handler) precisely because SAML has no
	 *              server-side transaction record of its own for the flag
	 *              to live in instead.
	 *
	 * @param string $idp_slug    Target OP slug.
	 * @param string $relay_state URL to return to after login.
	 * @param bool   $test_mode   Whether this is an admin test-connection
	 *                            run rather than a real login. Default false.
	 *
	 * @return array {binding, url, form, request_id}
	 *
	 * @throws \RuntimeException If the OP configuration is unusable.
	 */
	public function start_login( string $idp_slug, string $relay_state = '', bool $test_mode = false ): array {
		$oidc = $this->load_oidc_config( $idp_slug );

		if ( '' === $oidc['authorization_endpoint'] ) {
			throw new \RuntimeException( esc_html__( 'This provider has no authorization endpoint configured. Run discovery or enter the endpoints manually.', 'open-access-sso' ) );
		}

		if ( '' === $oidc['client_id'] ) {
			throw new \RuntimeException( esc_html__( 'This provider has no client ID configured.', 'open-access-sso' ) );
		}

		OIDC_Discovery::assert_https( $oidc['authorization_endpoint'], 'authorization_endpoint' );

		$state         = $this->random_token();
		$nonce         = $this->random_token();
		$code_verifier = $this->random_token( 64 );
		$cookie_value  = $this->random_token();

		// S256 only: RFC 7636's `plain` gives no protection against the
		// interception attack PKCE exists for, so it is never offered —
		// matching sanitize_oidc_config()'s hardcoded override.
		$code_challenge = OIDC_Token::base64url_encode( hash( 'sha256', $code_verifier, true ) );

		set_transient(
			self::transaction_key( $state ),
			array(
				'idp_slug'      => $idp_slug,
				'nonce'         => $nonce,
				'code_verifier' => $code_verifier,
				'relay_state'   => $relay_state,
				// See the docblock above: this is the ONLY place the
				// test-mode flag is ever recorded. It never leaves the
				// server, so nothing that touches the wire (state, the
				// redirect URL, the browser-binding cookie) can carry,
				// leak, or forge it.
				'test_mode'     => $test_mode,
				// Only the hash is stored: a database read must not yield a
				// value that would let someone complete another user's login.
				'cookie_hash'   => hash( 'sha256', $cookie_value ),
				'created_at'    => time(),
			),
			self::TRANSACTION_TTL
		);

		$this->set_state_cookie( $cookie_value );

		$args = array(
			'response_type'         => 'code',
			'client_id'             => $oidc['client_id'],
			'redirect_uri'          => self::get_redirect_uri(),
			'scope'                 => $oidc['scopes'],
			'state'                 => $state,
			'nonce'                 => $nonce,
			'code_challenge'        => $code_challenge,
			'code_challenge_method' => 'S256',
		);

		// Deliberately no response_mode: the default query mode keeps the
		// callback a top-level GET, which is what lets the SameSite=Lax
		// binding cookie survive. form_post would drop it — the same failure
		// as the SAML test-connection cookie bug.

		return array(
			'binding'    => 'redirect',
			'url'        => $this->build_endpoint_url( $oidc['authorization_endpoint'], $args ),
			'form'       => '',
			'request_id' => $state,
		);
	}

	/**
	 * Append query parameters to an OIDC endpoint URL — authorization or
	 * end_session alike.
	 *
	 * Not add_query_arg(): WordPress core's build_query() (which
	 * add_query_arg() calls internally) deliberately does NOT urlencode
	 * values, on the theory that most callers pass already-safe strings.
	 * Several of these are not — `scope` contains literal spaces,
	 * `redirect_uri`/`post_logout_redirect_uri` are themselves full URLs
	 * containing `:`, `/`, `=` and possibly `&`, and an `id_token_hint` is
	 * an opaque JWT that may contain any of those — so this encodes
	 * explicitly rather than relying on a helper that would silently hand
	 * back a URL a browser or OP mis-parses (a raw `&` inside a value would
	 * be read as the start of a new top-level parameter). Verified
	 * round-trip correct for endpoints that already carry a query string,
	 * for empty values, and for values containing `&`, `=`, `+`, spaces and
	 * non-ASCII.
	 *
	 * @since 3.0.0
	 *
	 * @param string               $endpoint The base endpoint URL.
	 * @param array<string,string> $args     Query parameters to append.
	 *
	 * @return string
	 */
	private function build_endpoint_url( string $endpoint, array $args ): string {
		$pairs = array();

		foreach ( $args as $key => $value ) {
			$pairs[] = rawurlencode( (string) $key ) . '=' . rawurlencode( (string) $value );
		}

		$separator = ( false === strpos( $endpoint, '?' ) ) ? '?' : '&';

		return $endpoint . $separator . implode( '&', $pairs );
	}

	/**
	 * Set the browser-binding cookie.
	 *
	 * SameSite=Lax is correct here and only here: the OIDC callback is a
	 * top-level GET redirect, which Lax permits. It would be wrong for a
	 * cross-site POST, which is why form_post response mode is never used
	 * — this plugin has already learned that lesson once, the hard way,
	 * from the SAML test-connection cookie bug.
	 *
	 * @since 3.0.0
	 *
	 * @param string $value The cookie value. Only its hash is ever persisted
	 *                      server-side (see start_login()); this raw value
	 *                      lives only in the browser.
	 *
	 * @return void
	 */
	private function set_state_cookie( string $value ): void {
		if ( headers_sent() ) {
			return;
		}

		setcookie(
			self::STATE_COOKIE,
			$value,
			array(
				'expires'  => time() + self::TRANSACTION_TTL,
				'path'     => defined( 'COOKIEPATH' ) && COOKIEPATH ? COOKIEPATH : '/',
				'domain'   => defined( 'COOKIE_DOMAIN' ) && COOKIE_DOMAIN ? COOKIE_DOMAIN : '',
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);

		// Deliberately no test-observability hook here. setcookie() writes a
		// header a CLI test process can't read back, but a do_action() would
		// be permanent public API under this plugin's Hook API rule (never
		// renamed or removed) — the wrong price for a test-harness
		// limitation. What a committed test can already reach —
		// tx['cookie_hash'] being set and non-empty — is what gets asserted;
		// see test_the_transaction_stores_everything_the_callback_needs().
	}

	/**
	 * Cryptographically random URL-safe token.
	 *
	 * @since 3.0.0
	 *
	 * @param int $bytes Entropy in bytes.
	 *
	 * @return string
	 */
	private function random_token( int $bytes = 32 ): string {
		return OIDC_Token::base64url_encode( random_bytes( $bytes ) );
	}

	/**
	 * Load and validate an OP's OIDC configuration block.
	 *
	 * @since 3.0.0
	 *
	 * @param string $idp_slug The OP slug.
	 *
	 * @return array The `oidc` block, with every default key present.
	 *
	 * @throws \RuntimeException If the IdP is missing or is not an OIDC provider.
	 */
	private function load_oidc_config( string $idp_slug ): array {
		$config = ( new IdP_Config() )->get( $idp_slug );

		if ( ! is_array( $config ) ) {
			throw new \RuntimeException( esc_html__( 'Unknown identity provider.', 'open-access-sso' ) );
		}

		if ( 'oidc' !== ( $config['protocol'] ?? 'saml' ) ) {
			throw new \RuntimeException( esc_html__( 'This identity provider is not an OpenID Connect provider.', 'open-access-sso' ) );
		}

		return wp_parse_args( (array) ( $config['oidc'] ?? array() ), IdP_Config::OIDC_DEFAULTS );
	}

	/**
	 * Determine which configured IdP a callback belongs to.
	 *
	 * SAML reads the response Issuer; OIDC has no equivalent field it can
	 * trust before validation, so instead it reads the (still-unverified)
	 * `state` back to the transaction this site itself created for it.
	 *
	 * @since 3.0.0
	 *
	 * @param array $request Normalised request parameters.
	 *
	 * @return string The IdP slug, or '' when it cannot be determined.
	 */
	public function resolve_idp_from_callback( array $request ): string {
		$state = (string) ( $request['state'] ?? '' );

		if ( '' === $state ) {
			return '';
		}

		$tx = get_transient( self::transaction_key( $state ) );

		return is_array( $tx ) ? (string) ( $tx['idp_slug'] ?? '' ) : '';
	}

	/**
	 * Handle the authorization callback and exchange the code for tokens.
	 *
	 * @since 3.0.0
	 * @since 3.0.0 Return array additionally carries `test_mode`, read back
	 *              from the transaction transient start_login() wrote it
	 *              into — see that method's `$test_mode` parameter.
	 *
	 * @param string $idp_slug OP slug.
	 * @param array  $request  Normalised request parameters (code, state, error…).
	 *
	 * @return array {name_id, name_id_format, session_index, attributes, in_response_to, id_token, relay_state, test_mode}
	 *
	 * @throws \RuntimeException On any validation or transport failure.
	 */
	public function complete_login( string $idp_slug, array $request ): array {
		$state = (string) ( $request['state'] ?? '' );

		if ( '' === $state ) {
			throw new \RuntimeException( esc_html__( 'The sign-in response carried no state value.', 'open-access-sso' ) );
		}

		// Delete first, then validate: a replayed callback must fail even if
		// validation below would otherwise have passed.
		$tx_key = self::transaction_key( $state );
		$tx     = get_transient( $tx_key );
		delete_transient( $tx_key );

		if ( ! is_array( $tx ) ) {
			throw new \RuntimeException( esc_html__( 'This sign-in attempt has expired or was already completed. Please try again.', 'open-access-sso' ) );
		}

		$this->assert_browser_binding( $tx );

		// An OP error arrives before any token. Log the OP's wording, never
		// echo it — it is attacker-influenceable text arriving on a GET.
		if ( isset( $request['error'] ) && '' !== (string) $request['error'] ) {
			Debug_Logger::log(
				'oidc_op_error',
				'The provider refused the sign-in request',
				array(
					'idp_slug'          => $idp_slug,
					'error'             => sanitize_text_field( (string) $request['error'] ),
					'error_description' => sanitize_text_field( (string) ( $request['error_description'] ?? '' ) ),
				),
				true
			);

			throw new \RuntimeException( esc_html__( 'The identity provider refused the sign-in request.', 'open-access-sso' ) );
		}

		$code = (string) ( $request['code'] ?? '' );

		if ( '' === $code ) {
			throw new \RuntimeException( esc_html__( 'The sign-in response carried no authorization code.', 'open-access-sso' ) );
		}

		$oidc   = $this->load_oidc_config( $idp_slug );
		$tokens = $this->exchange_code( $oidc, $code, (string) $tx['code_verifier'] );

		$id_token = (string) ( $tokens['id_token'] ?? '' );

		if ( '' === $id_token ) {
			throw new \RuntimeException( esc_html__( 'The provider returned no ID token.', 'open-access-sso' ) );
		}

		// Fetched once and reused below: get_signing_key() needs the full
		// (non-nested) IdP config, and so does the oasso_oidc_max_token_age
		// filter — CLAUDE.md's Hook API rule requires every per-IdP filter
		// to take both $idp_slug and $idp_config, so a second lookup just to
		// hand the same array to apply_filters() would be redundant work,
		// not an independent read.
		$idp_config_full = ( new IdP_Config() )->get( $idp_slug ) ?? array();

		$parts = OIDC_Token::decode_segments( $id_token );
		$kid   = (string) ( $parts['header']['kid'] ?? '' );
		$jwk   = OIDC_Discovery::get_signing_key( $idp_slug, $idp_config_full, $kid );

		$claims = OIDC_Token::verify_signature( $id_token, $jwk, $oidc['id_token_signed_response_alg'] );

		/**
		 * Filters the maximum acceptable ID token age, in seconds.
		 *
		 * Bounds how long ago `iat` (issuance) may be by the time the token
		 * is validated on this site, independent of `exp` and of the login
		 * TRANSACTION_TTL above — not `auth_time`, which this plugin never
		 * requests or checks. Narrow this per IdP if a provider's login
		 * ceremony (e.g. an MFA step-up flow) can legitimately take longer
		 * than the default, or to set a tighter bound for a specific
		 * high-sensitivity IdP.
		 *
		 * @since 3.0.0
		 *
		 * @param int    $max_age    Maximum token age in seconds. Default 600.
		 * @param string $idp_slug   The IdP slug.
		 * @param array  $idp_config Full IdP configuration array.
		 */
		$max_age = (int) apply_filters( 'oasso_oidc_max_token_age', 600, $idp_slug, $idp_config_full );

		OIDC_Token::validate_claims(
			$claims,
			array(
				'issuer'     => $oidc['issuer'],
				'client_id'  => $oidc['client_id'],
				'nonce'      => (string) $tx['nonce'],
				'clock_skew' => (int) oasso_get_setting( 'clock_skew', 120 ),
				'max_age'    => $max_age,
				'idp_slug'   => $idp_slug,
			)
		);

		$claims = $this->merge_userinfo( $idp_slug, $oidc, $claims, (string) ( $tokens['access_token'] ?? '' ) );

		// nameid_claim is a free-text admin field (default `sub`, but settable
		// to anything) — nothing constrains it to name a claim that actually
		// arrives as a string. `groups` is always an array, Entra sends `amr`
		// as one too, and a multi-valued `email`/`upn` is legal JSON. A bare
		// (string) cast on any of those yields the literal string "Array",
		// and Login_Handler::find_existing_user() keys identity on
		// (name_id, idp_slug) — the first such login creates an account, and
		// EVERY subsequent user whose configured claim is array-valued then
		// logs into that same account: a silent cross-user takeover. This is
		// the third time this exact cast pattern has had to be removed on
		// this branch (the ID-token path, then the UserInfo path, now this
		// one) — require_string_field() refuses the shape outright instead
		// of coercing it, so the login fails rather than colliding identities.
		$nameid_claim = $oidc['nameid_claim'];
		$name_id      = $this->require_string_field( $claims, $nameid_claim );

		if ( '' === $name_id ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: %s: the configured claim name */
					esc_html__( 'The provider did not send the "%s" claim this site uses to identify users.', 'open-access-sso' ),
					esc_html( $nameid_claim )
				)
			);
		}

		Debug_Logger::log(
			'oidc_login_validated',
			'ID token verified and claims accepted',
			array(
				'idp_slug'   => $idp_slug,
				'alg'        => (string) ( $parts['header']['alg'] ?? '' ),
				'kid'        => $kid,
				'claim_keys' => array_keys( $claims ),
			)
		);

		$attributes = $this->claims_to_attributes( $claims, $idp_slug );

		// Mirrors what process_sso_login() does for SAML, so mapping rules
		// can reference the subject identifier by name regardless of which
		// claim nameid_claim actually points at.
		if ( ! isset( $attributes['NameID'] ) ) {
			$attributes['NameID'] = array( $name_id );
		}

		return array(
			'name_id'        => $name_id,
			'name_id_format' => 'oidc:' . $nameid_claim,
			// `sid` is optional per spec and, unlike nameid_claim, is
			// deliberately NOT held to require_string_field()'s strict
			// string-only rule — see require_scalar_field()'s docblock for
			// why the two claims get different treatment.
			'session_index'  => $this->require_scalar_field( $claims, 'sid' ),
			'attributes'     => $attributes,
			'in_response_to' => $state,
			// Kept for the RP-initiated logout id_token_hint (Task 15).
			'id_token'       => $id_token,
			'relay_state'    => (string) ( $tx['relay_state'] ?? '' ),
			// Surfaced for Login_Handler::handle_protocol_callback(), which
			// must intercept a test-mode callback before process_sso_login()
			// ever sees it. See start_login()'s $test_mode docblock for why
			// this value can be trusted: it was never anywhere an OP or a
			// browser could read or write it.
			'test_mode'      => (bool) ( $tx['test_mode'] ?? false ),
		);
	}

	/**
	 * Confirm the callback arrived in the browser that started the login.
	 *
	 * @since 3.0.0
	 *
	 * @param array $tx The stored transaction.
	 *
	 * @return void
	 *
	 * @throws \RuntimeException If the binding cookie is absent or wrong.
	 */
	private function assert_browser_binding( array $tx ): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- This IS the anti-CSRF check; an OP cannot generate a WP nonce.
		$presented = isset( $_COOKIE[ self::STATE_COOKIE ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::STATE_COOKIE ] ) ) : '';

		if ( '' === $presented || ! hash_equals( (string) ( $tx['cookie_hash'] ?? '' ), hash( 'sha256', $presented ) ) ) {
			throw new \RuntimeException(
				esc_html__( 'This sign-in did not start in this browser. Please start again from the sign-in page.', 'open-access-sso' )
			);
		}
	}

	/**
	 * Exchange an authorization code for tokens.
	 *
	 * @since 3.0.0
	 *
	 * @param array  $oidc          The OP's OIDC configuration.
	 * @param string $code          The authorization code.
	 * @param string $code_verifier The PKCE verifier.
	 *
	 * @return array Decoded token response.
	 *
	 * @throws \RuntimeException On transport or protocol failure.
	 */
	private function exchange_code( array $oidc, string $code, string $code_verifier ): array {
		OIDC_Discovery::assert_https( $oidc['token_endpoint'], 'token_endpoint' );

		$body = array(
			'grant_type'    => 'authorization_code',
			'code'          => $code,
			'redirect_uri'  => self::get_redirect_uri(),
			'client_id'     => $oidc['client_id'],
			'code_verifier' => $code_verifier,
		);

		$headers = array(
			'Accept'       => 'application/json',
			'Content-Type' => 'application/x-www-form-urlencoded',
		);

		// Exactly one of these fires. Sending the secret both ways at once is
		// a real-world interop and leakage problem, not just a style choice:
		// some OPs read whichever arrives first and disregard the other, so
		// a client that sent both would have no way to know which credential
		// path was actually trusted.
		if ( 'client_secret_basic' === $oidc['client_auth'] ) {
			// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- HTTP Basic wire format.
			$headers['Authorization'] = 'Basic ' . base64_encode( rawurlencode( $oidc['client_id'] ) . ':' . rawurlencode( $oidc['client_secret'] ) );
		} elseif ( 'client_secret_post' === $oidc['client_auth'] ) {
			$body['client_secret'] = $oidc['client_secret'];
		}

		$response = wp_safe_remote_post(
			$oidc['token_endpoint'],
			array(
				'timeout' => 15,
				'headers' => $headers,
				'body'    => $body,
			)
		);

		if ( is_wp_error( $response ) ) {
			throw new \RuntimeException( esc_html__( 'Could not reach the identity provider to complete sign-in.', 'open-access-sso' ) );
		}

		$code_out = (int) wp_remote_retrieve_response_code( $response );
		$body_raw = wp_remote_retrieve_body( $response );
		$decoded  = json_decode( $body_raw, true );

		if ( 200 !== $code_out || ! is_array( $decoded ) ) {
			// The OP's error body can name the reason but is attacker-
			// influenceable; log it, show the user a generic failure.
			//
			// This whole block is only reachable on a non-200 status or a
			// body that failed to decode to an array — a genuine token
			// payload (access_token/id_token/refresh_token, see the "Never
			// logged" comment below) is a 200 response that decodes to an
			// array, which returns below and never reaches here. So logging
			// $body_raw in the branch below cannot leak a real token today;
			// if that invariant ever changes (e.g. this check is loosened),
			// re-examine this comment before trusting it again.
			if ( is_array( $decoded ) ) {
				// Real error JSON, e.g. {"error":"invalid_grant"}. Providers
				// commonly put the human-readable detail in
				// error_description rather than error, so both are worth
				// keeping — dropping error_description was itself part of
				// this bug.
				$context = array(
					'status' => $code_out,
					'error'  => sanitize_text_field( (string) ( $decoded['error'] ?? '' ) ),
				);

				if ( isset( $decoded['error_description'] ) ) {
					$context['error_description'] = sanitize_text_field( (string) $decoded['error_description'] );
				}
			} else {
				// Not the expected JSON error shape — e.g. NetIQ Access
				// Manager returns HTTP 400 with the plain-text body
				// "client jwks is missing", which named the exact
				// misconfiguration but, before this fix, was discarded
				// entirely (logged as error: ""). On a managed host with no
				// server logs this debug entry is the ONLY diagnostic
				// surface, so the raw body is recorded instead — truncated
				// (a few hundred bytes is enough to carry a message like
				// that) and sanitised, since it is still OP/attacker-
				// influenceable input landing in a stored log. A clipped
				// multi-byte character at the truncation boundary may be
				// dropped by sanitize_text_field()'s UTF-8 check; that is
				// fine for a diagnostic log line.
				$context = array(
					'status' => $code_out,
					'error'  => '',
					'body'   => sanitize_text_field( substr( $body_raw, 0, 300 ) ),
				);
			}

			Debug_Logger::log(
				'oidc_token_exchange_failed',
				'Token endpoint rejected the exchange',
				$context,
				true
			);

			throw new \RuntimeException( esc_html__( 'The identity provider rejected the sign-in.', 'open-access-sso' ) );
		}

		// Never logged: $decoded also carries access_token/id_token/refresh_token.
		return $decoded;
	}

	/**
	 * Fetch UserInfo and merge its claims with the ID token's.
	 *
	 * UserInfo is effectively mandatory in practice, not an optional extra:
	 * Entra omits `groups` from the ID token past ~150 memberships and Okta
	 * commonly scopes `groups` to UserInfo only, so without this merge role
	 * mapping silently gets nothing on the two most common OPs.
	 *
	 * Two distinct "no UserInfo happened" outcomes are handled here, and
	 * deliberately kept on separate code paths:
	 *
	 * - No endpoint configured is a CONFIGURATION state, not a runtime
	 *   failure — some OPs (and some deployments) genuinely have none. The
	 *   fetch is skipped and the ID token's own claims stand alone.
	 * - An attempted fetch that fails (transport error, non-200, unparsable
	 *   body) FAILS THE LOGIN. Continuing on ID-token claims alone would
	 *   silently drop `groups` and any other UserInfo-only claim, and role
	 *   mapping would then silently downgrade the user to the default role
	 *   because an HTTP call timed out — a privilege change disguised as
	 *   normal operation.
	 *
	 * Merging the two into one "just carry on" path would either break
	 * legitimate no-userinfo-endpoint providers (if failure became the
	 * default) or reopen this exact fail-open (if skipping became the
	 * default for fetch errors too) — so the two checks below are ordered
	 * and separate on purpose.
	 *
	 * @since 3.0.0
	 *
	 * @param string $idp_slug     OP slug.
	 * @param array  $oidc         The OP's OIDC configuration.
	 * @param array  $claims       Verified ID token claims.
	 * @param string $access_token Bearer token from the code exchange.
	 *
	 * @return array Merged claims (or the ID token's claims, unchanged, when the fetch is skipped).
	 *
	 * @throws \RuntimeException If an attempted fetch fails, or the UserInfo `sub` does not match the ID token's.
	 */
	private function merge_userinfo( string $idp_slug, array $oidc, array $claims, string $access_token ): array {
		if ( ! $oidc['fetch_userinfo'] ) {
			return $claims;
		}

		// No endpoint is a CONFIGURATION state, not a runtime failure — see
		// the docblock above. A login must not die because the OP simply
		// does not offer UserInfo.
		if ( '' === $oidc['userinfo_endpoint'] ) {
			// Unforced (unlike the failed-fetch log below): this state is
			// bounded by configuration, not attacker-triggerable, so it
			// cannot flood the shared debug log the way an unauthenticated
			// endpoint's forced entries must be guarded against. Without
			// this, an admin who enabled fetch_userinfo but never ran
			// discovery (or cleared the field) has no way to learn — on a
			// managed host with no server logs — that groups never arrive
			// and role mapping is quietly incomplete; see
			// handle_save_idp()'s companion save-time notice for the other
			// half of this fix.
			Debug_Logger::log(
				'oidc_userinfo_skipped',
				'fetch_userinfo is enabled but no UserInfo endpoint is configured; continuing on ID-token claims alone',
				array( 'idp_slug' => $idp_slug )
			);

			return $claims;
		}

		OIDC_Discovery::assert_https( $oidc['userinfo_endpoint'], 'userinfo_endpoint' );

		$response = wp_safe_remote_get(
			$oidc['userinfo_endpoint'],
			array(
				'timeout' => 15,
				'headers' => array(
					'Accept'        => 'application/json',
					'Authorization' => 'Bearer ' . $access_token,
				),
			)
		);

		$failed = is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response );
		$body   = $failed ? null : json_decode( wp_remote_retrieve_body( $response ), true );

		if ( $failed || ! is_array( $body ) ) {
			// FAIL CLOSED. This is the behaviour the whole method exists to
			// get right: continuing on ID-token claims alone here is exactly
			// the fail-open this task closes. Never log claim values or
			// tokens — only that the fetch failed.
			Debug_Logger::log(
				'oidc_userinfo_failed',
				'UserInfo fetch failed; refusing the login rather than mapping roles from partial claims',
				array( 'idp_slug' => $idp_slug ),
				true
			);

			throw new \RuntimeException(
				esc_html__( 'Could not read your profile from the identity provider. Sign-in was stopped rather than granting incomplete permissions.', 'open-access-sso' )
			);
		}

		// Spec-mandated (OIDC Core 5.3.2), no setting to disable: this is
		// what stops a substituted UserInfo response rewriting who just
		// signed in. Always the literal `sub` claim from BOTH sources —
		// never `nameid_claim`, which is admin-configurable and may point
		// at a different claim entirely. Comparing anything else would let
		// an IdP-controlled alternative claim stand in for the subject
		// identifier this very check depends on.
		//
		// $token_sub is already guaranteed a validated, non-empty string by
		// OIDC_Token::validate_claims() (it runs every ID token through
		// require_string_claim() for `sub` before merge_userinfo() is ever
		// called) — the plain cast below is safe. $body['sub'] carries no
		// such guarantee: it is untyped JSON straight off the wire, so it
		// goes through require_string_field() instead of a cast for exactly
		// the reason OIDC_Token::require_string_claim() documents — a bare
		// (string) on an array emits "Array to string conversion", which is
		// log noise on this unauthenticated callback and, under
		// WP_DEBUG_DISPLAY, prints before headers and breaks the callback's
		// redirect.
		$token_sub    = (string) ( $claims['sub'] ?? '' );
		$userinfo_sub = $this->require_string_field( $body, 'sub' );

		if ( '' === $userinfo_sub || ! hash_equals( $token_sub, $userinfo_sub ) ) {
			throw new \RuntimeException(
				esc_html__( 'The identity provider returned a profile for a different subject than the one it authenticated.', 'open-access-sso' )
			);
		}

		// claim_source_priority decides which source wins on overlapping
		// claim names; array_merge()'s "later wins" behaviour does the work
		// either way, only the operand order differs.
		return 'id_token' === $oidc['claim_source_priority']
			? array_merge( $body, $claims )
			: array_merge( $claims, $body );
	}

	/**
	 * Read a field out of a decoded claim/attribute set, refusing (not
	 * coercing) anything but a string.
	 *
	 * Originally written for the UserInfo response body only; now also used
	 * for reading the (admin-configurable) nameid_claim and the optional
	 * `sid` claim off the verified, possibly UserInfo-merged claim set in
	 * complete_login(). Both call sites face the same failure mode
	 * OIDC_Token::require_string_claim() exists to close on the ID-token
	 * side: `json_decode()` can hand back an array, int, bool, float or null
	 * for any JSON key, and nothing about either response format constrains
	 * what a given key decodes to. That helper is `private` to OIDC_Token
	 * and shaped specifically around JWT claim sets, so this is a small
	 * local guard rather than reused code — dragging OIDC_Token into
	 * validating UserInfo bodies (or vice versa) would give it a role it
	 * should not have.
	 *
	 * @since 3.0.0
	 *
	 * @param array  $data The decoded UserInfo body, or a verified claim set.
	 * @param string $key  Field name to read.
	 *
	 * @return string The field's value, or '' if absent or null.
	 *
	 * @throws \RuntimeException If the field is present and not a string.
	 */
	private function require_string_field( array $data, string $key ): string {
		if ( ! array_key_exists( $key, $data ) || null === $data[ $key ] ) {
			return '';
		}

		if ( ! is_string( $data[ $key ] ) ) {
			// A distinct message from the sub-mismatch check below: this is
			// a malformed field, not (necessarily) evidence of a
			// substituted profile, and an admin reading the log should not
			// have to guess which of the two actually happened.
			throw new \RuntimeException(
				sprintf(
					/* translators: %s: the field name, e.g. "sub" */
					esc_html__( 'The identity provider returned an unexpected type for its "%s" field.', 'open-access-sso' ),
					esc_html( $key )
				)
			);
		}

		return $data[ $key ];
	}

	/**
	 * Read a claim that must not be array/object-shaped, coercing any
	 * scalar (string, int, float, bool) to a string. Used ONLY for `sid`.
	 *
	 * Deliberately less strict than require_string_field(), and on
	 * purpose: the two claims this class reads by name play different
	 * roles, and treating them identically over-corrected in the other
	 * direction.
	 *
	 * `nameid_claim` (admin-configurable, defaults to `sub`) is the
	 * IDENTITY claim — it is what Login_Handler::find_existing_user() keys
	 * account matching on — so it stays exact-string-or-refuse via
	 * require_string_field(). An earlier decision on this branch already
	 * established that `1` and `"1"` must not be accepted as the same
	 * subject (see OIDC_Token::validate_claims()'s `sub` handling): a
	 * provider whose identity claim is numeric being refused is the
	 * correct, consistent outcome, not a bug.
	 *
	 * `sid` is only a CORRELATION HINT for RP-initiated logout
	 * (id_token_hint / session bookkeeping) — nothing keys account
	 * identity on it. A scalar carries none of the identity-collision
	 * hazard require_string_field() exists to close for nameid_claim: no
	 * scalar can collapse two distinct subjects onto the same string the
	 * way an array-valued claim's "Array" cast could. Refusing only
	 * is_array()/is_object() here (not every non-string type) is what
	 * keeps a provider that emits `sid` as a JSON number — observed from
	 * NetIQ Access Manager — logging in normally instead of failing every
	 * login over a claim this site does not use for identity at all.
	 *
	 * @since 3.0.0
	 *
	 * @param array  $claims Verified claim set.
	 * @param string $key    Claim name to read. Only ever 'sid' today.
	 *
	 * @return string The claim value, coerced to a string; '' if absent or null.
	 *
	 * @throws \RuntimeException If the claim is an array or object.
	 */
	private function require_scalar_field( array $claims, string $key ): string {
		if ( ! array_key_exists( $key, $claims ) || null === $claims[ $key ] ) {
			return '';
		}

		$value = $claims[ $key ];

		if ( is_array( $value ) || is_object( $value ) ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: %s: the claim name, e.g. "sid" */
					esc_html__( 'The identity provider returned an unexpected type for its "%s" field.', 'open-access-sso' ),
					esc_html( $key )
				)
			);
		}

		return (string) $value;
	}

	/**
	 * Convert OIDC claims into the attribute shape Attribute_Mapper expects.
	 *
	 * Attribute_Mapper::map() already handles both arrays and scalars
	 * (`is_array( $value ) ? reset( $value ) : $value`), so this adapter is
	 * near-identity: every claim becomes attribute-name => array of string
	 * values, matching the shape SAML_SP already returns. The one real
	 * piece of work is flattening — a list (`groups: [...]`) stays a
	 * multi-valued attribute, but a nested object (`address: {locality,
	 * country}`) has no scalar/list shape a mapping rule could reference,
	 * so it flattens to dot-notated keys (`address.locality`) instead.
	 *
	 * @since 3.0.0
	 *
	 * @param array  $claims   Verified (and possibly UserInfo-merged) claims.
	 * @param string $idp_slug OP slug, for the collision diagnostic only.
	 *
	 * @return array<string, array<int, string>>
	 */
	private function claims_to_attributes( array $claims, string $idp_slug ): array {
		$attributes = array();

		foreach ( $claims as $name => $value ) {
			$this->flatten_claim( (string) $name, $value, $attributes, $idp_slug );
		}

		return $attributes;
	}

	/**
	 * Flatten one claim into $out, recursing into nested objects.
	 *
	 * @since 3.0.0
	 *
	 * @param string $key      Attribute name so far (dot-joined once nested).
	 * @param mixed  $value    The claim value at this key.
	 * @param array  $out      Accumulator, by reference.
	 * @param string $idp_slug OP slug, for the collision diagnostic only.
	 *
	 * @return void
	 */
	private function flatten_claim( string $key, $value, array &$out, string $idp_slug ): void {
		if ( is_scalar( $value ) || null === $value ) {
			$this->assign_attribute( $key, array( (string) $value ), $out, $idp_slug );
			return;
		}

		if ( ! is_array( $value ) ) {
			// Nothing sane to map (e.g. a resource, though claims are
			// JSON-decoded so this cannot actually occur) — drop it rather
			// than guess.
			return;
		}

		// A plain list of scalars is a multi-valued attribute (`groups`).
		// Anything else — an associative array, or a list containing
		// non-scalars — is an object and flattens to dot notation instead.
		//
		// Not array_is_list(): it is native PHP 8.1+ (this plugin's own PHP
		// floor, so it is always actually available at runtime), but
		// WordPress core only ships a polyfill for it from 6.5 onward — and
		// this plugin's `Requires at least` is 6.0. Plugin Check flags the
		// call against that WP-version compatibility table regardless of
		// the PHP floor, so the inline equivalent avoids the false
		// "needs WP 6.5" finding without raising `Requires at least`.
		$is_list = array() === $value || array_keys( $value ) === range( 0, count( $value ) - 1 );

		if ( $is_list ) {
			$scalars = array_filter( $value, 'is_scalar' );

			if ( count( $scalars ) === count( $value ) ) {
				$this->assign_attribute( $key, array_values( array_map( 'strval', $value ) ), $out, $idp_slug );
				return;
			}
		}

		foreach ( $value as $sub_key => $sub_value ) {
			$this->flatten_claim( $key . '.' . $sub_key, $sub_value, $out, $idp_slug );
		}
	}

	/**
	 * Write one flattened attribute, first-claim-wins on a dot-notation
	 * collision.
	 *
	 * Two independent claim names can flatten to the same attribute key —
	 * e.g. a literal `"address.locality"` claim alongside a nested
	 * `"address": { "locality": ... }` object. Neither source is
	 * attacker-forgeable (both are authenticated as coming from the same
	 * provider payload), so this is a data-integrity and diagnosability
	 * problem, not a security one. But it is a real one: an admin's role-
	 * or attribute-mapping rule could be reading either name, and
	 * "whichever the provider happened to list later wins" is not a
	 * behaviour anyone can reason about or reproduce.
	 *
	 * The trade-off made here, deliberately: keep the FIRST value seen
	 * (deterministic, tied to claim order rather than an arbitrary "last
	 * wins") and report that a collision happened, via
	 * report_attribute_collision() — which logs the claim NAME only, never
	 * either value, and rate-limits the write (see its own docblock for
	 * why that matters here specifically), so an admin whose mapping rule
	 * mysteriously stops matching has somewhere to look without that trail
	 * itself becoming a liability.
	 *
	 * @since 3.0.0
	 *
	 * @param string $key      The flattened attribute name.
	 * @param array  $values   The values to store, if $key is not already taken.
	 * @param array  $out      Accumulator, by reference.
	 * @param string $idp_slug OP slug, for the log entry.
	 *
	 * @return void
	 */
	private function assign_attribute( string $key, array $values, array &$out, string $idp_slug ): void {
		if ( array_key_exists( $key, $out ) ) {
			$this->report_attribute_collision( $idp_slug, $key );
			return;
		}

		$out[ $key ] = $values;
	}

	/**
	 * Report a claim-flattening collision, at most once per (idp_slug,
	 * attribute) pair per ATTRIBUTE_COLLISION_REPORT_TTL.
	 *
	 * Modelled on SAML_SP::record_decrypt_failure()'s rate-limited,
	 * transient-backed forced write, and for the same reason: the write
	 * must be forced past debug_mode — Debug_Logger's own docblock reserves
	 * $force for "rare, bounded events", and on a managed host running with
	 * debug_mode off an unforced entry would never be seen at all, which
	 * defeats the point of logging it.
	 *
	 * Unlike that method, there is no burst threshold to cross first: a
	 * same-provider collision recurs on every login by every affected user,
	 * indefinitely, so the FIRST occurrence already carries the entire
	 * diagnostic value and every one after it repeats the same fact. Without
	 * this gate, force-writing on every login would (a) cost an
	 * update_option() write per login for a fact already known, and worse,
	 * (b) cycle Debug_Logger's shared, unrotated 200-entry FIFO buffer
	 * (no per-event-type quota) within hours at any real volume — evicting
	 * forced entries like oidc_op_error and oidc_token_exchange_failed that
	 * an admin needs far more when something is actually broken.
	 *
	 * The transient key is a hash of both slug and attribute (not
	 * sanitize_key(), which strips '.' and would collapse distinct dotted
	 * attribute names) so an arbitrarily long or oddly-shaped attribute name
	 * can never produce an invalid or colliding transient key.
	 *
	 * @since 3.0.0
	 *
	 * @param string $idp_slug  OP slug.
	 * @param string $attribute The flattened attribute name that collided.
	 *
	 * @return void
	 */
	private function report_attribute_collision( string $idp_slug, string $attribute ): void {
		$key = 'oasso_oidc_attrcol_' . hash( 'sha256', $idp_slug . '|' . $attribute );

		if ( false !== get_transient( $key ) ) {
			return;
		}

		set_transient( $key, true, self::ATTRIBUTE_COLLISION_REPORT_TTL );

		Debug_Logger::log(
			'oidc_attribute_collision',
			'Two claims flattened to the same attribute name; kept the first value. Further occurrences of this same collision are suppressed for ' . self::ATTRIBUTE_COLLISION_REPORT_TTL . ' seconds.',
			array(
				'idp_slug'  => $idp_slug,
				'attribute' => $attribute,
			),
			true
		);
	}

	/**
	 * Build the RP-initiated logout redirect.
	 *
	 * Mirrors SAML_SP's SP-initiated SLO, but on the OIDC contract: an OP
	 * that publishes no `end_session_endpoint` is not a configuration
	 * error, so this returns an empty array rather than throwing — see the
	 * empty-array branch documented on {@see Protocol_Engine::start_logout()}.
	 * SAML's engine instead throws when its IdP has no SLO URL configured;
	 * both are contract-legal and Login_Handler must cope with either.
	 *
	 * This still throws for a configuration that IS unusable — a
	 * non-HTTPS end_session_endpoint — because that is not "logout
	 * unavailable", it is "logout misconfigured".
	 *
	 * @since 3.0.0
	 *
	 * @param string $idp_slug OP slug.
	 * @param array  $session  {
	 *     Session context.
	 *
	 *     @type string $id_token    The ID token issued at login, used only
	 *                               as the (optional, per spec) id_token_hint.
	 *     @type string $relay_state URL to return to after the OP ends its
	 *                               session, sent as post_logout_redirect_uri.
	 * }
	 *
	 * @return array {binding, url, form, request_id}, or array() when the
	 *               OP offers no end_session_endpoint.
	 *
	 * @throws \RuntimeException If the configured end_session_endpoint is
	 *                           not HTTPS.
	 */
	public function start_logout( string $idp_slug, array $session ): array {
		$oidc = $this->load_oidc_config( $idp_slug );

		// Not an error: plenty of OPs offer no RP-initiated logout, and
		// WordPress must still be able to end the user's local session.
		if ( '' === $oidc['end_session_endpoint'] ) {
			return array();
		}

		OIDC_Discovery::assert_https( $oidc['end_session_endpoint'], 'end_session_endpoint' );

		$state = $this->random_token();
		$args  = array( 'state' => $state );

		$id_token = (string) ( $session['id_token'] ?? '' );

		// Optional per spec (OpenID Connect RP-Initiated Logout 1.0): some
		// OPs simply ask the user to confirm which session to end when no
		// hint is supplied, so a missing token must not block the redirect.
		if ( '' !== $id_token ) {
			$args['id_token_hint'] = $id_token;
		}

		$relay_state = (string) ( $session['relay_state'] ?? '' );

		if ( '' !== $relay_state ) {
			$args['post_logout_redirect_uri'] = $relay_state;
		}

		return array(
			'binding'    => 'redirect',
			'url'        => $this->build_endpoint_url( $oidc['end_session_endpoint'], $args ),
			'form'       => '',
			'request_id' => $state,
		);
	}

	/**
	 * Validate an inbound logout response.
	 *
	 * Stub for Task 15.
	 *
	 * @since 3.0.0
	 *
	 * @param string $idp_slug OP slug.
	 * @param array  $request  Normalised request parameters.
	 *
	 * @return bool
	 */
	public function complete_logout( string $idp_slug, array $request ): bool {
		return true;
	}
}

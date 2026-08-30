<?php
/**
 * JWS parsing, the algorithm allowlist, ID token signature verification,
 * and post-signature OIDC claim validation (issuer, audience, expiry,
 * nonce, replay).
 *
 * Signature verification proves who minted a token; claim validation
 * proves it was minted for this client, recently, and in response to
 * the login this site started. Both live here, but they are separate
 * concerns — validate_claims() never re-touches the signature, and
 * verify_signature() knows nothing about issuer/audience/nonce.
 *
 * Deliberately holds no WordPress state and makes no HTTP calls, so it
 * can be tested adversarially in isolation. That isolation is the point:
 * this is the file an attacker most wants to be wrong.
 *
 * @package OpenAccessSSO
 * @since   3.0.0
 */

namespace OpenAccessSSO; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedNamespaceFound -- OpenAccessSSO is the plugin's unique namespace.

use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Crypt\RSA;

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class OIDC_Token
 *
 * @since 3.0.0
 */
class OIDC_Token {

	/**
	 * Signature algorithms this plugin will verify.
	 *
	 * Asymmetric only. There is deliberately no HMAC and no `none`
	 * implementation anywhere in this class — not a check that rejects
	 * them, but no code path that could reach them. That is what makes
	 * algorithm confusion structurally impossible rather than merely
	 * guarded against.
	 *
	 * @since 3.0.0
	 * @var string[]
	 */
	public const ALLOWED_ALGORITHMS = array(
		'RS256', 'RS384', 'RS512',
		'PS256', 'PS384', 'PS512',
		'ES256', 'ES384', 'ES512',
	);

	/**
	 * Hash per algorithm suffix.
	 *
	 * @since 3.0.0
	 * @var array<string, string>
	 */
	private const HASHES = array( '256' => 'sha256', '384' => 'sha384', '512' => 'sha512' );

	/**
	 * Exact signature length and required curve per ES* algorithm.
	 *
	 * RFC 7518 §3.4 fixes an ES* JWS signature at exactly 2 * (curve field
	 * size), not merely "even". phpseclib's IEEE signature loader only
	 * requires an even-length string and splits it in half, so accepting
	 * anything else would mean: (a) equally zero-padding both halves of a
	 * genuine signature produces a distinct, still-valid token string
	 * (malleability); (b) an oversized signature builds two huge
	 * BigIntegers before phpseclib's own range check rejects them
	 * (unauthenticated memory amplification); and (c) since the curve
	 * comes from the KEY and the hash comes from `alg`, a same-field-size
	 * curve such as secp256k1 would verify an ES256 token — the length
	 * alone does not prove the curve. Both checks below close all three.
	 *
	 * @since 3.0.0
	 * @var array<string, array{curve: string, length: int}>
	 */
	private const EC_PARAMS = array(
		'ES256' => array( 'curve' => 'secp256r1', 'length' => 64 ),
		'ES384' => array( 'curve' => 'secp384r1', 'length' => 96 ),
		'ES512' => array( 'curve' => 'secp521r1', 'length' => 132 ),
	);

	/**
	 * Decode a compact JWS without verifying anything.
	 *
	 * @since 3.0.0
	 *
	 * @param string $jws The compact serialization.
	 *
	 * @return array{header:array,payload:array,signing_input:string,signature:string}
	 *
	 * @throws \RuntimeException If the token is not a well-formed compact JWS.
	 */
	public static function decode_segments( string $jws ): array {
		$segments = explode( '.', $jws );

		// Five segments is a JWE. Say so plainly — a "malformed token"
		// error would send an administrator hunting the wrong problem.
		if ( 5 === count( $segments ) ) {
			throw new \RuntimeException(
				esc_html__( 'This provider sent an encrypted (JWE) ID token, which is not supported. Configure it to send a signed ID token instead.', 'open-access-sso' )
			);
		}

		if ( 3 !== count( $segments ) ) {
			throw new \RuntimeException( esc_html__( 'The ID token is not a well-formed JWT.', 'open-access-sso' ) );
		}

		[ $header_b64, $payload_b64, $signature_b64 ] = $segments;

		$header    = self::decode_json_segment( $header_b64, __( 'header', 'open-access-sso' ) );
		$payload   = self::decode_json_segment( $payload_b64, __( 'payload', 'open-access-sso' ) );
		$signature = self::base64url_decode( $signature_b64 );

		if ( null === $signature ) {
			throw new \RuntimeException( esc_html__( 'The ID token signature is not valid base64url.', 'open-access-sso' ) );
		}

		return array(
			'header'        => $header,
			'payload'       => $payload,
			'signing_input' => $header_b64 . '.' . $payload_b64,
			'signature'     => $signature,
		);
	}

	/**
	 * Verify a compact JWS against a JWK.
	 *
	 * @since 3.0.0
	 *
	 * @param string $jws          The compact serialization.
	 * @param array  $jwk          The JWK to verify against.
	 * @param string $expected_alg Optional pinned algorithm.
	 *
	 * @return array The verified payload claims.
	 *
	 * @throws \RuntimeException On any parsing, algorithm or signature failure.
	 */
	public static function verify_signature( string $jws, array $jwk, string $expected_alg = '' ): array {
		$parts = self::decode_segments( $jws );

		// RFC 7515 §4.1.11: a `crit` header MUST cause rejection unless the
		// verifier understands every parameter it names. This class
		// understands none, so any `crit` header at all is refused —
		// simpler and stricter than maintaining a list to check it against.
		if ( array_key_exists( 'crit', $parts['header'] ) ) {
			throw new \RuntimeException(
				esc_html__( 'The ID token declares a critical header extension that this plugin does not support.', 'open-access-sso' )
			);
		}

		$alg = isset( $parts['header']['alg'] ) && is_string( $parts['header']['alg'] )
			? $parts['header']['alg']
			: '';

		if ( ! in_array( $alg, self::ALLOWED_ALGORITHMS, true ) ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: %s: the algorithm named in the token header */
					esc_html__( 'Unsupported ID token signature algorithm "%s".', 'open-access-sso' ),
					esc_html( '' !== $alg ? $alg : 'none' )
				)
			);
		}

		if ( '' !== $expected_alg && ! hash_equals( $expected_alg, $alg ) ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: 1: configured algorithm, 2: algorithm in the token */
					esc_html__( 'This provider is pinned to signature algorithm %1$s but the token used %2$s.', 'open-access-sso' ),
					esc_html( $expected_alg ),
					esc_html( $alg )
				)
			);
		}

		$family = substr( $alg, 0, 2 );
		$suffix = substr( $alg, 2 );

		// Every current ALLOWED_ALGORITHMS entry has a matching HASHES (and,
		// for ES*, EC_PARAMS) entry, so this is not reachable today. It
		// guards the allowlist against itself: that constant is exactly
		// what a future contributor extends (e.g. adding ES256K or EdDSA),
		// and without this check doing so would fatal on an undefined array
		// key at the callback rather than fail cleanly here.
		if ( ! isset( self::HASHES[ $suffix ] ) || ( 'ES' === $family && ! isset( self::EC_PARAMS[ $alg ] ) ) ) {
			throw new \RuntimeException( esc_html__( 'The ID token signature could not be verified.', 'open-access-sso' ) );
		}

		$hash = self::HASHES[ $suffix ];

		if ( 'ES' === $family ) {
			// Enforce the exact signature length BEFORE the signature ever
			// reaches phpseclib and BEFORE the key is even loaded — see the
			// EC_PARAMS docblock. This is the check that keeps an oversized
			// signature from ever being handed to phpseclib at all.
			if ( strlen( $parts['signature'] ) !== self::EC_PARAMS[ $alg ]['length'] ) {
				throw new \RuntimeException(
					sprintf(
						/* translators: %s: the algorithm named in the token header */
						esc_html__( 'The ID token signature length does not match algorithm %s.', 'open-access-sso' ),
						esc_html( $alg )
					)
				);
			}
		}

		$key = self::load_key( $jwk );

		// The key type comes from the KEY, never from the token. An RS* alg
		// paired with an EC key is a category error, and resolving it
		// "helpfully" is exactly how confusion bugs happen.
		if ( 'ES' === $family ) {
			if ( ! $key instanceof EC\PublicKey ) {
				throw new \RuntimeException( esc_html__( 'The provider key type does not match the token signature algorithm.', 'open-access-sso' ) );
			}

			// The curve is likewise a property of the KEY, not the token —
			// but unlike RSA vs. EC, two different curves (e.g. secp256r1
			// and secp256k1) can share a field size and therefore a
			// signature length, so the length check above cannot catch a
			// curve substitution on its own.
			if ( self::EC_PARAMS[ $alg ]['curve'] !== $key->getCurve() ) {
				throw new \RuntimeException( esc_html__( 'The provider key curve does not match the token signature algorithm.', 'open-access-sso' ) );
			}

			try {
				// JWS ES* signatures are raw r||s, not ASN.1 DER — phpseclib
				// defaults to DER, so this format call is load-bearing.
				$verified = $key->withHash( $hash )
					->withSignatureFormat( 'IEEE' )
					->verify( $parts['signing_input'], $parts['signature'] );
			} catch ( \Throwable $e ) {
				// Never let a phpseclib-internal exception type escape the
				// documented @throws \RuntimeException contract — a caller
				// relying on that contract would otherwise get an uncaught
				// fatal instead of a clean login failure. The user-facing
				// message stays generic (it is not exposed to the browser),
				// but the cause is preserved as the previous exception: on
				// this project's managed host, the admin UI is the only
				// diagnostic surface, and a caller needs to be able to tell
				// "this was a forged signature" apart from "this was a
				// misconfiguration" (e.g. a key/algorithm mismatch) without
				// this class taking on any WordPress-side logging itself.
				// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- $e is the previous-exception argument (RuntimeException's 3rd constructor param, an object), never rendered as output; the string actually shown/logged is the esc_html__() call directly above it.
				throw new \RuntimeException( esc_html__( 'The ID token signature could not be verified.', 'open-access-sso' ), 0, $e );
			}
		} else {
			if ( ! $key instanceof RSA\PublicKey ) {
				throw new \RuntimeException( esc_html__( 'The provider key type does not match the token signature algorithm.', 'open-access-sso' ) );
			}

			$rsa = $key->withHash( $hash );

			$rsa = 'PS' === $family
				? $rsa->withPadding( RSA::SIGNATURE_PSS )->withMGFHash( $hash )
				: $rsa->withPadding( RSA::SIGNATURE_PKCS1 );

			try {
				$verified = $rsa->verify( $parts['signing_input'], $parts['signature'] );
			} catch ( \Throwable $e ) {
				// phpseclib throws \LengthException (a \LogicException, not
				// a \RuntimeException) when the modulus is too short for the
				// digest — e.g. RS512 under roughly 768 bits. That must not
				// escape as a fatal; from this class's contract it is simply
				// a verification failure. The user-facing message stays
				// generic, but the cause is preserved as the previous
				// exception — see the matching comment in the ES* branch
				// above for why that distinction matters here.
				// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- see the identical justification in the ES* branch above; $e is never rendered as output here either.
				throw new \RuntimeException( esc_html__( 'The ID token signature could not be verified.', 'open-access-sso' ), 0, $e );
			}
		}

		if ( true !== $verified ) {
			throw new \RuntimeException( esc_html__( 'The ID token signature could not be verified.', 'open-access-sso' ) );
		}

		return $parts['payload'];
	}

	/**
	 * Load a JWK into a phpseclib public key.
	 *
	 * @since 3.0.0
	 *
	 * @param array $jwk The JWK.
	 *
	 * @return RSA\PublicKey|EC\PublicKey
	 *
	 * @throws \RuntimeException If the key cannot be loaded.
	 */
	private static function load_key( array $jwk ) {
		// A shape check BEFORE handing the JWK to phpseclib, not just a
		// try/catch around it: a malformed JWK (missing crv/x/y, or no kty
		// at all) makes phpseclib's key loaders emit raw PHP warnings
		// ("Undefined property" on the stdClass it built) while trying to
		// read the missing fields, before it eventually throws. Warnings
		// are not \Throwable, so they are not caught below — and with
		// WP_DEBUG_DISPLAY on, they print directly into a response that may
		// already be mid-redirect. Rejecting the shape first means
		// phpseclib is never invoked with anything that could warn.
		self::assert_jwk_shape( $jwk );

		// phpseclib ships JWK format handlers for both RSA and EC, which is
		// why this needs no JWT library.
		try {
			$key = PublicKeyLoader::load( wp_json_encode( array( 'keys' => array( $jwk ) ) ) );
		} catch ( \Throwable $e ) {
			throw new \RuntimeException( esc_html__( 'The provider signing key could not be read.', 'open-access-sso' ) );
		}

		if ( ! $key instanceof RSA\PublicKey && ! $key instanceof EC\PublicKey ) {
			throw new \RuntimeException( esc_html__( 'The provider signing key is of an unsupported type.', 'open-access-sso' ) );
		}

		return $key;
	}

	/**
	 * Minimal shape check for a JWK, run before it is ever passed to
	 * phpseclib.
	 *
	 * This is deliberately not a full JWK validator — it only checks that
	 * the fields phpseclib's loader will unconditionally read are present,
	 * non-empty strings. An actually-invalid value (bad base64url, wrong
	 * curve name) still fails inside phpseclib, but as an exception, not a
	 * warning; see load_key().
	 *
	 * @since 3.0.0
	 *
	 * @param array $jwk The JWK.
	 *
	 * @throws \RuntimeException If the key type is unsupported or required fields are missing.
	 */
	private static function assert_jwk_shape( array $jwk ): void {
		$required_fields_by_type = array(
			'RSA' => array( 'n', 'e' ),
			'EC'  => array( 'crv', 'x', 'y' ),
		);

		$kty = $jwk['kty'] ?? null;

		if ( ! is_string( $kty ) || ! isset( $required_fields_by_type[ $kty ] ) ) {
			throw new \RuntimeException( esc_html__( 'The provider signing key is of an unsupported type.', 'open-access-sso' ) );
		}

		foreach ( $required_fields_by_type[ $kty ] as $field ) {
			if ( ! isset( $jwk[ $field ] ) || ! is_string( $jwk[ $field ] ) || '' === $jwk[ $field ] ) {
				throw new \RuntimeException( esc_html__( 'The provider signing key is missing required fields.', 'open-access-sso' ) );
			}
		}
	}

	/**
	 * Validate the OIDC claims of an already signature-verified token.
	 *
	 * verify_signature() proves who minted the token — that its bytes were
	 * signed by a key this provider controls. It proves nothing about
	 * whether the token was minted for *us*, minted *recently*, or minted
	 * *in response to the login this site started*. A perfectly and
	 * correctly signed token can still fail all three, and each one left
	 * open is a distinct way to accept a token that should be refused:
	 * a token meant for a different client at the same provider, a token
	 * captured and replayed long after it was issued, or a token swapped
	 * in from a different authorization attempt entirely. This method
	 * closes those gaps; it never re-touches the signature.
	 *
	 * Deliberately takes no WordPress config lookups of its own — every
	 * value that differs per IdP or per request arrives through $context,
	 * assembled by the caller. That keeps this class free of option reads
	 * and hooks, per its class docblock.
	 *
	 * @since 3.0.0
	 *
	 * @param array $claims  The verified payload, as returned by verify_signature().
	 * @param array $context {
	 *     Values the caller already knows about this IdP and this login attempt.
	 *
	 *     @type string $issuer     Expected `iss` (the configured OP issuer identifier).
	 *     @type string $client_id  This site's `client_id` at the OP.
	 *     @type string $nonce      The nonce this site sent in the authorization request, or ''.
	 *     @type int    $clock_skew Tolerance, in seconds, for exp/iat comparisons.
	 *     @type int    $max_age    Maximum acceptable token age in seconds, independent of exp.
	 *     @type string $idp_slug   The IdP slug, for caller-side error context (unused here).
	 * }
	 *
	 * @return void
	 *
	 * @throws \RuntimeException On any claim failure.
	 */
	public static function validate_claims( array $claims, array $context ): void {
		$now    = time();
		$skew   = max( 0, (int) ( $context['clock_skew'] ?? 120 ) );
		$issuer = untrailingslashit( (string) ( $context['issuer'] ?? '' ) );
		$client = (string) ( $context['client_id'] ?? '' );

		// iss — exact match against the configured provider. hash_equals()
		// is used throughout this method not for timing-safety (none of
		// these values are secret) but for consistency with the rest of
		// this file's identity comparisons, and because it never coerces
		// away leading-numeric-string surprises the way `==` would.
		if ( ! hash_equals( $issuer, untrailingslashit( self::require_string_claim( $claims, 'iss' ) ) ) ) {
			throw new \RuntimeException( esc_html__( 'The ID token issuer does not match this provider.', 'open-access-sso' ) );
		}

		// aud — the OIDC core spec allows a single string or an array of
		// strings; both are legal and the distinction is preserved (a
		// single-element array is NOT the same as a bare string for the
		// azp rule below). What is never legal is an element that isn't a
		// string — most obviously a nested array, which is exactly the
		// shape a hand-crafted payload would use to smuggle something past
		// a naive strval() cast.
		$aud_raw = $claims['aud'] ?? null;

		if ( is_string( $aud_raw ) ) {
			$audiences = array( $aud_raw );
		} elseif ( is_array( $aud_raw ) ) {
			$audiences = array();

			foreach ( $aud_raw as $entry ) {
				if ( ! is_string( $entry ) ) {
					throw new \RuntimeException( esc_html__( 'The ID token audience claim contains a value that is not a string.', 'open-access-sso' ) );
				}

				$audiences[] = $entry;
			}
		} elseif ( null === $aud_raw ) {
			$audiences = array();
		} else {
			// A bare int/bool/float aud — not a shape the spec permits at
			// all, so refuse it outright rather than letting it fall
			// through to "audience does not include this client".
			throw new \RuntimeException( esc_html__( 'The ID token audience claim is not the expected type.', 'open-access-sso' ) );
		}

		if ( ! in_array( $client, $audiences, true ) ) {
			throw new \RuntimeException( esc_html__( 'The ID token audience does not include this client.', 'open-access-sso' ) );
		}

		// azp — OIDC Core §3.1.3.7 has two separate rules this covers:
		//
		// Step 7: with several audiences, aud only proves we're *one of
		// the listed* recipients — which is also true of a token minted
		// for a different client that happens to share this provider and
		// list us alongside it. azp is the one claim that says which
		// client the token was actually minted for, so this plugin goes
		// further than the spec's SHOULD and requires it whenever aud is
		// multi-valued; its absence or mismatch here is exactly the
		// cross-client replay this check exists to close.
		//
		// Step 8: whenever azp is present at all — even with a single
		// audience, where step 7 wouldn't otherwise require it — the spec
		// says it SHOULD be checked against client_id. A single-audience
		// token that also carries an azp naming someone else is internally
		// inconsistent in a way nothing else here catches.
		$azp = self::require_string_claim( $claims, 'azp' );

		if ( count( $audiences ) > 1 ) {
			if ( '' === $azp || ! hash_equals( $client, $azp ) ) {
				throw new \RuntimeException( esc_html__( 'The ID token lists several audiences but its azp claim is missing or names a different client.', 'open-access-sso' ) );
			}
		} elseif ( '' !== $azp && ! hash_equals( $client, $azp ) ) {
			throw new \RuntimeException( esc_html__( 'The ID token azp claim names a different client than this one.', 'open-access-sso' ) );
		}

		// sub — everything downstream (account linking, role mapping) keys
		// on this, so it is held to a stricter rule than "scalar": it must
		// be a string, full stop. Coercing an int 1 and a bool true both
		// down to the string "1" would silently collapse two distinct
		// subjects onto one WordPress account, so those are refused here
		// rather than accepted as equivalent to the string "1". An empty
		// string is technically "present" but useless, so it is rejected
		// the same as a missing one.
		$sub = self::require_string_claim( $claims, 'sub' );

		if ( '' === trim( $sub ) ) {
			throw new \RuntimeException( esc_html__( 'The ID token carries no subject identifier.', 'open-access-sso' ) );
		}

		// exp — required. A token with no expiry is a permanent credential;
		// treat "absent" as a failure in its own right rather than letting
		// it fall through to a numeric comparison against null.
		if ( ! isset( $claims['exp'] ) || ! is_numeric( $claims['exp'] ) ) {
			throw new \RuntimeException( esc_html__( 'The ID token has no expiry.', 'open-access-sso' ) );
		}

		if ( (int) $claims['exp'] + $skew < $now ) {
			throw new \RuntimeException( esc_html__( 'The ID token has expired.', 'open-access-sso' ) );
		}

		// iat — required, must not be from the future beyond the skew
		// tolerance (a claim of that shape only makes sense as clock drift
		// or a forged claim, and either way it cannot be trusted).
		if ( ! isset( $claims['iat'] ) || ! is_numeric( $claims['iat'] ) ) {
			throw new \RuntimeException( esc_html__( 'The ID token has no issue time.', 'open-access-sso' ) );
		}

		$iat = (int) $claims['iat'];

		if ( $iat - $skew > $now ) {
			throw new \RuntimeException( esc_html__( 'The ID token was issued in the future.', 'open-access-sso' ) );
		}

		// Age, bounded independently of exp — the same reasoning as this
		// plugin's A4 SAML assertion-freshness fix. A signature stays valid
		// for as long as the key does, so exp is the *provider's* opinion
		// of freshness, set at issuance and outside this site's control.
		// max_age is *this site's* bound on how long a token may be
		// presented after it was minted, and it must be enforced
		// separately: an IdP that issues long-lived tokens (or an attacker
		// who captures one before exp) does not get to make that the SP's
		// problem too.
		$max_age = max( 0, (int) ( $context['max_age'] ?? 600 ) );

		if ( $max_age > 0 && ( $now - $iat ) > ( $max_age + $skew ) ) {
			throw new \RuntimeException( esc_html__( 'The ID token is too old to be accepted.', 'open-access-sso' ) );
		}

		// nonce — binds this token to the specific authorization request
		// this site started, defeating token-substitution across logins.
		// Only enforced when this site actually sent one; a provider config
		// that never requests a nonce has nothing here to check against.
		$expected_nonce = (string) ( $context['nonce'] ?? '' );

		if ( '' !== $expected_nonce ) {
			$actual_nonce = self::require_string_claim( $claims, 'nonce' );

			if ( '' === $actual_nonce || ! hash_equals( $expected_nonce, $actual_nonce ) ) {
				throw new \RuntimeException( esc_html__( 'The ID token nonce does not match this login attempt.', 'open-access-sso' ) );
			}
		}

		// jti — single-use replay protection, reusing the SAML engine's
		// existing Replay_Store rather than standing up a second replay
		// concept. Optional per the spec: only enforced when the provider
		// actually sends one. TTL is derived from the token's own
		// remaining lifetime (already validated above), floored at 60s so
		// a token expiring in the next instant still gets a store entry
		// worth having.
		$jti = self::require_string_claim( $claims, 'jti' );

		if ( '' !== $jti ) {
			$ttl = max( 60, (int) $claims['exp'] + $skew - $now );

			if ( ! Replay_Store::consume( 'oidc:' . $jti, $ttl ) ) {
				throw new \RuntimeException( esc_html__( 'This ID token has already been used.', 'open-access-sso' ) );
			}
		}
	}

	/**
	 * Read a claim that must be a string when present, refusing any other
	 * shape outright rather than coercing it.
	 *
	 * `json_decode( $raw, true )` can hand back an array, int, float, bool,
	 * or null for any claim name at all — nothing about the JWT format
	 * constrains what a claim value decodes to. A bare `(string)` cast on
	 * such a value is unsafe two different ways: on an array it emits a
	 * PHP "Array to string conversion" warning — a log-noise vector on
	 * this unauthenticated callback, and with `WP_DEBUG_DISPLAY` on, one
	 * that prints before headers and breaks the callback's redirect — and
	 * on a scalar like `1` or `true` it silently coerces distinct values
	 * down to the same string ("1"), which for an identity claim like
	 * `sub` means two different subjects collapsing onto one WordPress
	 * account. Every claim this method treats as a string goes through
	 * here instead of a cast, so that failure mode does not exist.
	 *
	 * @since 3.0.0
	 *
	 * @param array  $claims The claim set.
	 * @param string $key    Claim name to read.
	 *
	 * @return string The claim value, or '' if the claim is absent or null.
	 *
	 * @throws \RuntimeException If the claim is present and not a string.
	 */
	private static function require_string_claim( array $claims, string $key ): string {
		if ( ! array_key_exists( $key, $claims ) || null === $claims[ $key ] ) {
			return '';
		}

		if ( ! is_string( $claims[ $key ] ) ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: %s: the claim name, e.g. "sub" */
					esc_html__( 'The ID token "%s" claim is not the expected type.', 'open-access-sso' ),
					esc_html( $key )
				)
			);
		}

		return $claims[ $key ];
	}

	/**
	 * @since 3.0.0
	 *
	 * @param string $segment Base64url segment.
	 * @param string $label   Which segment, for the error message.
	 *
	 * @return array
	 *
	 * @throws \RuntimeException If the segment is not base64url-encoded JSON.
	 */
	private static function decode_json_segment( string $segment, string $label ): array {
		$raw = self::base64url_decode( $segment );

		if ( null === $raw ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: %s: 'header' or 'payload' */
					esc_html__( 'The ID token %s is not valid base64url.', 'open-access-sso' ),
					esc_html( $label )
				)
			);
		}

		$decoded = json_decode( $raw, true );

		if ( ! is_array( $decoded ) ) {
			throw new \RuntimeException(
				sprintf(
					/* translators: %s: 'header' or 'payload' */
					esc_html__( 'The ID token %s is not valid JSON.', 'open-access-sso' ),
					esc_html( $label )
				)
			);
		}

		return $decoded;
	}

	/**
	 * Strict, canonical base64url decode.
	 *
	 * "Strict" here means more than rejecting standard-base64 characters:
	 * it means exactly one input string decodes to any given byte string.
	 * Two gaps would otherwise let a second, non-canonical token string
	 * decode to the same bytes as a genuine one — the docblock's stated
	 * reason for this method to exist in the first place:
	 *
	 * - `base64_decode()` ignores unused padding bits in the final
	 *   character, so e.g. "QQ" and "QR" both decode to the same byte.
	 * - Without the `D` modifier, `$` in the character-class regex matches
	 *   before a trailing newline, so a segment with an appended "\n"
	 *   would pass the character check and then survive base64_decode()
	 *   too, when its length is otherwise valid.
	 *
	 * Both are closed by the same fix: after decoding, re-encode the
	 * result and require it to match the input exactly. Only the one
	 * canonical encoding of any byte string can round-trip that way.
	 *
	 * @since 3.0.0
	 *
	 * @param string $data The segment.
	 *
	 * @return string|null Decoded bytes, or null if not canonical base64url.
	 */
	public static function base64url_decode( string $data ): ?string {
		if ( '' === $data ) {
			return '';
		}

		// The `D` modifier is required — see the docblock above.
		if ( 1 !== preg_match( '/^[A-Za-z0-9_-]+$/D', $data ) ) {
			return null;
		}

		// A base64 group with exactly one leftover character encodes no
		// whole byte and is not a valid length at all; reject it
		// explicitly rather than relying on base64_decode()'s handling of
		// an input this malformed.
		if ( 1 === strlen( $data ) % 4 ) {
			return null;
		}

		$padded = strtr( $data, '-_', '+/' ) . str_repeat( '=', ( 4 - ( strlen( $data ) % 4 ) ) % 4 );
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Required for the JWS wire format.
		$raw    = base64_decode( $padded, true );

		if ( false === $raw ) {
			return null;
		}

		// Canonical round-trip — see the docblock above.
		if ( self::base64url_encode( $raw ) !== $data ) {
			return null;
		}

		return $raw;
	}

	/**
	 * Base64url encode without padding.
	 *
	 * @since 3.0.0
	 *
	 * @param string $data Raw bytes.
	 *
	 * @return string
	 */
	public static function base64url_encode( string $data ): string {
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Required for the JWS wire format.
		return rtrim( strtr( base64_encode( $data ), '+/', '-_' ), '=' );
	}
}

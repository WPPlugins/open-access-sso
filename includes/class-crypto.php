<?php
/**
 * Symmetric encryption helper for at-rest secrets.
 *
 * Uses libsodium's XSalsa20-Poly1305 (sodium_crypto_secretbox) with a key
 * derived from WordPress's AUTH_KEY salt. A database dump alone is not
 * enough to recover plaintext; the attacker also needs wp-config.php.
 *
 * @package OpenAccessSSO
 * @since   1.4.9
 */

namespace OpenAccessSSO; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedNamespaceFound -- OpenAccessSSO is the plugin's unique namespace (a valid prefix per the WP plugin guidelines).

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Crypto
 *
 * Static encrypt/decrypt helpers. Ciphertext is tagged with a version
 * prefix (`ossa$v1$`) so {@see is_encrypted()} can distinguish encrypted
 * values from legacy plaintext and the format can evolve without guessing.
 *
 * @since 1.4.9
 */
class Crypto {

	/**
	 * Version tag prepended to every ciphertext. Lets us recognise already-
	 * encrypted values and evolve the format without ambiguity.
	 */
	const PREFIX = 'ossa$v1$';

	/**
	 * Derive a 32-byte key from WordPress salts.
	 *
	 * HKDF over AUTH_KEY + AUTH_SALT keeps the key unique per site and
	 * independent of the stored option blobs. If an admin rotates those
	 * salts, previously-encrypted values stop decrypting — the caller
	 * surfaces a notice telling them to re-enter the affected secret.
	 *
	 * @since 1.4.9
	 *
	 * @return string 32-byte raw key.
	 */
	private static function key(): string {
		$material = ( defined( 'AUTH_KEY' ) ? AUTH_KEY : '' )
			. ( defined( 'AUTH_SALT' ) ? AUTH_SALT : '' );

		if ( '' === $material ) {
			// Fallback for environments (and unit tests) where the salts
			// aren't defined. wp_salt() still returns a stable per-site value.
			$material = function_exists( 'wp_salt' ) ? wp_salt( 'auth' ) : 'oasso-fallback';
		}

		return hash_hkdf( 'sha256', $material, 32, 'oasso-at-rest-secret' );
	}

	/**
	 * Encrypt a string. Returns the ciphertext with version prefix and
	 * base64-encoded body; safe to store in wp_options.
	 *
	 * An empty input returns an empty string unchanged — nothing to protect.
	 *
	 * @since 1.4.9
	 *
	 * @param string $plaintext The value to encrypt.
	 * @return string Ciphertext or '' when input was '' (or on error).
	 */
	public static function encrypt( string $plaintext ): string {
		if ( '' === $plaintext ) {
			return '';
		}

		if ( self::is_encrypted( $plaintext ) ) {
			// Already encrypted — don't double-wrap.
			return $plaintext;
		}

		if ( ! function_exists( 'sodium_crypto_secretbox' ) ) {
			return $plaintext;
		}

		$nonce      = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		$ciphertext = sodium_crypto_secretbox( $plaintext, $nonce, self::key() );

		return self::PREFIX . base64_encode( $nonce . $ciphertext );
	}

	/**
	 * Decrypt a value produced by {@see encrypt()}.
	 *
	 * Returns the original plaintext on success, null on MAC failure
	 * (wrong key, tampered data) or malformed input. Values that lack the
	 * version prefix are passed through unchanged so legacy plaintext
	 * round-trips cleanly.
	 *
	 * @since 1.4.9
	 *
	 * @param string $ciphertext Value from storage.
	 * @return string|null Plaintext, or null if authentication failed.
	 */
	public static function decrypt( string $ciphertext ): ?string {
		if ( '' === $ciphertext ) {
			return '';
		}

		if ( ! self::is_encrypted( $ciphertext ) ) {
			return $ciphertext;
		}

		if ( ! function_exists( 'sodium_crypto_secretbox_open' ) ) {
			return null;
		}

		$body = base64_decode( substr( $ciphertext, strlen( self::PREFIX ) ), true );
		if ( false === $body || strlen( $body ) < SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ) {
			return null;
		}

		$nonce = substr( $body, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		$ct    = substr( $body, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );

		$plaintext = sodium_crypto_secretbox_open( $ct, $nonce, self::key() );

		return false === $plaintext ? null : $plaintext;
	}

	/**
	 * Check whether a value is in this module's ciphertext format.
	 *
	 * @since 1.4.9
	 *
	 * @param string $value Value to inspect.
	 * @return bool
	 */
	public static function is_encrypted( string $value ): bool {
		return 0 === strncmp( $value, self::PREFIX, strlen( self::PREFIX ) );
	}
}

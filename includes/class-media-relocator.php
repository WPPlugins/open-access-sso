<?php
/**
 * Media Relocator (A3, CWE-284).
 *
 * Owns the physical movement of protected attachments' files between the
 * public uploads tree and per-attachment unguessable directories under
 * uploads/oasso-private/. Deliberately knows nothing about serving or UI —
 * Media_Restriction consumes this class.
 *
 * Path model (fail-secure, spec §4): core meta (_wp_attached_file,
 * metadata['file']) always keeps the canonical ORIGINAL path. The real
 * location is derived from the _oasso_token postmeta via filters that only
 * run while the plugin is active — so with the plugin off, core emits dead
 * canonical URLs (404) instead of broadcasting the secret location.
 *
 * @package OpenAccessSSO
 * @since   2.4.0
 */

namespace OpenAccessSSO; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedNamespaceFound -- plugin namespace.

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Media_Relocator
 *
 * @since 2.4.0
 */
class Media_Relocator {

	/**
	 * Name of the private (relocated-media) uploads subdirectory.
	 *
	 * Sibling of oasso-protected/ on purpose: that dir is served under the
	 * weaker DIRECTORY policy; relocated attachments are governed by their
	 * parent post's policy. Mixing trees would swap policies (spec §4).
	 *
	 * @since 2.4.0
	 * @var string
	 */
	public const PRIVATE_DIR = 'oasso-private';

	/**
	 * Postmeta key holding the relocation token. Presence = "is relocated".
	 *
	 * @since 2.4.0
	 * @var string
	 */
	public const TOKEN_META = '_oasso_token';

	/**
	 * Lock TTL in seconds — a crashed holder's lock becomes reclaimable.
	 *
	 * @since 2.4.0
	 * @var int
	 */
	private const LOCK_TTL = 300;

	/**
	 * Option holding persistent relocation-failure alerts, keyed by
	 * attachment ID (mirrors the A2 cert-pin alert pattern). Values carry
	 * ONLY token-free fields: canonical path, error code/class, timestamp.
	 *
	 * @since 2.4.0
	 */
	public const ALERTS_OPTION = 'oasso_media_relocation_alerts';

	/**
	 * Absolute path of the private root (no trailing slash).
	 *
	 * @since 2.4.0
	 * @return string
	 */
	public static function private_root(): string {
		$upload_dir = wp_upload_dir();
		return trailingslashit( $upload_dir['basedir'] ) . self::PRIVATE_DIR;
	}

	/**
	 * Absolute path of a token directory (no trailing slash).
	 *
	 * @since 2.4.0
	 * @param string $token Relocation token (32 hex chars).
	 * @return string
	 */
	public static function token_dir( string $token ): string {
		return self::private_root() . '/' . $token;
	}

	/**
	 * Generate a fresh 128-bit relocation token.
	 *
	 * @since 2.4.0
	 * @return string 32 lowercase hex chars.
	 */
	public static function generate_token(): string {
		return bin2hex( random_bytes( 16 ) );
	}

	/**
	 * Create the private root with a dual-syntax deny-all .htaccess and an
	 * index.php stub. Idempotent; always rewrites the .htaccess so upgrades
	 * refresh stale single-syntax files.
	 *
	 * @since 2.4.0
	 * @return bool True when the directory exists and stubs are in place.
	 */
	public static function ensure_private_root(): bool {
		$root = self::private_root();

		if ( ! wp_mkdir_p( $root ) ) {
			return false;
		}

		// Apache 2.4 syntax first; 2.2 fallback for hosts without authz_core.
		// On .htaccess-inert servers (nginx) this is defense-in-depth only —
		// the primary control is the per-file 128-bit directory name.
		$htaccess = "# Open Access SSO — deny all direct access to relocated media.\n"
			. "<IfModule mod_authz_core.c>\n\tRequire all denied\n</IfModule>\n"
			. "<IfModule !mod_authz_core.c>\n\tDeny from all\n</IfModule>\n"
			. "Options -Indexes\n";
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		file_put_contents( $root . '/.htaccess', $htaccess );

		if ( ! file_exists( $root . '/index.php' ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			file_put_contents( $root . '/index.php', "<?php\n// Silence is golden.\n" );
		}

		return true;
	}

	/**
	 * Whether an attachment is currently relocated.
	 *
	 * @since 2.4.0
	 * @param int $attachment_id Attachment post ID.
	 * @return bool
	 */
	public static function is_relocated( int $attachment_id ): bool {
		return '' !== (string) get_post_meta( $attachment_id, self::TOKEN_META, true );
	}

	/**
	 * Stored token for an attachment ('' when not relocated).
	 *
	 * @since 2.4.0
	 * @param int $attachment_id Attachment post ID.
	 * @return string
	 */
	public static function get_token( int $attachment_id ): string {
		return (string) get_post_meta( $attachment_id, self::TOKEN_META, true );
	}

	/**
	 * Collect every uploads-relative file path belonging to an attachment:
	 * main file, every registered size, the big-image original, and the
	 * image editor's backup sizes (_wp_attachment_backup_sizes) — core
	 * treats all of these as the attachment's file set; leaving any behind
	 * would leave protected bytes at a public URL (spec §4).
	 *
	 * All variant basenames are resolved against the MAIN file's directory
	 * (WP stores sizes as dir-relative basenames).
	 *
	 * @since 2.4.0
	 * @param int $attachment_id Attachment post ID.
	 * @return string[] Uploads-relative paths, main file first, deduplicated.
	 */
	public static function get_family_files( int $attachment_id ): array {
		$upload_dir = wp_upload_dir();
		$basedir    = trailingslashit( $upload_dir['basedir'] );

		$rel = (string) get_post_meta( $attachment_id, '_wp_attached_file', true );
		$attached = '' !== $rel ? $basedir . $rel : '';
		if ( '' === $attached ) {
			return array();
		}

		// Normalise the main path to uploads-relative.
		$main = str_starts_with( $attached, $basedir )
			? substr( $attached, strlen( $basedir ) )
			: $attached;
		$dir  = dirname( $main );
		$dir  = ( '.' === $dir ) ? '' : trailingslashit( $dir );

		$family = array( $main );

		$meta = wp_get_attachment_metadata( $attachment_id );
		if ( is_array( $meta ) ) {
			foreach ( (array) ( $meta['sizes'] ?? array() ) as $size ) {
				if ( ! empty( $size['file'] ) ) {
					$family[] = $dir . $size['file'];
				}
			}
			if ( ! empty( $meta['original_image'] ) ) {
				$family[] = $dir . $meta['original_image'];
			}
		}

		$backups = get_post_meta( $attachment_id, '_wp_attachment_backup_sizes', true );
		if ( is_array( $backups ) ) {
			foreach ( $backups as $backup ) {
				if ( ! empty( $backup['file'] ) ) {
					$family[] = $dir . $backup['file'];
				}
			}
		}

		return array_values( array_unique( $family ) );
	}

	/**
	 * Claim the per-attachment relocation mutex.
	 *
	 * Uses add_option(): the options table's UNIQUE key on option_name makes
	 * the underlying INSERT atomic, so concurrent relocations of the same
	 * attachment (double-clicked migration, editor save racing a bulk batch)
	 * cannot both win. The stored timestamp gives crashed holders a TTL.
	 *
	 * @since 2.4.0
	 * @param int $attachment_id Attachment post ID.
	 * @return bool True when this caller owns the lock.
	 */
	public static function acquire_lock( int $attachment_id ): bool {
		$key = 'oasso_relocate_lock_' . $attachment_id;

		if ( add_option( $key, time(), '', 'no' ) ) {
			return true;
		}

		// Reclaim stale locks left by crashed processes.
		$stamp = (int) get_option( $key, 0 );
		if ( $stamp > 0 && ( time() - $stamp ) > self::LOCK_TTL ) {
			delete_option( $key );
			return add_option( $key, time(), '', 'no' );
		}

		return false;
	}

	/**
	 * Release the per-attachment relocation mutex.
	 *
	 * @since 2.4.0
	 * @param int $attachment_id Attachment post ID.
	 * @return void
	 */
	public static function release_lock( int $attachment_id ): void {
		delete_option( 'oasso_relocate_lock_' . $attachment_id );
	}

	/**
	 * Record a caught Throwable from the relocation subsystem.
	 *
	 * Two channels, two content rules (spec AC2): the plugin DEBUG log gets
	 * the full error (class, message, file:line — it is the only
	 * observability on managed hosts with no server logs), while the
	 * persistent admin ALERT stores only token-free fields (canonical
	 * uploads-relative path + error class + code) because Throwable
	 * messages from filesystem calls can embed the secret token directory.
	 *
	 * @since 2.4.0
	 * @param int        $attachment_id Attachment post ID.
	 * @param string     $code          WP_Error-style code for the failure.
	 * @param \Throwable $e             The caught Throwable.
	 * @return void
	 */
	private static function record_exception( int $attachment_id, string $code, \Throwable $e ): void {
		// force=true: caught exceptions are rare, bounded events — without
		// this, default-config installs (debug_mode off) would lose the
		// detail this boundary exists to capture. Message is token-redacted
		// (spec §11.1: tokens live only in filesystem + meta).
		Debug_Logger::log(
			'media_exception',
			self::redact_tokens(
				sprintf(
					'Media relocation subsystem caught %1$s: %2$s at %3$s:%4$d',
					get_class( $e ),
					$e->getMessage(),
					$e->getFile(),
					$e->getLine()
				)
			),
			array(
				'attachment_id' => $attachment_id,
				'code'          => $code,
			),
			true
		);

		// Health actions (sweep/residue) pass 0 — they have no single
		// attachment to alert on; the debug-log entry above suffices.
		if ( $attachment_id > 0 ) {
			$alerts                   = get_option( self::ALERTS_OPTION, array() );
			$alerts[ $attachment_id ] = array(
				'path'  => (string) get_post_meta( $attachment_id, '_wp_attached_file', true ),
				'code'  => $code,
				'class' => get_class( $e ),
				'time'  => time(),
			);
			update_option( self::ALERTS_OPTION, $alerts, false );
		}
	}

	/**
	 * Clear the persistent failure alert for an attachment after a later
	 * successful relocate/restore (self-healing notice hygiene).
	 *
	 * @since 2.4.0
	 * @param int $attachment_id Attachment post ID.
	 * @return void
	 */
	/**
	 * Redact private token directory components from free text (exception
	 * messages, file paths). Filesystem error messages embed full paths, and
	 * the token IS the secret protecting the file (spec §11.1) — it must
	 * never reach the debug log, WP_Error messages, or any emitted surface.
	 *
	 * @since 2.4.0
	 * @param string $text Text that may embed token paths.
	 * @return string
	 */
	private static function redact_tokens( string $text ): string {
		return (string) preg_replace(
			'~(' . preg_quote( self::PRIVATE_DIR, '~' ) . '/)[0-9a-f]{16,}~i',
			'$1[redacted]',
			$text
		);
	}

	private static function clear_relocation_alert( int $attachment_id ): void {
		$alerts = get_option( self::ALERTS_OPTION, array() );
		if ( isset( $alerts[ $attachment_id ] ) ) {
			unset( $alerts[ $attachment_id ] );
			if ( array() === $alerts ) {
				delete_option( self::ALERTS_OPTION );
			} else {
				update_option( self::ALERTS_OPTION, $alerts, false );
			}
		}
	}

	/**
	 * Relocate a protected attachment's file family into a fresh token dir.
	 *
	 * Copy → verify → COMMIT (single _oasso_token write) → unlink sources.
	 * Any pre-commit failure rolls back copies and leaves everything
	 * untouched; a post-commit unlink failure is loudly surfaced via the
	 * oasso_media_source_residue action (never silent — spec §5/§10).
	 *
	 * @since 2.4.0
	 * @param int $attachment_id Attachment post ID.
	 * @return true|\WP_Error
	 */
	public static function relocate( int $attachment_id ) {
		// Fail-safe boundary: the engine must NEVER let a Throwable escape
		// into the hosting request (a page save, an upload, an AJAX call).
		// On PHP 8 a host-disabled function is UNDEFINED and calling it
		// throws Error — @-suppression does not stop it (the v2.4.0
		// managed-host WSOD). Convert to the WP_Error contract every
		// caller speaks.
		try {
			$result = self::do_relocate( $attachment_id );
		} catch ( \Throwable $e ) {
			self::record_exception( $attachment_id, 'oasso_relocate_exception', $e );
			return new \WP_Error( 'oasso_relocate_exception', self::redact_tokens( get_class( $e ) . ': ' . $e->getMessage() ) );
		}

		if ( true === $result ) {
			self::clear_relocation_alert( $attachment_id );
		}

		return $result;
	}

	/**
	 * The relocation engine proper. May throw on hostile hosts — only ever
	 * call through the relocate() fail-safe boundary.
	 *
	 * @since 2.4.0
	 * @param int $attachment_id Attachment post ID.
	 * @return true|\WP_Error
	 */
	private static function do_relocate( int $attachment_id ) {
		// Preconditions (spec §5 step 1). Module gate is the caller's job
		// (triggers only exist when the module is booted); everything file-
		// and state-level is checked here so every entry path is safe.
		if ( ! (bool) oasso_get_setting( 'media_relocate_files', true ) ) {
			return new \WP_Error( 'oasso_relocate_precondition', 'relocation disabled' );
		}
		if ( self::is_relocated( $attachment_id ) ) {
			return new \WP_Error( 'oasso_relocate_precondition', 'already relocated' );
		}
		if ( ! Media_Restriction::is_attachment_protected( $attachment_id ) ) {
			return new \WP_Error( 'oasso_relocate_precondition', 'not protected' );
		}

		$upload_dir = wp_upload_dir();
		$basedir    = trailingslashit( $upload_dir['basedir'] );
		$rel        = (string) get_post_meta( $attachment_id, '_wp_attached_file', true );
		$attached   = '' !== $rel ? $basedir . $rel : '';

		// Never relocate files already under our managed trees: oasso-protected/
		// is the other feature (directory policy); oasso-private/ means drift.
		foreach ( array( self::PRIVATE_DIR, 'oasso-protected' ) as $managed ) {
			if ( str_starts_with( $attached, $basedir . $managed . '/' ) ) {
				return new \WP_Error( 'oasso_relocate_precondition', 'file under managed dir' );
			}
		}

		// Offload/CDN guard: only move files that really exist locally.
		if ( '' === $attached || ! file_exists( $attached ) || ! str_starts_with( $attached, $basedir ) ) {
			return new \WP_Error( 'oasso_relocate_precondition', 'source not local' );
		}

		if ( ! self::acquire_lock( $attachment_id ) ) {
			return new \WP_Error( 'oasso_relocate_locked', 'locked' );
		}

		try {
			$family = self::get_family_files( $attachment_id );
			// Any family file listed in metadata but missing on disk aborts the
			// relocation (the family must never be split across two locations).
			$existing = array();
			$bytes    = 0;
			foreach ( $family as $rel ) {
				$abs = $basedir . $rel;
				if ( file_exists( $abs ) ) {
					$existing[ $rel ] = $abs;
					$bytes           += (int) filesize( $abs );
				}
			}

			// Free-space preflight: copy-before-unlink transiently doubles usage.
			// disk_free_space is a common disable_functions entry on managed
			// hosts (observed disabled on a production managed host); on
			// PHP 8 a disabled function is UNDEFINED, so it must be
			// existence-checked — @ alone cannot stop the Error. Unknown
			// free space means "proceed": the copy-verify step is the real
			// guard, and skipping would leave files public forever.
			$free = function_exists( 'disk_free_space' )
				? @disk_free_space( $basedir ) // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- open_basedir warnings; null/false means "unknown", proceed.
				: false;
			if ( false !== $free && null !== $free && $free < ( $bytes + 1048576 ) ) {
				return new \WP_Error( 'oasso_relocate_no_space', 'insufficient disk space' );
			}

			if ( ! self::ensure_private_root() ) {
				return new \WP_Error( 'oasso_relocate_copy_failed', 'private root unavailable' );
			}

			$token = self::generate_token();
			$dest  = self::token_dir( $token );
			if ( ! wp_mkdir_p( $dest ) ) {
				return new \WP_Error( 'oasso_relocate_copy_failed', 'token dir unavailable' );
			}
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			file_put_contents( $dest . '/index.php', "<?php\n// Silence is golden.\n" );

			// Copy phase — verify size on every file; missing metadata-listed
			// variants (e.g. sizes deleted out-of-band) abort so the family
			// is never split across two locations.
			$copied = array();
			$ok     = true;
			foreach ( $family as $rel ) {
				if ( ! isset( $existing[ $rel ] ) ) {
					$ok = false; // metadata references a file that isn't on disk.
					break;
				}
				$target = $dest . '/' . basename( $rel );
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_copy
				if ( ! copy( $existing[ $rel ], $target )
					|| filesize( $target ) !== filesize( $existing[ $rel ] ) ) {
					$ok = false;
					break;
				}
				$copied[] = $target;
			}

			if ( ! $ok ) {
				foreach ( $copied as $partial ) {
					@unlink( $partial ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink -- rollback of our own partial copies.
				}
				@unlink( $dest . '/index.php' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
				@rmdir( $dest ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
				return new \WP_Error( 'oasso_relocate_copy_failed', 'copy/verify failed' );
			}

			// COMMIT — a single atomic meta write flips the attachment to
			// "relocated". Everything before this point is invisible.
			update_post_meta( $attachment_id, self::TOKEN_META, $token );
			// Same-request renders after this gating-state change must not
			// serve URLs from the stale per-request memos.
			Media_Restriction::reset_url_caches();

			// Unlink sources. Failures here are public-but-flagged, never silent.
			$residue = array();
			foreach ( $existing as $rel => $abs ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
				if ( ! @unlink( $abs ) && file_exists( $abs ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
					$residue[] = $rel;
				}
			}

			Hook_API::fire_media_relocated( $attachment_id );

			if ( $residue ) {
				/**
				 * Fires when relocated sources could not be removed — the listed
				 * canonical files are STILL PUBLIC and need admin attention.
				 *
				 * @since 2.4.0
				 * @param int      $attachment_id The attachment post ID.
				 * @param string[] $residue       Uploads-relative leftover paths.
				 */
				do_action( 'oasso_media_source_residue', $attachment_id, $residue );
			}

			return true;
		} finally {
			self::release_lock( $attachment_id );
		}
	}

	/**
	 * Restore a relocated attachment's family to its canonical location.
	 *
	 * Mirror of relocate(): copy back → verify → COMMIT (delete token) →
	 * unlink token copies. Collisions get wp_unique_filename() names and the
	 * canonical meta follows (rare; spec §5).
	 *
	 * @since 2.4.0
	 * @param int $attachment_id Attachment post ID.
	 * @return true|\WP_Error
	 */
	public static function restore( int $attachment_id ) {
		// Fail-safe boundary — same contract as relocate(): a Throwable from
		// a hostile host becomes a WP_Error, never a fatal in the hosting
		// request (uninstall depends on this: a throwing restore degrades to
		// the rescue manifest's remaining[] list instead of aborting).
		try {
			$result = self::do_restore( $attachment_id );
		} catch ( \Throwable $e ) {
			self::record_exception( $attachment_id, 'oasso_restore_exception', $e );
			return new \WP_Error( 'oasso_restore_exception', self::redact_tokens( get_class( $e ) . ': ' . $e->getMessage() ) );
		}

		if ( true === $result ) {
			self::clear_relocation_alert( $attachment_id );
		}

		return $result;
	}

	/**
	 * The restore engine proper. May throw on hostile hosts — only ever call
	 * through the restore() fail-safe boundary.
	 *
	 * @since 2.4.0
	 * @param int $attachment_id Attachment post ID.
	 * @return true|\WP_Error
	 */
	private static function do_restore( int $attachment_id ) {
		$token = self::get_token( $attachment_id );
		if ( '' === $token ) {
			return new \WP_Error( 'oasso_restore_precondition', 'not relocated' );
		}
		if ( ! self::acquire_lock( $attachment_id ) ) {
			return new \WP_Error( 'oasso_restore_locked', 'locked' );
		}

		try {
			$upload_dir = wp_upload_dir();
			$basedir    = trailingslashit( $upload_dir['basedir'] );
			$src_dir    = self::token_dir( $token );
			$family     = self::get_family_files( $attachment_id );

			// Fail closed when the canonical path is unknowable (blanked or
			// corrupted _wp_attached_file): an empty family would skip the
			// copy loop entirely and then COMMIT with zero files restored —
			// destroying the token that is the only pointer to the bytes.
			// Same false-success class as the main-file-missing guard below.
			if ( array() === $family ) {
				return new \WP_Error( 'oasso_restore_precondition', 'family unresolvable' );
			}

			$canonical_dir = dirname( $basedir . ( $family[0] ?? '' ) );
			if ( ! wp_mkdir_p( $canonical_dir ) ) {
				return new \WP_Error( 'oasso_restore_copy_failed', 'canonical dir unavailable' );
			}

			// Copy phase with per-file collision handling.
			$copied       = array();
			$main_renamed = '';
			foreach ( $family as $i => $rel ) {
				$source = $src_dir . '/' . basename( $rel );
				if ( ! file_exists( $source ) ) {
					// The main file (index 0) is the protected content itself —
					// its absence means the token dir was tampered with or lost
					// bytes, so committing anyway would silently destroy the
					// only copy (uninstall_restore_all()/rescue-manifest rely on
					// this failing loudly). A missing SIZE VARIANT is routine
					// (e.g. deleted out-of-band) and just isn't restored.
					if ( 0 === $i ) {
						return new \WP_Error( 'oasso_restore_copy_failed', 'main file missing from token dir' );
					}
					continue; // variant vanished; restore what exists.
				}
				$dir               = dirname( $basedir . $rel );
				$canonical_target  = trailingslashit( $dir ) . basename( $rel );

				// Resumability: a prior restore() may have copied this exact file
				// into place and then died before the commit (delete_post_meta
				// below never ran, so the token is still set). That interim
				// state — token still set + canonical bytes already present —
				// has the same shape as the source-residue health state the
				// admin health check looks for (Task 7), but here it just means
				// "this file's copy already happened; don't redo it."
				//
				// Detection must compare CONTENT, not just size: a true resume
				// means the canonical file IS a byte-identical copy of our
				// token-dir source by construction, so the hashes match. A
				// same-size but different-content file means a third party
				// claimed the freed canonical name (genuine collision) — it
				// must fall through to wp_unique_filename(), because resume-
				// skipping it would commit and then unlink the token-dir
				// source, destroying the only copy of the protected bytes.
				// Filesize stays as a cheap pre-filter so the hash only runs
				// on size-equal candidates. (The end state of any restore is
				// public-by-intent, so this is a resumability fix, not an
				// exposure fix.)
				if ( file_exists( $canonical_target ) && filesize( $canonical_target ) === filesize( $source ) ) {
					$src_hash = hash_file( 'sha256', $source );
					// T2.1 hash-guard: hash_file() returns false on an unreadable
					// file. If BOTH sides fail to hash, `false === false` must NOT
					// count as a match — that would resume-skip an unreadable
					// same-size canonical file, commit, and then unlink the
					// token-dir source, destroying the only copy of the bytes.
					if ( false !== $src_hash && $src_hash === hash_file( 'sha256', $canonical_target ) ) {
						$copied[] = $canonical_target;
						continue;
					}
				}

				if ( 0 === $i ) {
					// Main file only: genuine collision handling via core's
					// unique-name resolver, with the rename propagated into
					// meta below.
					$name   = wp_unique_filename( $dir, basename( $rel ) );
					$target = trailingslashit( $dir ) . $name;
				} else {
					// Size variants / original_image / backup-sizes are named
					// FROM the main file's basename — a file already sitting
					// at that exact path is either stale debris from this
					// same family or a regenerated thumbnail (WP's own
					// thumbnail-regeneration overwrites these exact paths
					// too), never an unrelated third party's file the way a
					// main-file collision can be. Copy straight to the exact
					// canonical basename instead of routing through
					// wp_unique_filename(): its dimension-pattern guard
					// (WP 5.3.1+, thumbnail-clobber hardening) treats any
					// "<stem>-<W>x<H>.<ext>" name as taken whenever
					// "<stem>.<ext>" exists in $dir — which is ALWAYS true
					// here because the main file (i=0) is restored first, so
					// every variant would be misnamed even into an
					// otherwise-empty target dir (VM-verified: thumbnails
					// 404'd post-restore and re-protecting failed
					// permanently on the mismatched family). PHP's copy()
					// overwrites an existing target on its own, which is the
					// desired behaviour for stale/divergent debris here.
					$name   = basename( $rel );
					$target = $canonical_target;
				}
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_copy
				if ( ! copy( $source, $target ) || filesize( $target ) !== filesize( $source ) ) {
					foreach ( $copied as $partial ) {
						@unlink( $partial ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink -- rollback.
					}
					return new \WP_Error( 'oasso_restore_copy_failed', 'copy/verify failed' );
				}
				$copied[] = $target;
				if ( 0 === $i && $name !== basename( $rel ) ) {
					$main_renamed = $target;
				}
			}

			// Collision on the MAIN file: canonical meta must follow the new
			// name so core (and our filters) resolve the restored file.
			if ( '' !== $main_renamed ) {
				update_attached_file( $attachment_id, $main_renamed );
				$meta = wp_get_attachment_metadata( $attachment_id );
				if ( is_array( $meta ) && isset( $meta['file'] ) ) {
					$meta['file'] = ltrim( substr( $main_renamed, strlen( $basedir ) ), '/' );
					wp_update_attachment_metadata( $attachment_id, $meta );
				}
			}

			// COMMIT — the attachment is canonical again.
			delete_post_meta( $attachment_id, self::TOKEN_META );
			// Same-request renders after this gating-state change must not
			// serve URLs from the stale per-request memos.
			Media_Restriction::reset_url_caches();

			// Clean the token dir (best-effort; orphan sweep covers failures).
			foreach ( ( glob( $src_dir . '/*' ) ?: array() ) as $leftover ) {
				@unlink( $leftover ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink -- our own copies.
			}
			@rmdir( $src_dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir

			Hook_API::fire_media_restored( $attachment_id );

			return true;
		} finally {
			self::release_lock( $attachment_id );
		}
	}

	/**
	 * Map an absolute canonical path to its token-dir equivalent.
	 *
	 * @since 2.4.0
	 * @param int    $attachment_id  Attachment post ID.
	 * @param string $canonical_path Absolute canonical path.
	 * @return string Token-dir path (or the input when not relocated).
	 */
	public static function resolve_relocated_path( int $attachment_id, string $canonical_path ): string {
		$token = self::get_token( $attachment_id );
		if ( '' === $token || '' === $canonical_path ) {
			return $canonical_path;
		}
		return self::token_dir( $token ) . '/' . basename( $canonical_path );
	}

	/**
	 * Filter: get_attached_file — resolve a relocated attachment's real path.
	 *
	 * This is THE fail-secure pivot (spec §4): core meta keeps the canonical
	 * path; only this active-plugin filter knows the token dir. Deactivated
	 * plugin ⇒ core uses the canonical path ⇒ dead 404 URLs, no secret leak.
	 *
	 * @since 2.4.0
	 * @param string|false $file          Canonical path from _wp_attached_file.
	 * @param int          $attachment_id Attachment post ID.
	 * @return string|false
	 */
	public static function filter_get_attached_file( $file, $attachment_id ) {
		if ( ! is_string( $file ) || '' === $file ) {
			return $file;
		}
		$attachment_id = (int) $attachment_id;
		if ( ! self::is_relocated( $attachment_id ) ) {
			return $file;
		}
		return self::resolve_relocated_path( $attachment_id, $file );
	}

	/**
	 * Filter: wp_update_attachment_metadata (pre-save) — keep 'file' canonical.
	 *
	 * Regeneration tools call wp_generate_attachment_metadata() with the
	 * FILTERED (token) path, which would persist the token into metadata and
	 * break the §4 invariant (and leak it via REST media_details.file). Any
	 * token-dir 'file' is rewritten back to the canonical relative path.
	 *
	 * @since 2.4.0
	 * @param array $data          Metadata about to be saved.
	 * @param int   $attachment_id Attachment post ID.
	 * @return array
	 */
	public static function normalize_metadata_writeback( $data, $attachment_id ) {
		if ( ! is_array( $data ) || empty( $data['file'] ) ) {
			return $data;
		}
		$attachment_id = (int) $attachment_id;
		$token         = self::get_token( $attachment_id );
		if ( '' === $token ) {
			return $data;
		}
		// Only run the prefix check when 'file' is a string (consistency with sibling filter).
		if ( ! is_string( $data['file'] ) ) {
			return $data;
		}
		$prefix = self::PRIVATE_DIR . '/' . $token . '/';
		if ( str_starts_with( $data['file'], $prefix ) ) {
			$canonical = self::canonical_relative_path( $attachment_id );
			if ( '' !== $canonical ) {
				$data['file'] = $canonical;
			} else {
				// Fail-secure: corrupted state (token present but canonical path
				// unknown). The fail direction is unavailable-but-secret (spec
				// §4/§10): an empty 'file' beats a persisted secret path leaking
				// via REST media_details.file.
				$data['file'] = '';

				/**
				 * Fired when a private token-dir path had to be stripped because
				 * the canonical path was unresolvable (Audit_Log subscribes).
				 *
				 * @since 2.4.0
				 * @param int $attachment_id The attachment post ID.
				 */
				do_action( 'oasso_media_meta_normalization_failed', $attachment_id );
			}
		}
		return $data;
	}

	/**
	 * Filter: update_attached_file (pre-save) — keep _wp_attached_file canonical.
	 *
	 * @since 2.4.0
	 * @param string $file          Path about to be saved.
	 * @param int    $attachment_id Attachment post ID.
	 * @return string
	 */
	public static function normalize_attached_file_writeback( $file, $attachment_id ) {
		$attachment_id = (int) $attachment_id;
		$token         = self::get_token( $attachment_id );
		if ( '' === $token || ! is_string( $file ) ) {
			return $file;
		}
		if ( str_starts_with( $file, self::token_dir( $token ) . '/' ) ) {
			$canonical = self::canonical_relative_path( $attachment_id );
			if ( '' !== $canonical ) {
				$upload_dir = wp_upload_dir();
				return trailingslashit( $upload_dir['basedir'] ) . $canonical;
			} else {
				// Fail-secure: corrupted state (token present but canonical path
				// unknown). The fail direction is unavailable-but-secret (spec
				// §4/§10): an empty _wp_attached_file beats persisting the secret
				// token path into core meta.
				// Documented above at the first occurrence in this class.
				do_action( 'oasso_media_meta_normalization_failed', $attachment_id );
				return '';
			}
		}
		return $file;
	}

	/**
	 * The canonical uploads-relative path of the main file, read from raw
	 * meta (deliberately NOT via the filtered get_attached_file()).
	 *
	 * @since 2.4.0
	 * @param int $attachment_id Attachment post ID.
	 * @return string '' when unknown.
	 */
	private static function canonical_relative_path( int $attachment_id ): string {
		return (string) get_post_meta( $attachment_id, '_wp_attached_file', true );
	}

	/**
	 * IDs captured at before_delete_post, keyed by deleted post ID. WP
	 * re-parents child attachments (a raw $wpdb->update) BEFORE deleted_post
	 * fires, so by then "children of the deleted post" is an empty set —
	 * capture must happen early (spec §5 trigger 4).
	 *
	 * @since 2.4.0
	 * @var array<int,int[]>
	 */
	private static array $children_pending_delete = array();

	/**
	 * The single trigger convergence point: bring an attachment's physical
	 * location in line with its CURRENT protection state. Never blanket-moves.
	 *
	 * @since 2.4.0
	 * @param int $attachment_id Attachment post ID.
	 * @return void
	 */
	public static function recompute( int $attachment_id ): void {
		// Fail-safe boundary for the save path: this is the convergence
		// point of every automatic trigger (page save, upload, attach,
		// delete). A Throwable escaping here kills the operator's request
		// with a WSOD (the v2.4.0 WSOD incident), so ANYTHING the engine
		// wrappers didn't already convert is caught, logged, and turned
		// into the existing public-but-flagged audit trail (spec §10 —
		// degraded, never silent, never fatal).
		try {
			self::do_recompute( $attachment_id );
		} catch ( \Throwable $e ) {
			self::record_exception( $attachment_id, 'oasso_recompute_exception', $e );
			/** This action is documented in do_recompute(). */
			do_action( 'oasso_media_relocation_failed', $attachment_id, 'oasso_recompute_exception' );
		}
	}

	/**
	 * The recompute logic proper. Only ever call through the recompute()
	 * fail-safe boundary.
	 *
	 * @since 2.4.0
	 * @param int $attachment_id Attachment post ID.
	 * @return void
	 */
	private static function do_recompute( int $attachment_id ): void {
		$post = get_post( $attachment_id );
		if ( ! $post || 'attachment' !== $post->post_type ) {
			return;
		}
		$protected = Media_Restriction::is_attachment_protected( $attachment_id );
		$relocated = self::is_relocated( $attachment_id );

		if ( $protected && ! $relocated ) {
			$result = self::relocate( $attachment_id ); // preconditions re-checked inside.
			// Real failures (not benign precondition no-ops or lock races)
			// must leave a trail: the file stays PUBLIC while looking
			// protected in the UI (spec §10 — never silent). Event-driven:
			// Audit_Log::init() subscribes to this action (adjudicated
			// deviation from the brief's direct Audit_Log::log() call — see
			// task-4-brief.md context note 1).
			if ( is_wp_error( $result )
				&& in_array( $result->get_error_code(), array( 'oasso_relocate_copy_failed', 'oasso_relocate_no_space', 'oasso_relocate_exception' ), true ) ) {
				/**
				 * Fires when an automatic relocation of a protected media file
				 * failed — the file is still at its public URL.
				 *
				 * @since 2.4.0
				 * @param int    $attachment_id The attachment post ID.
				 * @param string $code          WP_Error code from relocate().
				 */
				do_action( 'oasso_media_relocation_failed', $attachment_id, $result->get_error_code() );
			}
		} elseif ( ! $protected && $relocated ) {
			$result = self::restore( $attachment_id ); // self-heal (spec §5).
			if ( is_wp_error( $result )
				&& in_array( $result->get_error_code(), array( 'oasso_restore_copy_failed', 'oasso_restore_exception' ), true ) ) {
				/**
				 * Fires when restoring a media file to its original path
				 * failed; it remains served through the gateway.
				 *
				 * @since 2.4.0
				 * @param int    $attachment_id The attachment post ID.
				 * @param string $code          WP_Error code from restore().
				 */
				do_action( 'oasso_media_restore_failed', $attachment_id, $result->get_error_code() );
			}
		}
	}

	/**
	 * Recompute every attachment attached to a post.
	 *
	 * @since 2.4.0
	 * @param int $post_id Parent post ID.
	 * @return void
	 */
	public static function recompute_post_children( int $post_id ): void {
		$children = get_children(
			array(
				'post_parent' => $post_id,
				'post_type'   => 'attachment',
				'numberposts' => -1,
				'fields'      => 'ids',
			)
		);
		// get_children( … 'fields' => 'ids' ) returns a FLAT array of IDs on
		// real WP — VM-verified array_keys() here yields 0,1,2… instead of
		// the actual attachment IDs, so recompute() silently no-ops on
		// nonexistent/wrong posts (A3 Bug #2). Iterate values, not keys.
		foreach ( array_map( 'intval', array_values( (array) $children ) ) as $attachment_id ) {
			self::recompute( $attachment_id );
		}
	}

	/**
	 * Filter: wp_generate_attachment_metadata (priority 9999) — the fresh-
	 * upload trigger. Runs AFTER sub-sizes exist on disk; add_attachment is
	 * too early (sizes don't exist yet and core's later metadata write would
	 * clobber ours — spec §5 trigger 2). Metadata passes through unchanged:
	 * canonical paths never change under the §4 model.
	 *
	 * @since 2.4.0
	 * @param array $metadata      Freshly generated metadata.
	 * @param int   $attachment_id Attachment post ID.
	 * @return array Unchanged $metadata.
	 */
	public static function filter_generated_metadata( $metadata, $attachment_id ) {
		if ( is_array( $metadata ) ) {
			// The metadata isn't persisted yet — make family gathering see it.
			// (wp_update_attachment_metadata runs right after this filter.)
			wp_update_attachment_metadata( (int) $attachment_id, $metadata );
			self::recompute( (int) $attachment_id );
		}
		return $metadata;
	}

	/**
	 * Action: wp_media_attach_action — Media Library Attach/Detach performs a
	 * raw post_parent update that fires ONLY this hook (spec §5 trigger 3).
	 *
	 * @since 2.4.0
	 * @param string $action        'attach' or 'detach'.
	 * @param int    $attachment_id Attachment post ID.
	 * @return void
	 */
	public static function on_media_attach_action( $action, $attachment_id ): void {
		self::recompute( (int) $attachment_id );
	}

	/**
	 * Action: attachment_updated — covers edit/REST parent changes.
	 *
	 * @since 2.4.0
	 * @param int      $attachment_id Attachment post ID.
	 * @param \WP_Post $post_after    Post after the update.
	 * @param \WP_Post $post_before   Post before the update.
	 * @return void
	 */
	public static function on_attachment_updated( $attachment_id, $post_after, $post_before ): void {
		if ( (int) ( $post_after->post_parent ?? 0 ) !== (int) ( $post_before->post_parent ?? 0 ) ) {
			self::recompute( (int) $attachment_id );
		}
	}

	/**
	 * Action: before_delete_post — capture child attachment IDs while the
	 * parent linkage still exists.
	 *
	 * @since 2.4.0
	 * @param int $post_id Post being force-deleted.
	 * @return void
	 */
	public static function capture_children_before_delete( $post_id ): void {
		$post_id  = (int) $post_id;
		$children = get_children(
			array(
				'post_parent' => $post_id,
				'post_type'   => 'attachment',
				'numberposts' => -1,
				'fields'      => 'ids',
			)
		);
		// Same array_keys()-vs-values bug as recompute_post_children() above
		// (A3 Bug #2) — get_children( 'fields' => 'ids' ) is a flat list.
		$ids = array_map( 'intval', array_values( (array) $children ) );
		if ( $ids ) {
			self::$children_pending_delete[ $post_id ] = $ids;
		}
	}

	/**
	 * Action: deleted_post — recompute captured children against their NEW
	 * parent (WP re-parents them one level up; if the grandparent is also
	 * restricted they stay protected — a blanket restore would republish
	 * protected bytes, spec §5 trigger 4).
	 *
	 * @since 2.4.0
	 * @param int $post_id Deleted post ID.
	 * @return void
	 */
	public static function recompute_after_delete( $post_id ): void {
		$post_id = (int) $post_id;
		foreach ( self::$children_pending_delete[ $post_id ] ?? array() as $attachment_id ) {
			self::recompute( $attachment_id );
		}
		unset( self::$children_pending_delete[ $post_id ] );
	}

	/**
	 * Tokens captured at delete_attachment, keyed by attachment ID, awaiting
	 * the shutdown cleanup pass.
	 *
	 * @since 2.4.0
	 * @var array<int,string>
	 */
	private static array $tokens_pending_delete = array();

	/**
	 * One-shot guard: whether the shutdown cleanup handler is registered for
	 * this request.
	 *
	 * @since 2.4.0
	 * @var bool
	 */
	private static bool $cleanup_registered = false;

	/**
	 * Action: delete_attachment — capture the token for deferred cleanup.
	 *
	 * WHY deferred: delete_attachment fires BEFORE file deletion —
	 * wp_delete_attachment() fires it at the start, resolves the (filtered)
	 * token path, and wp_delete_attachment_files() removes the real files
	 * LAST (after deleted_post). Deleting anything here would either destroy
	 * bytes core still needs or leave an un-removable non-empty dir behind
	 * permanently. Core deletes the token postmeta itself, so our only job is
	 * removing the emptied directory afterwards, at shutdown.
	 *
	 * @since 2.4.0
	 * @param int $attachment_id Attachment post ID.
	 * @return void
	 */
	public static function on_delete_attachment( $attachment_id ): void {
		$attachment_id = (int) $attachment_id;
		$token         = self::get_token( $attachment_id );
		if ( '' === $token ) {
			return;
		}
		self::$tokens_pending_delete[ $attachment_id ] = $token;
		if ( ! self::$cleanup_registered ) {
			add_action( 'shutdown', array( self::class, 'cleanup_deleted_token_dirs' ) );
			self::$cleanup_registered = true;
		}
	}

	/**
	 * Shutdown handler: remove the token dirs of attachments deleted this
	 * request. By now core's wp_delete_attachment_files() has run, so only
	 * our index.php stub should remain. If the dir is still non-empty
	 * (core's deletion failed or was aborted), leave it for the orphan
	 * sweep (Task 7) — never delete real files ourselves.
	 *
	 * Safe to call with an empty map (no-op).
	 *
	 * @since 2.4.0
	 * @return void
	 */
	public static function cleanup_deleted_token_dirs(): void {
		// Fail-safe boundary: runs on shutdown after attachment deletion —
		// a host-disabled unlink/rmdir must not fatal the tail of the
		// request. Whatever is left behind is caught by the orphan sweep.
		try {
			self::do_cleanup_deleted_token_dirs();
		} catch ( \Throwable $e ) {
			self::record_exception( 0, 'oasso_cleanup_exception', $e );
		}
	}

	/**
	 * The shutdown cleanup proper. Only ever call through the
	 * cleanup_deleted_token_dirs() fail-safe boundary.
	 *
	 * @since 2.4.0
	 * @return void
	 */
	private static function do_cleanup_deleted_token_dirs(): void {
		foreach ( self::$tokens_pending_delete as $token ) {
			$dir  = self::token_dir( $token );
			$stub = $dir . '/index.php';
			if ( file_exists( $stub ) ) {
				@unlink( $stub ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink -- our own stub.
			}
			@rmdir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- fails harmlessly when non-empty; orphan sweep covers it.
		}
		self::$tokens_pending_delete = array();
	}

	/**
	 * Relocated attachments whose protection was removed out-of-band —
	 * awaiting self-heal (spec §7 health count).
	 *
	 * @since 2.4.0
	 * @param int[] $relocated_ids Relocated attachment IDs.
	 * @return int[]
	 */
	public static function find_relocated_unprotected( array $relocated_ids ): array {
		return array_values(
			array_filter(
				array_map( 'intval', $relocated_ids ),
				static fn( int $id ): bool => ! Media_Restriction::is_attachment_protected( $id )
			)
		);
	}

	/**
	 * Relocated attachments whose canonical files still exist on disk — the
	 * §5 kill window / unlink-failure state: those bytes are STILL PUBLIC.
	 *
	 * @since 2.4.0
	 * @param int[] $relocated_ids Relocated attachment IDs.
	 * @return array<int,string[]> attachment_id => leftover uploads-relative paths.
	 */
	public static function find_source_residue( array $relocated_ids ): array {
		// Fail-safe boundary — same rationale as find_orphan_token_dirs().
		try {
			return self::do_find_source_residue( $relocated_ids );
		} catch ( \Throwable $e ) {
			self::record_exception( 0, 'oasso_health_exception', $e );
			return array();
		}
	}

	/**
	 * The residue scan proper. Only ever call through the
	 * find_source_residue() fail-safe boundary.
	 *
	 * @since 2.4.0
	 * @param int[] $relocated_ids Relocated attachment IDs to check.
	 * @return array<int,string[]> attachment_id => leftover uploads-relative paths.
	 */
	private static function do_find_source_residue( array $relocated_ids ): array {
		$upload_dir = wp_upload_dir();
		$basedir    = trailingslashit( $upload_dir['basedir'] );
		$residue    = array();
		foreach ( array_map( 'intval', $relocated_ids ) as $id ) {
			$left = array();
			foreach ( self::get_family_files( $id ) as $rel ) {
				if ( file_exists( $basedir . $rel ) ) {
					$left[] = $rel;
				}
			}
			if ( $left ) {
				$residue[ $id ] = $left;
			}
		}
		return $residue;
	}

	/**
	 * Remove confirmed-safe source residue (spec §5 kill window / unlink
	 * failures — final-review finding B): a leftover canonical-path file is
	 * only unlinked once it is PROVEN to be the same bytes already safely
	 * held in the token dir (filesize + sha256 match against the surviving
	 * token-dir copy). After a crashed/failed relocate the canonical leftover
	 * IS the file that was copied, so this is safe. A mismatch means a third
	 * party wrote a genuinely different file at that path since — leave it
	 * untouched (never unlink) and let the §7 health count keep reporting it
	 * rather than risk destroying data.
	 *
	 * @since 2.4.0
	 * @param int[] $relocated_ids Relocated attachment IDs to check.
	 * @return array<int,string[]> attachment_id => uploads-relative paths removed.
	 */
	public static function remove_source_residue( array $relocated_ids ): array {
		// Fail-safe boundary (same rationale as relocate()): the cleanup
		// must degrade to "nothing removed" + a debug-log entry, not a
		// fatal, when the host disables a filesystem function mid-list.
		try {
			return self::do_remove_source_residue( $relocated_ids );
		} catch ( \Throwable $e ) {
			self::record_exception( 0, 'oasso_residue_exception', $e );
			return array();
		}
	}

	/**
	 * The residue cleanup proper. Only ever call through the
	 * remove_source_residue() fail-safe boundary.
	 *
	 * @since 2.4.0
	 * @param int[] $relocated_ids Relocated attachment IDs to check.
	 * @return array<int,string[]> attachment_id => uploads-relative paths removed.
	 */
	private static function do_remove_source_residue( array $relocated_ids ): array {
		$upload_dir = wp_upload_dir();
		$basedir    = trailingslashit( $upload_dir['basedir'] );
		$removed    = array();

		foreach ( self::find_source_residue( $relocated_ids ) as $id => $paths ) {
			// Per-attachment mutex (final-review wave 2): an in-flight
			// non-bulk restore() may have copied the canonical file back
			// PRE-commit — from outside that looks exactly like residue. An
			// unlocked cleanup would unlink the copy-back, restore() would
			// then commit and empty the token dir, and the bytes would be
			// gone from BOTH locations. Contention just means "skip this
			// attachment"; the next cleanup click catches any real residue.
			if ( ! self::acquire_lock( $id ) ) {
				continue;
			}

			try {
				$token = self::get_token( $id ); // re-read under the lock.
				if ( '' === $token ) {
					continue; // no longer relocated; not this helper's call to make.
				}
				$token_dir     = self::token_dir( $token );
				$removed_paths = array();

				foreach ( $paths as $rel ) {
					$canonical = $basedir . $rel;
					$copy      = $token_dir . '/' . basename( $rel );

					if ( ! file_exists( $canonical ) || ! file_exists( $copy ) ) {
						continue; // gone since enumeration / no copy to prove equivalence.
					}
					// T2.1-class hash-guard (same bug as restore()'s wave-1
					// fix): hash_file() returns false on an unreadable file —
					// if BOTH sides fail, `false === false` must NOT count as
					// identical, or we would unlink a canonical file whose
					// equivalence was never actually verified. Capture the
					// token-copy hash first so a false short-circuits into
					// "leave untouched".
					$copy_hash = hash_file( 'sha256', $copy );
					if ( filesize( $canonical ) !== filesize( $copy )
						|| false === $copy_hash
						|| $copy_hash !== hash_file( 'sha256', $canonical ) ) {
						continue; // divergent or unverifiable — never unlink (spec §10).
					}
					// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
					if ( @unlink( $canonical ) && ! file_exists( $canonical ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
						$removed_paths[] = $rel;
					}
				}

				if ( $removed_paths ) {
					$removed[ $id ] = $removed_paths;

					/**
					 * Fires when leftover public copies of a relocated attachment
					 * were removed by the residue-cleanup health action.
					 *
					 * @since 2.4.0
					 * @param int      $attachment_id The attachment post ID.
					 * @param string[] $paths         Uploads-relative paths removed.
					 */
					do_action( 'oasso_media_source_residue_cleaned', $id, $removed_paths );
				}
			} finally {
				self::release_lock( $id );
			}
		}

		return $removed;
	}

	/**
	 * Token-shaped directories under the private root referenced by no
	 * attachment — partial-copy leftovers from hard kills (spec §5/§7).
	 * Non-token names, the root's own stubs, and RECENT dirs are never
	 * candidates (see the age-gate note below).
	 *
	 * @since 2.4.0
	 * @param string[] $known_tokens Every _oasso_token currently in the DB.
	 * @return string[] Absolute orphan directory paths.
	 */
	public static function find_orphan_token_dirs( array $known_tokens ): array {
		// Fail-safe boundary: the Access Control page calls this directly
		// for its health counts — a hostile host must degrade the count to
		// "none found", not fatal the settings page.
		try {
			return self::do_find_orphan_token_dirs( $known_tokens );
		} catch ( \Throwable $e ) {
			self::record_exception( 0, 'oasso_health_exception', $e );
			return array();
		}
	}

	/**
	 * The orphan-dir scan proper. Only ever call through the
	 * find_orphan_token_dirs() fail-safe boundary.
	 *
	 * @since 2.4.0
	 * @param string[] $known_tokens Tokens currently referenced by meta.
	 * @return string[] Absolute paths of orphaned token directories.
	 */
	private static function do_find_orphan_token_dirs( array $known_tokens ): array {
		$root = self::private_root();
		if ( ! is_dir( $root ) ) {
			return array();
		}
		$known   = array_flip( $known_tokens );
		$orphans = array();
		$now     = time();
		foreach ( ( glob( $root . '/*', GLOB_ONLYDIR ) ?: array() ) as $dir ) {
			$name = basename( $dir );
			if ( 1 !== preg_match( '/^[0-9a-f]{32}$/', $name ) || isset( $known[ $name ] ) ) {
				continue;
			}
			// Age gate (final-review wave 2): a mid-flight relocate() has
			// created its token dir and copied files but not yet COMMITTED
			// the token to the DB (step 4) — so it is indistinguishable from
			// an abandoned orphan by DB reference alone, and there is no
			// attachment ID visible here to lock against. Sweeping it would
			// delete the fresh copies; relocate() would then commit and
			// unlink the sources, destroying both copies. Recency is the only
			// available signal: skip dirs younger than the lock TTL (a live
			// relocation finishes or its lock goes stale within that window).
			// filemtime() failure (false) counts as young — fail toward
			// "don't delete".
			$mtime = @filemtime( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- races with concurrent deletion; false handled below.
			if ( false === $mtime || ( $now - $mtime ) < self::LOCK_TTL ) {
				continue;
			}
			$orphans[] = $dir;
		}
		return $orphans;
	}

	/**
	 * Delete orphan token dirs (and their contents — verified copies whose
	 * relocation never committed; the canonical files still exist).
	 *
	 * @since 2.4.0
	 * @param string[] $known_tokens Every _oasso_token currently in the DB.
	 * @return int Number of directories removed.
	 */
	public static function sweep_orphan_dirs( array $known_tokens ): int {
		// Fail-safe boundary (same rationale as relocate()): glob/unlink can
		// be host-disabled → undefined on PHP 8 → Error; the health action
		// must degrade to "0 swept" + a debug-log entry, not a fatal.
		try {
			return self::do_sweep_orphan_dirs( $known_tokens );
		} catch ( \Throwable $e ) {
			self::record_exception( 0, 'oasso_sweep_exception', $e );
			return 0;
		}
	}

	/**
	 * The orphan-dir sweep proper. Only ever call through the
	 * sweep_orphan_dirs() fail-safe boundary.
	 *
	 * @since 2.4.0
	 * @param string[] $known_tokens Tokens currently referenced by meta.
	 * @return int Directories removed.
	 */
	private static function do_sweep_orphan_dirs( array $known_tokens ): int {
		$swept = 0;
		foreach ( self::find_orphan_token_dirs( $known_tokens ) as $dir ) {
			foreach ( ( glob( $dir . '/*' ) ?: array() ) as $file ) {
				@unlink( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink -- uncommitted copies; canonical files intact.
			}
			if ( @rmdir( $dir ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
				$swept++;
			}
		}
		if ( $swept ) {
			do_action( 'oasso_media_orphans_swept', $swept );
		}
		return $swept;
	}

	/**
	 * All relocated attachment IDs ($wpdb; unit-untestable — VM-verified).
	 *
	 * @since 2.4.0
	 * @return int[]
	 */
	public static function query_relocated_ids(): array {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return array();
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- bounded indexed meta_key query; results are admin-page/batch scoped.
		return array_map( 'intval', (array) $wpdb->get_col( $wpdb->prepare( "SELECT post_id FROM {$wpdb->postmeta} WHERE meta_key = %s", self::TOKEN_META ) ) );
	}

	/**
	 * Pending = protected via parent meta, not relocated, not living in the
	 * manual protected dir (spec §7).
	 *
	 * @since 2.4.0
	 * @param int $limit Max IDs (-1 = all).
	 * @return int[]
	 */
	public static function query_pending_ids( int $limit = -1 ): array {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return array();
		}
		$sql = "SELECT DISTINCT p.ID FROM {$wpdb->posts} p
			INNER JOIN {$wpdb->postmeta} pr ON ( pr.post_id = p.post_parent AND pr.meta_key IN ( '_oasso_restrict_roles', '_oasso_restrict_sso_only' ) )
			INNER JOIN {$wpdb->postmeta} f ON ( f.post_id = p.ID AND f.meta_key = '_wp_attached_file' )
			LEFT JOIN {$wpdb->postmeta} t ON ( t.post_id = p.ID AND t.meta_key = '_oasso_token' )
			WHERE p.post_type = 'attachment' AND t.post_id IS NULL AND f.meta_value NOT LIKE 'oasso-protected/%'";
		if ( $limit > 0 ) {
			$sql .= $wpdb->prepare( ' LIMIT %d', $limit );
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- static SQL + prepared LIMIT; admin/batch scoped.
		return array_map( 'intval', (array) $wpdb->get_col( $sql ) );
	}

	/**
	 * Best-effort, time-budgeted restore of every relocated attachment —
	 * called from uninstall.php BEFORE the data purge (spec §9). Idempotent:
	 * each successful restore deletes its token, so re-running the deletion
	 * resumes exactly where a timeout stopped.
	 *
	 * @since 2.4.0
	 * @param int        $time_budget_seconds Wall-clock budget.
	 * @param array|null $ids                 Test seam; null → query all relocated.
	 * @return array{restored:int,remaining:int[]}
	 */
	public static function uninstall_restore_all( int $time_budget_seconds = 45, ?array $ids = null ): array {
		$ids      = $ids ?? self::query_relocated_ids();
		$deadline = microtime( true ) + $time_budget_seconds;
		$restored = 0;
		$remaining = array();

		foreach ( array_map( 'intval', $ids ) as $id ) {
			if ( microtime( true ) >= $deadline ) {
				$remaining[] = $id;
				continue;
			}
			if ( true === self::restore( $id ) ) {
				$restored++;
			} else {
				$remaining[] = $id;
			}
		}
		return array(
			'restored'  => $restored,
			'remaining' => $remaining,
		);
	}

	/**
	 * Write the plain-text rescue manifest for files whose restore failed:
	 * with the plugin gone this file is the recovery map (an admin or host
	 * support can move each token dir's contents back by hand, or reinstall
	 * the plugin — surviving _oasso_token meta resumes serving/restore).
	 *
	 * Final-review finding C: the filename carries a fresh random suffix
	 * rather than a fixed name — a fixed name would let a stale manifest
	 * from an earlier failed uninstall attempt be silently overwritten (or
	 * ambiguously conflated) by a later run instead of both being readable
	 * side by side. The caller (uninstall.php) uses the returned name for
	 * its own log message and, on a later fully-successful restore, globs
	 * for `rescue-manifest-*.txt` to clean up any that are left over.
	 *
	 * @since 2.4.0
	 * @param int[] $remaining_ids Attachments still relocated.
	 * @return string The manifest filename written (private_root()-relative);
	 *                '' when there was nothing to write.
	 */
	public static function write_rescue_manifest( array $remaining_ids ): string {
		if ( array() === $remaining_ids ) {
			return '';
		}
		$lines = array( "# Open Access SSO rescue manifest — files still in oasso-private/ after uninstall.", "# attachment_id\ttoken\tcanonical_uploads_relative_path" );
		foreach ( array_map( 'intval', $remaining_ids ) as $id ) {
			// T8.1: a blank canonical path (corrupted state — see the
			// normalize_*_writeback() fail-secure notes above) must never
			// render as a bare trailing tab; "(unknown)" keeps the line
			// parseable and tells a human reader the path genuinely isn't known.
			$canonical = (string) get_post_meta( $id, '_wp_attached_file', true );
			$lines[]   = $id . "\t" . self::get_token( $id ) . "\t" . ( '' !== $canonical ? $canonical : '(unknown)' );
		}
		$name = 'rescue-manifest-' . bin2hex( random_bytes( 8 ) ) . '.txt';
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		file_put_contents( self::private_root() . '/' . $name, implode( "\n", $lines ) . "\n" );
		return $name;
	}
}

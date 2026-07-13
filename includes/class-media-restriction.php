<?php
/**
 * Media Restriction Module.
 *
 * Restricts access to WordPress media attachments and files stored in the
 * protected directory based on WordPress roles or SSO login status. Provides
 * rewrite rules for proxying file requests through PHP to enforce access
 * control before delivering file content.
 *
 * @package OpenAccessSSO
 * @since   1.2.0
 */

namespace OpenAccessSSO; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedNamespaceFound -- OpenAccessSSO is the plugin's unique namespace (a valid prefix per the WP plugin guidelines).

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Media_Restriction
 *
 * Implements media and file access control by intercepting file requests
 * via rewrite rules, checking user roles/SSO status, and serving files
 * directly via PHP rather than exposing direct URLs.
 *
 * @since 1.2.0
 */
class Media_Restriction implements Module_Interface {

	/**
	 * Name of the protected uploads subdirectory.
	 *
	 * @since 1.2.0
	 * @var string
	 */
	private const PROTECTED_DIR = 'oasso-protected';

	/**
	 * Static flag to prevent infinite recursion in filter_attachment_url().
	 *
	 * @since 1.2.0
	 * @var bool
	 */
	private static bool $filtering = false;

	/**
	 * Return the unique slug for this module.
	 *
	 * @since 1.2.0
	 *
	 * @return string Module slug.
	 */
	public function get_slug(): string {
		return 'media_restriction';
	}

	/**
	 * Check whether the module can run in the current environment.
	 *
	 * Media restriction is always available — no extra prerequisites.
	 *
	 * @since 1.2.0
	 *
	 * @return bool Always true.
	 */
	public function is_available(): bool {
		return true;
	}

	/**
	 * Initialise the module by registering WordPress hooks.
	 *
	 * Registers rewrite rules, query vars, template_redirect interceptor,
	 * attachment URL filter, attachment field UI, and an admin notice if
	 * the page_restriction module is not enabled.
	 *
	 * @since 1.2.0
	 *
	 * @return void
	 */
	public function init(): void {
		add_action( 'init', array( $this, 'register_rewrite_rules' ) );
		add_filter( 'query_vars', array( $this, 'register_query_vars' ) );
		add_action( 'template_redirect', array( $this, 'handle_file_request' ), 5 );
		// Priority 6 — after the gateway handler: heals stale canonical URLs
		// (baked into editors, cached pages, bookmarks) for authorized users.
		add_action( 'template_redirect', array( $this, 'maybe_redirect_stale_canonical_url' ), 6 );
		add_filter( 'wp_get_attachment_url', array( $this, 'filter_attachment_url' ), 10, 2 );
		add_filter( 'attachment_fields_to_edit', array( $this, 'add_protection_status_field' ), 10, 2 );

		// A3 fail-secure path resolution (spec §4): the canonical meta keeps
		// the original path; these filters resolve/protect the token location
		// only while the plugin is active.
		add_filter( 'get_attached_file', array( Media_Relocator::class, 'filter_get_attached_file' ), 10, 2 );
		add_filter( 'wp_update_attachment_metadata', array( Media_Relocator::class, 'normalize_metadata_writeback' ), 10, 2 );
		add_filter( 'update_attached_file', array( Media_Relocator::class, 'normalize_attached_file_writeback' ), 10, 2 );

		// A3 relocation triggers (spec §5) — all converge on recompute().
		add_action( 'oasso_post_restriction_changed', array( Media_Relocator::class, 'recompute_post_children' ) );
		add_filter( 'wp_generate_attachment_metadata', array( Media_Relocator::class, 'filter_generated_metadata' ), 9999, 2 );
		add_action( 'wp_media_attach_action', array( Media_Relocator::class, 'on_media_attach_action' ), 10, 2 );
		add_action( 'attachment_updated', array( Media_Relocator::class, 'on_attachment_updated' ), 10, 3 );
		add_action( 'before_delete_post', array( Media_Relocator::class, 'capture_children_before_delete' ) );
		add_action( 'deleted_post', array( Media_Relocator::class, 'recompute_after_delete' ) );
		// delete_attachment fires BEFORE core deletes the files — the callback
		// only captures the token; the emptied dir is removed at shutdown.
		add_action( 'delete_attachment', array( Media_Relocator::class, 'on_delete_attachment' ) );

		// A3 URL-surface coverage (spec §6) — every emitter of attachment
		// URLs must produce gateway URLs for protected-or-relocated files.
		add_filter( 'image_downsize', array( $this, 'filter_image_downsize' ), 10, 3 );
		add_filter( 'wp_calculate_image_srcset', array( $this, 'filter_srcset' ), 10, 5 );
		add_filter( 'wp_get_attachment_image_attributes', array( $this, 'filter_image_attributes' ), 10, 3 );
		add_filter( 'wp_get_original_image_url', array( $this, 'filter_original_image_url' ), 10, 2 );
		add_filter( 'the_content', array( $this, 'filter_the_content' ), 100 );

		// Show admin notice if Access Control module isn't active.
		if ( ! oasso_is_module_enabled( 'page_restriction' ) ) {
			add_action( 'admin_notices', array( $this, 'notice_page_restriction_required' ) );
		}

		add_action( 'admin_notices', array( $this, 'notice_pending_relocation' ) );

		// Flush rewrite rules once after (re)provisioning — deferred to
		// wp_loaded: at plugins_loaded $wp_rewrite doesn't exist yet and
		// flush_rewrite_rules() silently no-ops while destroying the
		// transient (VM-verified post-upgrade 404s). wp_loaded runs after
		// init, so our rewrite rules are registered before the flush.
		add_action( 'wp_loaded', array( $this, 'maybe_flush_rewrite_rules' ) );
	}

	/**
	 * Flush rewrite rules if the protected directory/gateway rules were just
	 * (re)provisioned. Hooked to wp_loaded (see init()) so $wp_rewrite exists
	 * and our own rewrite rules are already registered.
	 *
	 * @since 2.4.0
	 *
	 * @return void
	 */
	public function maybe_flush_rewrite_rules(): void {
		if ( get_transient( 'oasso_media_flush_needed' ) ) {
			delete_transient( 'oasso_media_flush_needed' );
			flush_rewrite_rules();
		}
	}

	/**
	 * Register custom rewrite rules for protected file access.
	 *
	 * Adds two rewrite rules:
	 *  - /oasso-file/{id} — serves a WordPress attachment by ID.
	 *  - /oasso-protected/{path} — serves a file from the protected directory.
	 *
	 * @since 1.2.0
	 *
	 * @return void
	 */
	public function register_rewrite_rules(): void {
		add_rewrite_rule( '^oasso-file/(\d+)(?:/([a-zA-Z0-9_-]+))?/?$', 'index.php?oasso_file=$matches[1]&oasso_file_size=$matches[2]', 'top' );
		add_rewrite_rule( '^oasso-protected/(.+)$', 'index.php?oasso_protected_file=$matches[1]', 'top' );
	}

	/**
	 * Register custom query variables.
	 *
	 * @since 1.2.0
	 *
	 * @param array $vars Existing query vars.
	 *
	 * @return array Modified query vars.
	 */
	public function register_query_vars( array $vars ): array {
		$vars[] = 'oasso_file';
		$vars[] = 'oasso_file_size';
		$vars[] = 'oasso_protected_file';
		return $vars;
	}

	/**
	 * Intercept file requests on template_redirect (priority 5).
	 *
	 * Routes to the appropriate handler based on which query var is present.
	 *
	 * @since 1.2.0
	 *
	 * @return void
	 */
	public function handle_file_request(): void {
		// Skip SSO/ACS/SLO endpoints to avoid interfering with SAML flows.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( isset( $_GET['oasso_sso'] ) || isset( $_GET['oasso_acs'] ) || isset( $_GET['oasso_slo'] ) ) {
			return;
		}

		$attachment_id = absint( get_query_var( 'oasso_file' ) );
		$relative_path = sanitize_text_field( get_query_var( 'oasso_protected_file' ) );
		$size          = sanitize_key( (string) get_query_var( 'oasso_file_size' ) );

		if ( ! $attachment_id && ! $relative_path ) {
			return;
		}

		if ( $attachment_id ) {
			$this->serve_attachment( $attachment_id, $size );
		} else {
			$this->serve_protected_file( $relative_path );
		}
	}

	/**
	 * Serve a WordPress attachment, enforcing access controls.
	 *
	 * Checks if the attachment is protected, verifies user access based on
	 * the parent post's restriction meta, then streams the file.
	 *
	 * @since 1.2.0
	 *
	 * @param int    $attachment_id The attachment post ID.
	 * @param string $size          Registered size name, 'original', or '' for the main file.
	 *
	 * @return void
	 */
	private function serve_attachment( int $attachment_id, string $size = '' ): void {
		$post = get_post( $attachment_id );

		if ( ! $post || 'attachment' !== $post->post_type ) {
			wp_die(
				esc_html__( 'File not found.', 'open-access-sso' ),
				esc_html__( 'Not Found', 'open-access-sso' ),
				array( 'response' => 404 )
			);
		}

		// If not protected, redirect to the real URL — EXCEPT for relocated
		// files: their real URL is the secret token path, and even the
		// relocated-but-unprotected state (awaiting self-heal) must stream
		// through the gateway rather than emit it (spec §6).
		if ( ! self::is_attachment_protected( $attachment_id )
			&& ! Media_Relocator::is_relocated( $attachment_id ) ) {
			self::$filtering = true;
			$direct_url      = wp_get_attachment_url( $attachment_id );
			self::$filtering = false;

			if ( $direct_url ) {
				wp_safe_redirect( $direct_url );
				exit;
			}
		}

		// Relocated-but-unprotected: public by policy, merely not yet moved
		// back — stream without restriction checks (spec §6).
		$skip_access_check = ! self::is_attachment_protected( $attachment_id )
			&& Media_Relocator::is_relocated( $attachment_id );

		if ( ! $skip_access_check ) {
			// Get restriction settings from the parent post.
			$parent_id     = $post->post_parent;
			$allowed_roles = array();
			$sso_only      = false;

			if ( $parent_id ) {
				$meta_roles = get_post_meta( $parent_id, '_oasso_restrict_roles', true );
				$allowed_roles = is_array( $meta_roles ) ? $meta_roles : array();
				$sso_only      = (bool) get_post_meta( $parent_id, '_oasso_restrict_sso_only', true );
			}

			// The /oasso-file/{id} route serves the same physical files as the
			// /oasso-protected/{path} route, so it must honour the same opt-in
			// "Require SSO for the protected directory" policy (CWE-276) — otherwise
			// a non-SSO user could fetch a protected-directory file via this route.
			if ( self::file_in_protected_dir( $attachment_id )
				&& (bool) oasso_get_setting( 'media_protected_dir_require_sso', false ) ) {
				$sso_only = true;
			}

			$this->check_user_access( $allowed_roles, $sso_only );
		}

		$file_path = self::resolve_size_file( $attachment_id, $size );

		// Containment: whatever path resolution produced must live inside the
		// uploads tree (the protected-dir route already does this; the by-ID
		// route previously trusted get_attached_file() blindly — spec §6).
		$upload_dir = wp_upload_dir();
		$real_file  = $file_path ? realpath( $file_path ) : false;
		$real_base  = realpath( $upload_dir['basedir'] );

		if ( false === $real_file || false === $real_base
			|| ! str_starts_with( $real_file, trailingslashit( $real_base ) ) ) {
			wp_die(
				esc_html__( 'File not found.', 'open-access-sso' ),
				esc_html__( 'Not Found', 'open-access-sso' ),
				array( 'response' => 404 )
			);
		}

		$this->serve_file( $real_file );
	}

	/**
	 * Serve a file from the protected uploads directory.
	 *
	 * Validates the path, checks user access, then streams the file.
	 *
	 * @since 1.2.0
	 *
	 * @param string $relative_path The path relative to the protected directory.
	 *
	 * @return void
	 */
	private function serve_protected_file( string $relative_path ): void {
		// Strip path traversal attempts, null bytes, and leading slashes.
		// Loop until no more traversal sequences remain (e.g. '....//'' → '../' → '').
		do {
			$prev          = $relative_path;
			$relative_path = str_replace( array( '..', "\0" ), '', $relative_path );
		} while ( $relative_path !== $prev );
		$relative_path = ltrim( $relative_path, '/' );

		$upload_dir   = wp_upload_dir();
		$protected    = trailingslashit( $upload_dir['basedir'] ) . self::PROTECTED_DIR;
		$abs_path     = $protected . '/' . $relative_path;

		// Use realpath to resolve any remaining symlinks or . components.
		$real_path      = realpath( $abs_path );
		$real_protected = realpath( $protected );

		if ( false === $real_path || false === $real_protected || 0 !== strpos( $real_path, trailingslashit( $real_protected ) ) ) {
			wp_die(
				esc_html__( 'File not found.', 'open-access-sso' ),
				esc_html__( 'Not Found', 'open-access-sso' ),
				array( 'response' => 404 )
			);
		}

		// Determine allowed roles from plugin settings.
		$allowed_roles = oasso_get_setting( 'media_protected_dir_roles', array() );
		if ( ! is_array( $allowed_roles ) ) {
			$allowed_roles = array();
		}

		// Opt-in: when "Require SSO for the protected directory" is enabled
		// (default off), only SSO-linked sessions may fetch protected files —
		// otherwise an empty role list means "any logged-in user" (CWE-276).
		$require_sso = (bool) oasso_get_setting( 'media_protected_dir_require_sso', false );

		$this->check_user_access( $allowed_roles, $require_sso );

		$this->serve_file( $real_path );
	}

	/**
	 * Check whether the current user meets the access requirements.
	 *
	 * Administrators always pass. Unauthenticated users are redirected to
	 * the login page. SSO-only and role checks apply to logged-in users.
	 * On failure, outputs a 403 error page.
	 *
	 * @since 1.2.0
	 *
	 * @param array $allowed_roles List of role slugs that are permitted (empty = any logged-in user).
	 * @param bool  $sso_only      Whether SSO authentication is required.
	 *
	 * @return bool True on success (failure terminates execution via redirect/wp_die).
	 */
	private function check_user_access( array $allowed_roles, bool $sso_only ): bool {
		// Administrators always have access.
		if ( current_user_can( 'manage_options' ) ) {
			return true;
		}

		// Honour bypass methods (OASSO_BYPASS constant, signed cookie, ?oasso_bypass_key).
		if ( oasso_is_bypass_active() ) {
			return true;
		}

		// Honour bypass URL paths (same list used by Page Restrictor's require-login-all-pages).
		$bypass_urls = oasso_get_setting( 'bypass_urls', array() );
		if ( ! empty( $bypass_urls ) && is_array( $bypass_urls ) ) {
			$current      = isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
			$current_path = wp_parse_url( $current, PHP_URL_PATH ) ?? '';

			foreach ( $bypass_urls as $bypass_url ) {
				$bypass_url = trim( $bypass_url );
				if ( ! empty( $bypass_url ) && 0 === strpos( $current_path, $bypass_url ) ) {
					return true;
				}
			}
		}

		// Redirect unauthenticated users to SSO (single IdP) or wp-login.php (multiple IdPs).
		if ( ! is_user_logged_in() ) {
			$redirect_to = isset( $_SERVER['REQUEST_URI'] ) ? home_url( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) : home_url();

			$idp_config   = new IdP_Config();
			$enabled_idps = $idp_config->get_enabled();

			if ( count( $enabled_idps ) === 1 ) {
				$sso_url = add_query_arg(
					array(
						'oasso_sso'    => '1',
						'idp'         => array_key_first( $enabled_idps ),
						'redirect_to' => $redirect_to,
						'_oasso_nonce' => wp_create_nonce( 'oasso-sso-initiate' ),
					),
					site_url( '/' )
				);
				wp_safe_redirect( $sso_url );
			} else {
				wp_safe_redirect( wp_login_url( $redirect_to ) );
			}
			exit;
		}

		// SSO-only check.
		if ( $sso_only ) {
			$has_sso = get_user_meta( get_current_user_id(), 'oasso_idp', true );
			if ( ! $has_sso ) {
				wp_die(
					esc_html__( 'Access denied. This file requires SSO authentication.', 'open-access-sso' ),
					esc_html__( 'Access Restricted', 'open-access-sso' ),
					array( 'response' => 403 )
				);
			}
		}

		// Role check — empty list means any logged-in user may access.
		if ( ! empty( $allowed_roles ) ) {
			$user = wp_get_current_user();
			$has_required_role = ! empty( array_intersect( $allowed_roles, $user->roles ) );

			if ( ! $has_required_role ) {
				wp_die(
					esc_html__( 'You do not have permission to access this file.', 'open-access-sso' ),
					esc_html__( 'Access Restricted', 'open-access-sso' ),
					array( 'response' => 403 )
				);
			}
		}

		return true;
	}

	/**
	 * Stream a file to the browser with appropriate headers.
	 *
	 * Detects the MIME type and sets Content-Disposition to either inline
	 * (for images, PDFs, text) or attachment for other file types.
	 *
	 * @since 1.2.0
	 *
	 * @param string $file_path Absolute path to the file to serve.
	 *
	 * @return void
	 */
	private function serve_file( string $file_path ): void {
		$mime = wp_check_filetype( basename( $file_path ) );
		$type = $mime['type'] ?: 'application/octet-stream';

		$inline_types = array( 'image/', 'application/pdf', 'text/' );
		$disposition  = 'attachment';

		foreach ( $inline_types as $prefix ) {
			if ( str_starts_with( $type, $prefix ) ) {
				$disposition = 'inline';
				break;
			}
		}

		$filename      = basename( $file_path );
		$file_size_raw = filesize( $file_path );
		// false → size unknown: 0 is fine as an ETag input, but Content-Length
		// and Range handling must not treat it as a real size (see below).
		$file_size = ( false === $file_size_raw ) ? 0 : (int) $file_size_raw;
		$mtime     = (int) filemtime( $file_path );
		$etag      = '"' . md5( $file_path . '|' . $file_size . '|' . $mtime ) . '"';

		// Conditional requests: the gateway is now the ONLY delivery path for
		// protected media, so browsers must be able to revalidate (spec §6).
		$if_modified = isset( $_SERVER['HTTP_IF_MODIFIED_SINCE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_IF_MODIFIED_SINCE'] ) ) : null;
		$if_none     = isset( $_SERVER['HTTP_IF_NONE_MATCH'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_IF_NONE_MATCH'] ) ) : null;

		// Discard any buffered output BEFORE emitting headers: the 304/416
		// branches below exit early, and content sitting in an active buffer
		// (zlib.output_compression, caching/minifier plugins) would otherwise
		// be flushed by wp_ob_end_flush_all() at shutdown AFTER our headers —
		// putting a body on a bodiless 304/416 response (RFC 7232).
		if ( ob_get_level() ) {
			ob_end_clean();
		}

		header( 'Cache-Control: private, no-store' );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Accept-Ranges: bytes' );
		header( 'Last-Modified: ' . gmdate( 'D, d M Y H:i:s', $mtime ) . ' GMT' );
		header( 'ETag: ' . $etag );

		if ( self::is_not_modified( $mtime, $etag, $if_modified, $if_none ) ) {
			http_response_code( 304 );
			exit;
		}

		header( 'Content-Type: ' . $type );
		header( 'Content-Disposition: ' . $disposition . '; filename="' . rawurlencode( $filename ) . '"' );

		// Range serving needs a real size — when filesize() failed, fall back
		// to a full-body 200 (without Content-Length), never a bogus 206/416.
		$range = null;
		if ( false !== $file_size_raw ) {
			$range_header = isset( $_SERVER['HTTP_RANGE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_RANGE'] ) ) : null;
			$range        = self::compute_range( $range_header, $file_size );
		}

		if ( is_array( $range ) && ! empty( $range['unsatisfiable'] ) ) {
			http_response_code( 416 );
			header( 'Content-Range: bytes */' . $file_size );
			exit;
		}

		if ( is_array( $range ) ) {
			// Single-range 206 — required for <video> seeking on iOS/Safari.
			// Open BEFORE emitting the 206 status so a TOCTOU failure (file
			// vanished since the containment check) can still 404 cleanly.
			$handle = fopen( $file_path, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- chunked range streaming.
			if ( false === $handle ) {
				wp_die(
					esc_html__( 'File not found.', 'open-access-sso' ),
					esc_html__( 'Not Found', 'open-access-sso' ),
					array( 'response' => 404 )
				);
			}

			$length = $range['end'] - $range['start'] + 1;
			http_response_code( 206 );
			header( 'Content-Range: bytes ' . $range['start'] . '-' . $range['end'] . '/' . $file_size );
			header( 'Content-Length: ' . $length );

			fseek( $handle, $range['start'] );
			$remaining = $length;
			while ( $remaining > 0 && ! feof( $handle ) ) {
				$chunk = fread( $handle, min( 8192, $remaining ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
				if ( false === $chunk ) {
					break;
				}
				echo $chunk; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- raw file bytes.
				$remaining -= strlen( $chunk );
			}
			fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
			exit;
		}

		if ( false !== $file_size_raw ) {
			header( 'Content-Length: ' . $file_size );
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile -- streaming; WP_Filesystem would buffer the whole file.
		readfile( $file_path );
		exit;
	}

	/**
	 * Determine whether a given attachment should be access-controlled.
	 *
	 * An attachment is considered protected if its parent post has restriction
	 * meta set, or if its file path resides in the protected uploads directory.
	 *
	 * @since 1.2.0
	 *
	 * @param int $attachment_id The attachment post ID.
	 *
	 * @return bool True if the attachment is protected.
	 */
	public static function is_attachment_protected( int $attachment_id ): bool {
		$post = get_post( $attachment_id );

		if ( ! $post ) {
			return false;
		}

		// Check 1: parent post has restriction meta.
		$parent_id = $post->post_parent;
		if ( $parent_id ) {
			$has_roles   = (bool) get_post_meta( $parent_id, '_oasso_restrict_roles', true );
			$has_sso     = (bool) get_post_meta( $parent_id, '_oasso_restrict_sso_only', true );
			if ( $has_roles || $has_sso ) {
				return true;
			}
		}

		// Check 2: file lives inside the protected directory.
		if ( self::file_in_protected_dir( $attachment_id ) ) {
			return true;
		}

		return false;
	}

	/**
	 * Whether the attachment's backing file lives inside the protected uploads
	 * directory (oasso-protected/). Used both to decide an attachment is
	 * directory-protected and to apply the protected-directory "Require SSO"
	 * policy on the /oasso-file/{id} route (CWE-276).
	 *
	 * @since 2.1.5
	 *
	 * @param int $attachment_id The attachment post ID.
	 * @return bool
	 */
	private static function file_in_protected_dir( int $attachment_id ): bool {
		$file_path = get_attached_file( $attachment_id );
		if ( ! $file_path ) {
			return false;
		}

		$upload_dir    = wp_upload_dir();
		$protected_dir = trailingslashit( $upload_dir['basedir'] ) . self::PROTECTED_DIR . '/';

		return str_starts_with( $file_path, $protected_dir );
	}

	/**
	 * Resolve the absolute file path for a named size of an attachment.
	 *
	 * Size basenames are stored dir-relative to the main file, so variants of
	 * a relocated attachment resolve inside its token directory automatically
	 * (get_attached_file() is filtered while the plugin runs).
	 *
	 * @since 2.4.0
	 * @param int    $attachment_id Attachment post ID.
	 * @param string $size          Registered size name, 'original' (big-image
	 *                              pre-scale original), or '' for the main file.
	 * @return string Absolute path ('' when the main file is unknown).
	 */
	public static function resolve_size_file( int $attachment_id, string $size ): string {
		$main = (string) get_attached_file( $attachment_id );
		if ( '' === $main ) {
			return '';
		}
		if ( '' === $size ) {
			return $main;
		}

		$meta = wp_get_attachment_metadata( $attachment_id );
		$dir  = trailingslashit( dirname( $main ) );

		if ( 'original' === $size && is_array( $meta ) && ! empty( $meta['original_image'] ) ) {
			return $dir . $meta['original_image'];
		}
		if ( is_array( $meta ) && ! empty( $meta['sizes'][ $size ]['file'] ) ) {
			return $dir . $meta['sizes'][ $size ]['file'];
		}
		return $main; // Unknown size → the main file (spec §6).
	}

	/**
	 * Parse a Range header for single-range byte serving.
	 *
	 * @since 2.4.0
	 * @param string|null $range_header Raw Range header value.
	 * @param int         $file_size    File size in bytes.
	 * @return array|null null → serve full 200 body; ['unsatisfiable' => true]
	 *                    → respond 416; else ['start' => int, 'end' => int].
	 */
	public static function compute_range( ?string $range_header, int $file_size ): ?array {
		if ( null === $range_header || $file_size <= 0
			|| ! preg_match( '/^bytes=(\d*)-(\d*)$/', trim( $range_header ), $m ) ) {
			return null; // No/malformed/multi-range header → full body (spec §6).
		}
		list( , $start_raw, $end_raw ) = $m;
		if ( '' === $start_raw && '' === $end_raw ) {
			return null;
		}
		if ( '' === $start_raw ) {
			// Suffix range: last N bytes.
			$len   = min( (int) $end_raw, $file_size );
			if ( 0 === $len ) {
				return array( 'unsatisfiable' => true );
			}
			return array( 'start' => $file_size - $len, 'end' => $file_size - 1 );
		}
		$start = (int) $start_raw;
		$end   = ( '' === $end_raw ) ? $file_size - 1 : min( (int) $end_raw, $file_size - 1 );
		if ( $start >= $file_size || $start > $end ) {
			return array( 'unsatisfiable' => true );
		}
		return array( 'start' => $start, 'end' => $end );
	}

	/**
	 * Conditional-request check (If-None-Match wins over If-Modified-Since).
	 *
	 * @since 2.4.0
	 * @param int         $mtime             File modification time (unix).
	 * @param string      $etag              Our ETag (quoted).
	 * @param string|null $if_modified_since Raw header value.
	 * @param string|null $if_none_match     Raw header value.
	 * @return bool True → respond 304.
	 */
	public static function is_not_modified( int $mtime, string $etag, ?string $if_modified_since, ?string $if_none_match ): bool {
		if ( null !== $if_none_match && '' !== $if_none_match ) {
			return trim( $if_none_match ) === $etag;
		}
		if ( null !== $if_modified_since && '' !== $if_modified_since ) {
			$since = strtotime( $if_modified_since );
			return false !== $since && $mtime <= $since;
		}
		return false;
	}

	/**
	 * Return the proxied URL for accessing an attachment.
	 *
	 * @since 1.2.0
	 * @since 2.4.0 Added the optional $size segment.
	 *
	 * @param int    $attachment_id The attachment post ID.
	 * @param string $size          Optional registered size name (or 'original').
	 *
	 * @return string The protected proxy URL.
	 */
	public static function get_protected_url( int $attachment_id, string $size = '' ): string {
		$path = 'oasso-file/' . $attachment_id;
		if ( '' !== $size ) {
			$path .= '/' . rawurlencode( $size );
		}
		return home_url( $path );
	}

	/**
	 * Filter the attachment URL to return the protected proxy URL when needed.
	 *
	 * Uses a static flag to prevent infinite recursion when calling
	 * wp_get_attachment_url() internally.
	 *
	 * @since 1.2.0
	 *
	 * @param string $url           The original attachment URL.
	 * @param int    $attachment_id The attachment post ID.
	 *
	 * @return string The filtered URL.
	 */
	public function filter_attachment_url( string $url, int $attachment_id ): string {
		if ( self::$filtering ) {
			return $url;
		}

		if ( self::should_gateway( $attachment_id ) ) {
			return self::get_protected_url( $attachment_id );
		}

		return $url;
	}

	/**
	 * Add a read-only protection status field to the attachment edit form.
	 *
	 * @since 1.2.0
	 *
	 * @param array    $form_fields Existing attachment form fields.
	 * @param \WP_Post $post        The attachment post object.
	 *
	 * @return array Modified form fields.
	 */
	public function add_protection_status_field( array $form_fields, \WP_Post $post ): array {
		$attachment_id = $post->ID;
		$parent_id     = $post->post_parent;
		$value         = '';

		if ( $parent_id ) {
			$has_roles = (bool) get_post_meta( $parent_id, '_oasso_restrict_roles', true );
			$has_sso   = (bool) get_post_meta( $parent_id, '_oasso_restrict_sso_only', true );

			if ( $has_roles || $has_sso ) {
				$parent_title = get_the_title( $parent_id );
				$parent_url   = get_edit_post_link( $parent_id );
				$value        = sprintf(
					/* translators: %s: parent post title (linked to edit screen) */
					__( 'Protected via parent: %s', 'open-access-sso' ),
					'<a href="' . esc_url( $parent_url ) . '">' . esc_html( $parent_title ) . '</a>'
				);
			}
		}

		if ( ! $value ) {
			$file_path = get_attached_file( $attachment_id );
			if ( $file_path ) {
				$upload_dir    = wp_upload_dir();
				$protected_dir = trailingslashit( $upload_dir['basedir'] ) . self::PROTECTED_DIR . '/';
				if ( str_starts_with( $file_path, $protected_dir ) ) {
					$value = esc_html__( 'Protected via directory', 'open-access-sso' );
				}
			}
		}

		if ( ! $value ) {
			$value = esc_html__( 'Not protected', 'open-access-sso' );
		}

		// A3: surface relocation state + a broken-file health flag directly
		// on the attachment edit screen (spec §7).
		if ( Media_Relocator::is_relocated( $attachment_id ) ) {
			$file_ok = file_exists( (string) get_attached_file( $attachment_id ) );
			$value  .= ' — ' . esc_html__( 'file relocated to the private area', 'open-access-sso' );
			if ( ! $file_ok ) {
				$value .= ' <strong>' . esc_html__( '(file missing!)', 'open-access-sso' ) . '</strong>';
			}
		}

		$form_fields['oasso_protection'] = array(
			'label' => esc_html__( 'OSSA Protection', 'open-access-sso' ),
			'input' => 'html',
			'html'  => '<span>' . $value . '</span>',
			'helps' => esc_html__( 'Whether this file is served through the Open Access SSO file proxy.', 'open-access-sso' ),
		);

		return $form_fields;
	}

	/**
	 * Output an admin notice informing that the Access Control module is recommended.
	 *
	 * @since 1.2.0
	 *
	 * @return void
	 */
	public function notice_page_restriction_required(): void {
		?>
		<div class="notice notice-info">
			<p>
				<?php
				esc_html_e(
					'Open Access SSO: The Media / File Restriction module works best with the Access Control module enabled. Enable it in the plugin dashboard under Enabled Modules.',
					'open-access-sso'
				);
				?>
			</p>
		</div>
		<?php
	}

	/**
	 * Plugin-pages-only notice pointing at the migration button while
	 * protected files remain at public URLs (spec §7 — no site-wide nag).
	 *
	 * @since 2.4.0
	 * @return void
	 */
	public function notice_pending_relocation(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only page check.
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		if ( ! str_starts_with( $page, 'open-access-sso' ) || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		if ( ! (bool) oasso_get_setting( 'media_relocate_files', true ) ) {
			return; // The kill-switch warning on the card covers this state.
		}
		$counts  = get_transient( 'oasso_media_counts' );
		$pending = is_array( $counts ) ? (int) ( $counts['pending'] ?? 0 ) : count( Media_Relocator::query_pending_ids( 1 ) );
		if ( $pending < 1 ) {
			return;
		}
		?>
		<div class="notice notice-warning">
			<p>
				<?php esc_html_e( 'Open Access SSO: some protected media files are still at their public uploads URLs. Open Access Control → Media settings and run "Relocate existing protected media".', 'open-access-sso' ); ?>
			</p>
		</div>
		<?php
	}

	/**
	 * Create the protected uploads directory with access controls.
	 *
	 * Creates wp-content/uploads/oasso-protected/ (if it does not exist),
	 * then writes an .htaccess file that denies all direct HTTP access and
	 * an index.php placeholder. Sets a transient to trigger a rewrite rule
	 * flush on the next request.
	 *
	 * @since 1.2.0
	 *
	 * @return void
	 */
	public static function create_protected_directory(): void {
		$upload_dir    = wp_upload_dir();
		$protected_dir = trailingslashit( $upload_dir['basedir'] ) . self::PROTECTED_DIR;

		if ( ! wp_mkdir_p( $protected_dir ) ) {
			return;
		}

		// Apache 2.4 syntax first; 2.2 fallback for hosts without authz_core —
		// same dual-syntax block Media_Relocator::ensure_private_root() writes
		// (spec §4). Always rewritten (no exists-guard) so upgrades refresh a
		// stale single-syntax file left by a pre-2.4.0 install; idempotent.
		$htaccess = $protected_dir . '/.htaccess';
		$htaccess_contents = "# Open Access SSO — deny all direct access to protected media.\n"
			. "<IfModule mod_authz_core.c>\n\tRequire all denied\n</IfModule>\n"
			. "<IfModule !mod_authz_core.c>\n\tDeny from all\n</IfModule>\n"
			. "Options -Indexes\n";
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		file_put_contents( $htaccess, $htaccess_contents );

		$index = $protected_dir . '/index.php';
		if ( ! file_exists( $index ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			file_put_contents( $index, "<?php\n// Silence is golden.\n" );
		}

		set_transient( 'oasso_media_flush_needed', true, HOUR_IN_SECONDS );
	}

	/**
	 * Per-request memo for query_gateway_attachment_ids().
	 *
	 * @since 2.4.0
	 * @var array|null
	 */
	private static ?array $gateway_ids_cache = null;

	/**
	 * Per-request memo for the content-rewrite path map (uploads-relative
	 * path → gateway URL). Archive/loop pages fire the_content once per post
	 * and the map build costs several meta reads per gated attachment, so it
	 * is built once per request. Only the production path (null candidate
	 * IDs) reads/writes this cache.
	 *
	 * @since 2.4.0
	 * @var array|null
	 */
	private static ?array $gateway_path_map_cache = null;

	/**
	 * Reset the per-request URL caches (test seam + invalidation after
	 * relocate/restore commits and bulk ops).
	 *
	 * @since 2.4.0
	 * @return void
	 */
	public static function reset_url_caches(): void {
		self::$gateway_ids_cache      = null;
		self::$gateway_path_map_cache = null;
	}

	/**
	 * Whether an attachment's URLs must point at the gateway: protected OR
	 * relocated. The relocated leg is the §6 robustness invariant — a file
	 * whose restriction meta was removed out-of-band must never surface its
	 * token path while it awaits self-heal.
	 *
	 * @since 2.4.0
	 * @param int $attachment_id Attachment post ID.
	 * @return bool
	 */
	public static function should_gateway( int $attachment_id ): bool {
		return self::is_attachment_protected( $attachment_id )
			|| Media_Relocator::is_relocated( $attachment_id );
	}

	/**
	 * Filter: image_downsize — emit gateway size URLs for gated attachments.
	 * Also fixes the pre-A3 bug where basename substitution produced broken
	 * /oasso-file/{size-basename} URLs matching no rewrite rule.
	 *
	 * @since 2.4.0
	 * @param bool|array   $out           Short-circuit value from earlier filters.
	 * @param int          $attachment_id Attachment post ID.
	 * @param string|array $size          Requested size.
	 * @return bool|array
	 */
	public static function filter_image_downsize( $out, $attachment_id, $size ) {
		$attachment_id = (int) $attachment_id;
		if ( false !== $out || ! self::should_gateway( $attachment_id ) ) {
			return $out;
		}
		$meta = wp_get_attachment_metadata( $attachment_id );
		if ( ! is_array( $meta ) ) {
			return array( self::get_protected_url( $attachment_id ), 0, 0, false );
		}
		if ( is_string( $size ) && 'full' !== $size && ! empty( $meta['sizes'][ $size ] ) ) {
			$s = $meta['sizes'][ $size ];
			return array(
				self::get_protected_url( $attachment_id, $size ),
				(int) ( $s['width'] ?? 0 ),
				(int) ( $s['height'] ?? 0 ),
				true,
			);
		}
		// 'full', array sizes, and unknown names → the main file.
		return array(
			self::get_protected_url( $attachment_id ),
			(int) ( $meta['width'] ?? 0 ),
			(int) ( $meta['height'] ?? 0 ),
			false,
		);
	}

	/**
	 * Filter: wp_calculate_image_srcset — content-path rewrite. Core builds
	 * candidates from the canonical metadata paths (dead 404 URLs, never the
	 * token); match each candidate BY BASENAME against the size files and map
	 * to gateway size URLs; the full-size candidate maps to the bare gateway
	 * URL; anything unmatched is dropped (spec §6).
	 *
	 * @since 2.4.0
	 * @param array  $sources       Srcset candidates keyed by width.
	 * @param array  $size_array    Requested width/height.
	 * @param string $image_src     The src the srcset accompanies.
	 * @param array  $image_meta    Attachment metadata.
	 * @param int    $attachment_id Attachment post ID.
	 * @return array
	 */
	public static function filter_srcset( $sources, $size_array, $image_src, $image_meta, $attachment_id ) {
		$attachment_id = (int) $attachment_id;
		if ( ! is_array( $sources ) || ! self::should_gateway( $attachment_id ) ) {
			return $sources;
		}

		$by_basename = array();
		foreach ( (array) ( $image_meta['sizes'] ?? array() ) as $name => $s ) {
			if ( ! empty( $s['file'] ) ) {
				$by_basename[ basename( $s['file'] ) ] = self::get_protected_url( $attachment_id, (string) $name );
			}
		}
		if ( ! empty( $image_meta['file'] ) ) {
			$by_basename[ basename( $image_meta['file'] ) ] = self::get_protected_url( $attachment_id );
		}

		foreach ( $sources as $width => $source ) {
			$base = basename( (string) wp_parse_url( $source['url'], PHP_URL_PATH ) );
			if ( isset( $by_basename[ $base ] ) ) {
				$sources[ $width ]['url'] = $by_basename[ $base ];
			} else {
				unset( $sources[ $width ] ); // Never emit an unmapped uploads URL.
			}
		}
		return $sources;
	}

	/**
	 * Filter: wp_get_attachment_image_attributes — template-path srcset
	 * REBUILD. On this path the src is already a gateway URL, which contains
	 * no size basename, so core's wp_calculate_image_srcset() bails before
	 * its filter ever fires — without this rebuild, authorized users lose
	 * responsive variants on featured/template images (spec §6).
	 *
	 * @since 2.4.0
	 * @param array        $attr       <img> attributes.
	 * @param \WP_Post     $attachment Attachment post.
	 * @param string|array $size       Requested size.
	 * @return array
	 */
	public static function filter_image_attributes( $attr, $attachment, $size ) {
		$attachment_id = (int) ( $attachment->ID ?? 0 );
		if ( ! $attachment_id || ! self::should_gateway( $attachment_id ) ) {
			return $attr;
		}
		$meta = wp_get_attachment_metadata( $attachment_id );
		if ( ! is_array( $meta ) || empty( $meta['sizes'] ) ) {
			unset( $attr['srcset'], $attr['sizes'] );
			return $attr;
		}
		$candidates = array();
		foreach ( $meta['sizes'] as $name => $s ) {
			if ( ! empty( $s['width'] ) ) {
				$candidates[ (int) $s['width'] ] = self::get_protected_url( $attachment_id, (string) $name ) . ' ' . (int) $s['width'] . 'w';
			}
		}
		if ( ! empty( $meta['width'] ) ) {
			$candidates[ (int) $meta['width'] ] = self::get_protected_url( $attachment_id ) . ' ' . (int) $meta['width'] . 'w';
		}
		if ( $candidates ) {
			ksort( $candidates );
			$attr['srcset'] = implode( ', ', $candidates );

			if ( empty( $attr['sizes'] ) ) {
				// Core's srcset builder bailed before the sizes attribute was
				// computed either, so rebuild it too (WP core's default form
				// for the requested size's display width).
				$width = 0;
				if ( is_string( $size ) && ! empty( $meta['sizes'][ $size ]['width'] ) ) {
					$width = (int) $meta['sizes'][ $size ]['width'];
				} elseif ( ! empty( $meta['width'] ) ) {
					// 'full', array sizes, and unknown names → the main width.
					$width = (int) $meta['width'];
				}
				if ( $width > 0 ) {
					$attr['sizes'] = sprintf( '(max-width: %1$dpx) 100vw, %1$dpx', $width );
				} else {
					// No resolvable display width: a width-descriptor srcset
					// without sizes makes the browser assume 100vw and fetch
					// oversized variants — worse than no srcset. Back out.
					unset( $attr['srcset'] );
				}
			}
		}
		return $attr;
	}

	/**
	 * Filter: wp_get_original_image_url — authorized delivery of the pre-scale
	 * original goes through the gateway (the unfiltered value is a dead
	 * canonical URL under the §4 model, not a leak — this is usability).
	 *
	 * @since 2.4.0
	 * @param string $url           Core-computed URL.
	 * @param int    $attachment_id Attachment post ID.
	 * @return string
	 */
	public static function filter_original_image_url( $url, $attachment_id ) {
		$attachment_id = (int) $attachment_id;
		if ( self::should_gateway( $attachment_id ) ) {
			return self::get_protected_url( $attachment_id, 'original' );
		}
		return $url;
	}

	/**
	 * Filter: the_content (priority 100) — thin production wrapper.
	 *
	 * @since 2.4.0
	 * @param string $content Post content.
	 * @return string
	 */
	public function filter_the_content( $content ) {
		return self::rewrite_content_urls( (string) $content, null );
	}

	/**
	 * Bounded gateway path map: uploads-relative path → array with the
	 * gateway 'url', attachment 'id', and 'size' name (mains, every size,
	 * original_image), built from canonical meta only. Memoized per request
	 * on the production path (null → query); a $candidate_ids test seam
	 * always builds fresh and never writes the cache.
	 *
	 * @since 2.4.0
	 * @param array|null $candidate_ids Test seam; null → query.
	 * @return array<string,array{url:string,id:int,size:string}>
	 */
	private static function build_gateway_path_map( ?array $candidate_ids ): array {
		if ( null === $candidate_ids && null !== self::$gateway_path_map_cache ) {
			return self::$gateway_path_map_cache;
		}

		$ids = $candidate_ids ?? self::query_gateway_attachment_ids();
		$map = array();
		foreach ( $ids as $id ) {
			$id   = (int) $id;
			$main = (string) get_post_meta( $id, '_wp_attached_file', true );
			if ( '' === $main ) {
				continue;
			}
			$dir          = dirname( $main );
			$dir          = ( '.' === $dir ) ? '' : trailingslashit( $dir );
			$map[ $main ] = array(
				'url'  => self::get_protected_url( $id ),
				'id'   => $id,
				'size' => '',
			);
			$meta         = wp_get_attachment_metadata( $id );
			foreach ( (array) ( $meta['sizes'] ?? array() ) as $name => $s ) {
				if ( ! empty( $s['file'] ) ) {
					$map[ $dir . $s['file'] ] = array(
						'url'  => self::get_protected_url( $id, (string) $name ),
						'id'   => $id,
						'size' => (string) $name,
					);
				}
			}
			if ( ! empty( $meta['original_image'] ) ) {
				$map[ $dir . $meta['original_image'] ] = array(
					'url'  => self::get_protected_url( $id, 'original' ),
					'id'   => $id,
					'size' => 'original',
				);
			}
		}

		if ( null === $candidate_ids ) {
			self::$gateway_path_map_cache = $map;
		}

		return $map;
	}

	/**
	 * template_redirect (priority 6): heal stale canonical URLs for
	 * authorized visitors.
	 *
	 * After relocation the canonical uploads URL 404s. Emit-time filters
	 * heal the FRONT END, but editors (TinyMCE, block editor, Elementor)
	 * render baked URLs raw — the operator saw a broken thumbnail for a
	 * relocated image in the page editor (live-verify finding, 2026-07-13).
	 * This handler catches the 404 and redirects to the gateway — but ONLY
	 * when the current visitor would pass the gateway's access check
	 * anyway. Unauthorized visitors keep the byte-identical 404: redirecting
	 * them (even to a login page) would disclose that the path maps to a
	 * protected file, and the A3 acceptance behavior "old URL 404s" must
	 * hold for them (spec §10 unavailable-but-SECRET).
	 *
	 * @since 2.4.0
	 * @return void
	 */
	public function maybe_redirect_stale_canonical_url(): void {
		// Zero-arg hook entry: WP_Hook invokes template_redirect callbacks
		// with an empty-string arg, so the seamed worker must NOT be the
		// registered callback (typed ?array param → TypeError → fatal 404
		// page; clone-caught). Healing is best-effort — never let it break
		// the response it is trying to improve.
		try {
			$this->heal_stale_canonical_url( null );
		} catch ( \Throwable $e ) {
			Debug_Logger::log(
				'media_exception',
				sprintf(
					'Stale-URL healer caught %1$s: %2$s at %3$s:%4$d',
					get_class( $e ),
					$e->getMessage(),
					$e->getFile(),
					$e->getLine()
				),
				array( 'code' => 'oasso_healer_exception' ),
				true
			);
		}
	}

	/**
	 * The healer proper — see maybe_redirect_stale_canonical_url().
	 *
	 * @since 2.4.0
	 * @param array|null $candidate_ids Test seam; null → query.
	 * @return void
	 */
	public function heal_stale_canonical_url( ?array $candidate_ids = null ): void {
		if ( ! is_404() ) {
			return;
		}

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.NonceVerification.Recommended -- read-only path inspection; parsed and prefix-matched below.
		$request = isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : '';
		$path    = (string) ( wp_parse_url( $request, PHP_URL_PATH ) ?? '' );
		if ( '' === $path ) {
			return;
		}

		$upload_dir = wp_upload_dir();
		$base_path  = wp_parse_url( $upload_dir['baseurl'] ?? '', PHP_URL_PATH );
		$base_path  = $base_path ? rtrim( $base_path, '/' ) : '/wp-content/uploads';
		if ( ! str_starts_with( $path, $base_path . '/' ) ) {
			return;
		}

		$rel   = rawurldecode( substr( $path, strlen( $base_path ) + 1 ) );
		$map   = self::build_gateway_path_map( $candidate_ids );
		$entry = $map[ $rel ] ?? null;
		if ( null === $entry ) {
			return;
		}

		if ( ! $this->user_would_pass_access_quietly( (int) $entry['id'] ) ) {
			return;
		}

		wp_safe_redirect( $entry['url'] );
		exit;
	}

	/**
	 * Quiet twin of check_user_access(): evaluates the same policy the
	 * gateway enforces for an attachment, but never redirects, dies, or
	 * writes — a plain boolean for callers that must preserve the current
	 * response on failure (the stale-URL healer).
	 *
	 * @since 2.4.0
	 * @param int $attachment_id Attachment post ID.
	 * @return bool
	 */
	private function user_would_pass_access_quietly( int $attachment_id ): bool {
		if ( current_user_can( 'manage_options' ) || oasso_is_bypass_active() ) {
			return true;
		}

		// Relocated-but-unprotected: public by policy (spec §6).
		if ( ! self::is_attachment_protected( $attachment_id )
			&& Media_Relocator::is_relocated( $attachment_id ) ) {
			return true;
		}

		if ( ! is_user_logged_in() ) {
			return false;
		}

		$post          = get_post( $attachment_id );
		$parent_id     = $post ? (int) $post->post_parent : 0;
		$allowed_roles = array();
		$sso_only      = false;
		if ( $parent_id ) {
			$meta_roles    = get_post_meta( $parent_id, '_oasso_restrict_roles', true );
			$allowed_roles = is_array( $meta_roles ) ? $meta_roles : array();
			$sso_only      = (bool) get_post_meta( $parent_id, '_oasso_restrict_sso_only', true );
		}
		if ( self::file_in_protected_dir( $attachment_id )
			&& (bool) oasso_get_setting( 'media_protected_dir_require_sso', false ) ) {
			$sso_only = true;
		}

		if ( $sso_only && ! get_user_meta( get_current_user_id(), 'oasso_idp', true ) ) {
			return false;
		}
		if ( ! empty( $allowed_roles ) ) {
			$user = wp_get_current_user();
			if ( empty( array_intersect( $allowed_roles, (array) $user->roles ) ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Rewrite hardcoded uploads URLs of gated attachments to gateway URLs.
	 *
	 * Matches scheme-insensitively (https/http/protocol-relative/root-
	 * relative), site-wide, including PENDING files so pages stop amplifying
	 * live direct URLs before the admin migration runs. Lookup runs against a
	 * precomputed bounded path map — never a per-URL reverse DB query — and
	 * short-circuits when no attachment is gated (spec §6).
	 *
	 * @since 2.4.0
	 * @param string     $content       Content to rewrite.
	 * @param array|null $candidate_ids Test seam; null → query.
	 * @return string
	 */
	public static function rewrite_content_urls( string $content, ?array $candidate_ids = null ): string {
		if ( '' === $content ) {
			return $content;
		}

		$map = self::build_gateway_path_map( $candidate_ids );

		if ( array() === $map ) {
			return $content;
		}

		// Uploads path fragment, scheme/host-agnostic: any absolute, protocol-
		// relative, or root-relative URL whose path runs through it.
		$upload_dir = wp_upload_dir();
		$base_path  = wp_parse_url( $upload_dir['baseurl'] ?? ( home_url( '/wp-content/uploads' ) ), PHP_URL_PATH );
		$base_path  = $base_path ? rtrim( $base_path, '/' ) : '/wp-content/uploads';

		$pattern = '#(?:(?:https?:)?//[^"\'\s<>]+)?' . preg_quote( $base_path, '#' ) . '/([^"\'\s<>?\#]+)#';

		$result = preg_replace_callback(
			$pattern,
			static function ( $m ) use ( $map ) {
				$rel = $m[1];
				return isset( $map[ $rel ] ) ? $map[ $rel ]['url'] : $m[0]; // Unknown path → leave untouched.
			},
			$content
		);

		// preg_replace_callback() returns null on PCRE engine errors (malformed
		// UTF-8 input, backtrack-limit exhaustion) and "(string) null" would
		// silently blank the whole post — fall back to the original content.
		return null === $result ? $content : $result;
	}

	/**
	 * IDs of every gated attachment: children of restricted parents plus
	 * relocated attachments. One indexed query, memoized per request.
	 *
	 * @since 2.4.0
	 * @return int[]
	 */
	public static function query_gateway_attachment_ids(): array {
		if ( null !== self::$gateway_ids_cache ) {
			return self::$gateway_ids_cache;
		}
		global $wpdb;
		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			self::$gateway_ids_cache = array();
			return array();
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one bounded indexed query per request, memoized; WP_Query cannot express the parent-meta join without loading full posts.
		$ids = $wpdb->get_col(
			"SELECT DISTINCT p.ID FROM {$wpdb->posts} p
			 INNER JOIN {$wpdb->postmeta} pm
			   ON ( pm.post_id = p.post_parent AND pm.meta_key IN ( '_oasso_restrict_roles', '_oasso_restrict_sso_only' ) )
			 WHERE p.post_type = 'attachment'
			 UNION
			 SELECT post_id FROM {$wpdb->postmeta} WHERE meta_key = '_oasso_token'"
		);
		self::$gateway_ids_cache = array_map( 'intval', (array) $ids );
		return self::$gateway_ids_cache;
	}
}

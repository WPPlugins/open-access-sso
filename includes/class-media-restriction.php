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
		add_filter( 'wp_get_attachment_url', array( $this, 'filter_attachment_url' ), 10, 2 );
		add_filter( 'attachment_fields_to_edit', array( $this, 'add_protection_status_field' ), 10, 2 );

		// Show admin notice if Access Control module isn't active.
		if ( ! oasso_is_module_enabled( 'page_restriction' ) ) {
			add_action( 'admin_notices', array( $this, 'notice_page_restriction_required' ) );
		}

		// Flush rewrite rules if the protected directory was just created.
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
		add_rewrite_rule( '^oasso-file/(\d+)/?$', 'index.php?oasso_file=$matches[1]', 'top' );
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

		if ( ! $attachment_id && ! $relative_path ) {
			return;
		}

		if ( $attachment_id ) {
			$this->serve_attachment( $attachment_id );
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
	 * @param int $attachment_id The attachment post ID.
	 *
	 * @return void
	 */
	private function serve_attachment( int $attachment_id ): void {
		$post = get_post( $attachment_id );

		if ( ! $post || 'attachment' !== $post->post_type ) {
			wp_die(
				esc_html__( 'File not found.', 'open-access-sso' ),
				esc_html__( 'Not Found', 'open-access-sso' ),
				array( 'response' => 404 )
			);
		}

		// If not protected, redirect to the real URL.
		if ( ! self::is_attachment_protected( $attachment_id ) ) {
			self::$filtering = true;
			$direct_url      = wp_get_attachment_url( $attachment_id );
			self::$filtering = false;

			if ( $direct_url ) {
				wp_safe_redirect( $direct_url );
				exit;
			}
		}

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

		$file_path = get_attached_file( $attachment_id );

		if ( ! $file_path || ! file_exists( $file_path ) ) {
			wp_die(
				esc_html__( 'File not found.', 'open-access-sso' ),
				esc_html__( 'Not Found', 'open-access-sso' ),
				array( 'response' => 404 )
			);
		}

		$this->serve_file( $file_path );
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

		$filename    = basename( $file_path );
		$file_size   = filesize( $file_path );

		header( 'Content-Type: ' . $type );
		header( 'Content-Disposition: ' . $disposition . '; filename="' . rawurlencode( $filename ) . '"' );

		if ( false !== $file_size ) {
			header( 'Content-Length: ' . $file_size );
		}

		header( 'Cache-Control: private, no-store' );
		header( 'X-Content-Type-Options: nosniff' );

		// Discard any previously buffered output.
		if ( ob_get_level() ) {
			ob_end_clean();
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile -- Streaming a media file to the browser; WP_Filesystem::get_contents() would buffer the full file in memory.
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
	 * Return the proxied URL for accessing an attachment.
	 *
	 * @since 1.2.0
	 *
	 * @param int $attachment_id The attachment post ID.
	 *
	 * @return string The protected proxy URL.
	 */
	public static function get_protected_url( int $attachment_id ): string {
		return home_url( 'oasso-file/' . $attachment_id );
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

		if ( self::is_attachment_protected( $attachment_id ) ) {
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

		$htaccess = $protected_dir . '/.htaccess';
		if ( ! file_exists( $htaccess ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			file_put_contents( $htaccess, "Deny from all\n" );
		}

		$index = $protected_dir . '/index.php';
		if ( ! file_exists( $index ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			file_put_contents( $index, "<?php\n// Silence is golden.\n" );
		}

		set_transient( 'oasso_media_flush_needed', true, HOUR_IN_SECONDS );
	}
}

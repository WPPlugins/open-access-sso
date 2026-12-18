<?php
/**
 * Page Restrictor Module.
 *
 * Restricts front-end access to pages, posts, and custom post types based
 * on WordPress roles or SSO login status. Provides a meta box in the
 * post editor for per-content restriction configuration.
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
 * Class Page_Restrictor
 *
 * Implements content restriction by checking post meta on template_redirect
 * and adding a meta box to post/page/CPT editors for configuring which
 * roles are allowed to view the content.
 *
 * @since 1.0.0
 */
class Page_Restrictor implements Module_Interface {

	/**
	 * Nonce action for the restriction meta box.
	 *
	 * @var string
	 */
	const META_NONCE_ACTION = 'oasso-restrict-meta';

	/**
	 * Nonce field name for the restriction meta box.
	 *
	 * @var string
	 */
	const META_NONCE_FIELD = '_oasso_restrict_nonce';

	/**
	 * Post meta key for allowed roles.
	 *
	 * @var string
	 */
	const META_ROLES = '_oasso_restrict_roles';

	/**
	 * Post meta key for SSO-only restriction.
	 *
	 * @var string
	 */
	const META_SSO_ONLY = '_oasso_restrict_sso_only';

	/**
	 * Term meta key for allowed roles.
	 *
	 * @var string
	 */
	const TERM_META_ROLES = '_oasso_restrict_roles';

	/**
	 * Term meta key for SSO-only restriction.
	 *
	 * @var string
	 */
	const TERM_META_SSO_ONLY = '_oasso_restrict_sso_only';

	/**
	 * Per-request memo of restricted post IDs for the current viewer (search +
	 * sitemap exclusion). Null until computed; reset per request (new instance).
	 *
	 * @since 2.1.5
	 * @var int[]|null
	 */
	private ?array $restricted_ids_memo = null;

	/**
	 * The user ID the memo above was computed for, so a viewer change within the
	 * (unlikely) same instance invalidates it.
	 *
	 * @since 2.1.5
	 * @var int
	 */
	private int $restricted_ids_memo_uid = -1;

	/**
	 * Initialise the module by registering WordPress hooks.
	 *
	 * Hooks into template_redirect for front-end access checks,
	 * add_meta_boxes for the editor UI, and save_post for persisting
	 * restriction settings.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function init(): void {
		add_action( 'template_redirect', array( $this, 'check_access' ) );

		// WordPress's own redirect_canonical() also runs on template_redirect
		// at priority 10 and was registered first, so it answers /?author=1
		// with a redirect to /author/<login>/, and /?p=12 with the post's
		// address, before check_access() gets a turn — naming an account, or
		// a page's slug and date, to a visitor who is not signed in. While
		// the site-wide gate applies to a request, that redirect is withheld
		// and check_access() sends the visitor to sign-in instead.
		add_filter( 'redirect_canonical', array( $this, 'filter_redirect_canonical' ), 10, 2 );

		// Site-wide REST gate (opt-in). template_redirect never fires for a
		// REST request, so "Require Login for All Pages" alone leaves the
		// REST API readable; this is its companion for /wp-json/.
		add_filter( 'rest_pre_dispatch', array( $this, 'filter_rest_pre_dispatch' ), 10, 3 );

		add_action( 'add_meta_boxes', array( $this, 'add_restriction_meta_box' ) );
		add_action( 'save_post', array( $this, 'save_meta_box' ), 10, 1 );

		// Add restriction indicator column to all public post type list tables.
		add_action( 'admin_init', array( $this, 'register_list_table_columns' ) );

		// Quick Edit support.
		add_action( 'quick_edit_custom_box', array( $this, 'render_quick_edit' ), 10, 2 );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_quick_edit_script' ) );

		// Taxonomy restriction UI and save handlers.
		add_action( 'admin_init', array( $this, 'register_taxonomy_hooks' ) );

		// H4 / M8: restriction must also apply on non-template delivery
		// paths. Without these, restricted posts would leak via the REST API,
		// feeds, and oEmbed endpoints. REST filters are registered on
		// rest_api_init so CPTs (registered after `init`) are covered.
		add_action( 'rest_api_init', array( $this, 'register_rest_filters' ) );
		add_filter( 'the_content_feed', array( $this, 'filter_feed_content' ), 20 );
		add_filter( 'the_excerpt_rss', array( $this, 'filter_feed_content' ), 20 );
		add_filter( 'oembed_response_data', array( $this, 'filter_oembed_response' ), 10, 2 );

		// The XML sitemap (wp-sitemap.xml) lists posts via its own query;
		// exclude restricted posts so their existence/URLs are not enumerable
		// by anonymous visitors (CWE-200).
		add_filter( 'wp_sitemaps_posts_query_args', array( $this, 'filter_sitemap_query_args' ), 10, 2 );
	}

	/**
	 * Register REST response filters for every public post type.
	 *
	 * Runs on `rest_api_init`, which fires after all CPTs are registered,
	 * so custom post types with restriction meta are covered in addition
	 * to the built-in `post` and `page` types.
	 *
	 * @since 1.4.9
	 *
	 * @return void
	 */
	public function register_rest_filters(): void {
		$post_types = get_post_types( array( 'public' => true ), 'names' );
		foreach ( $post_types as $post_type ) {
			add_filter( 'rest_prepare_' . $post_type, array( $this, 'filter_rest_response' ), 10, 3 );
		}

		// `attachment` IS a public post type (public=true, publicly_queryable=false),
		// so the loop above already registers filter_rest_response on
		// rest_prepare_attachment — but that only checks the attachment's OWN
		// restriction meta and misses the common case where the restriction lives
		// on the PARENT post. This parent-aware filter closes that gap so the REST
		// media endpoint cannot leak a restricted attachment's metadata or real
		// file URL (CWE-639). Both filters are idempotent and the stronger
		// (parent-aware) one wins; do NOT remove this believing the loop never
		// covers attachments — it does, but insufficiently.
		add_filter( 'rest_prepare_attachment', array( $this, 'filter_rest_attachment_response' ), 10, 3 );

		// REST search results are delivered through rest_prepare_search_result,
		// not rest_prepare_{post_type}, so restricted posts would otherwise leak
		// their title/permalink to anonymous callers (CWE-200). Exclude them at
		// the query layer.
		add_filter( 'rest_post_search_query', array( $this, 'filter_rest_search_query' ), 10, 2 );
	}

	/**
	 * Register restriction fields on all public taxonomy edit screens.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function register_taxonomy_hooks(): void {
		$taxonomies = get_taxonomies( array( 'public' => true ), 'names' );

		foreach ( $taxonomies as $taxonomy ) {
			add_action( "{$taxonomy}_edit_form_fields", array( $this, 'render_term_fields' ), 10, 1 );
			add_action( "edited_{$taxonomy}", array( $this, 'save_term_fields' ), 10, 1 );
			add_filter( "manage_edit-{$taxonomy}_columns", array( $this, 'add_term_access_column' ) );
			add_filter( "manage_{$taxonomy}_custom_column", array( $this, 'render_term_access_column' ), 10, 3 );
		}
	}

	/**
	 * Register the "Access" column on all public post type list tables.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function register_list_table_columns(): void {
		$post_types = get_post_types( array( 'public' => true ), 'names' );

		foreach ( $post_types as $post_type ) {
			add_filter( "manage_{$post_type}_posts_columns", array( $this, 'add_access_column' ) );
			add_action( "manage_{$post_type}_posts_custom_column", array( $this, 'render_access_column' ), 10, 2 );
		}
	}

	/**
	 * Add the "Access" column header.
	 *
	 * @since 1.0.0
	 *
	 * @param array $columns Existing columns.
	 *
	 * @return array Modified columns.
	 */
	public function add_access_column( array $columns ): array {
		// Insert before the "date" column if it exists.
		$new_columns = array();
		foreach ( $columns as $key => $label ) {
			if ( 'date' === $key ) {
				$new_columns['oasso_access'] = __( 'Access', 'open-access-sso' );
			}
			$new_columns[ $key ] = $label;
		}

		// If "date" wasn't found, append at the end.
		if ( ! isset( $new_columns['oasso_access'] ) ) {
			$new_columns['oasso_access'] = __( 'Access', 'open-access-sso' );
		}

		return $new_columns;
	}

	/**
	 * Render the "Access" column content for a post.
	 *
	 * @since 1.0.0
	 *
	 * @param string $column  The column name.
	 * @param int    $post_id The post ID.
	 *
	 * @return void
	 */
	public function render_access_column( string $column, int $post_id ): void {
		if ( 'oasso_access' !== $column ) {
			return;
		}

		$sso_only = (bool) get_post_meta( $post_id, self::META_SSO_ONLY, true );
		$roles    = get_post_meta( $post_id, self::META_ROLES, true );

		// Hidden data for Quick Edit JS.
		printf(
			'<div class="hidden oasso-qe-data" data-sso-only="%s" data-roles="%s"></div>',
			$sso_only ? '1' : '0',
			esc_attr( is_array( $roles ) ? implode( ',', $roles ) : '' )
		);

		$labels = array();

		if ( $sso_only ) {
			$labels[] = __( 'SSO Only', 'open-access-sso' );
		}

		if ( is_array( $roles ) && ! empty( $roles ) ) {
			$wp_roles   = wp_roles()->get_names();
			$role_names = array();
			foreach ( $roles as $role_slug ) {
				$role_names[] = isset( $wp_roles[ $role_slug ] ) ? $wp_roles[ $role_slug ] : $role_slug;
			}
			$labels[] = implode( ', ', $role_names );
		}

		// Check for inherited term restrictions.
		$term_restrictions = $this->get_term_restrictions( $post_id );
		$term_labels       = array();

		if ( $term_restrictions['sso_only'] && ! $sso_only ) {
			$term_labels[] = __( 'SSO Only', 'open-access-sso' );
		}

		if ( ! empty( $term_restrictions['roles'] ) ) {
			$inherited_roles = array_diff( $term_restrictions['roles'], is_array( $roles ) ? $roles : array() );
			if ( ! empty( $inherited_roles ) ) {
				$wp_roles   = wp_roles()->get_names();
				$role_names = array();
				foreach ( $inherited_roles as $role_slug ) {
					$role_names[] = isset( $wp_roles[ $role_slug ] ) ? $wp_roles[ $role_slug ] : $role_slug;
				}
				$term_labels[] = implode( ', ', $role_names );
			}
		}

		if ( empty( $labels ) && empty( $term_labels ) ) {
			echo '<span style="color:#999;">—</span>';
			return;
		}

		if ( ! empty( $labels ) ) {
			$text = implode( ' · ', $labels );
			printf(
				'<span style="color:#d63638;" title="%s">&#128274; %s</span>',
				esc_attr( $text ),
				esc_html( $text )
			);
		}

		if ( ! empty( $term_labels ) ) {
			$inherited_text = implode( ' · ', $term_labels );
			printf(
				'<br><span style="color:#996800;" title="%s">&#128274; %s <em>(%s)</em></span>',
				esc_attr( $inherited_text ),
				esc_html( $inherited_text ),
				esc_html__( 'inherited', 'open-access-sso' )
			);
		}
	}

	/**
	 * Render quick edit fields for the Access column.
	 *
	 * @since 1.0.0
	 *
	 * @param string $column    The column name.
	 * @param string $post_type The post type slug.
	 *
	 * @return void
	 */
	public function render_quick_edit( string $column, string $post_type ): void {
		if ( 'oasso_access' !== $column ) {
			return;
		}

		$all_roles = wp_roles()->get_names();

		wp_nonce_field( self::META_NONCE_ACTION, self::META_NONCE_FIELD );
		?>
		<fieldset class="inline-edit-col-right" style="clear: both;">
			<div class="inline-edit-col">
				<span class="title"><?php esc_html_e( 'Access Restriction', 'open-access-sso' ); ?></span>
				<div class="oasso-qe-roles" style="margin: 4px 0 8px;">
					<?php foreach ( $all_roles as $role_slug => $role_name ) : ?>
						<label style="display: block; margin-bottom: 2px;">
							<input
								type="checkbox"
								name="oasso_restrict_roles[]"
								value="<?php echo esc_attr( $role_slug ); ?>"
							/>
							<?php echo esc_html( translate_user_role( $role_name ) ); ?>
						</label>
					<?php endforeach; ?>
				</div>
				<label style="display: block; margin-top: 4px;">
					<input type="checkbox" name="oasso_restrict_sso_only" value="1" />
					<?php esc_html_e( 'SSO Only', 'open-access-sso' ); ?>
				</label>
			</div>
		</fieldset>
		<?php
	}

	/**
	 * Enqueue the quick edit JS on post list screens.
	 *
	 * @since 1.0.0
	 *
	 * @param string $hook_suffix The current admin page hook suffix.
	 *
	 * @return void
	 */
	public function enqueue_quick_edit_script( string $hook_suffix ): void {
		if ( 'edit.php' !== $hook_suffix ) {
			return;
		}

		$js = <<<'JS'
(function($) {
	var origInlineEdit = inlineEditPost.edit;
	inlineEditPost.edit = function(id) {
		origInlineEdit.apply(this, arguments);
		if (typeof id === 'object') { id = this.getId(id); }
		var row = $('#post-' + id);
		var data = row.find('.oasso-qe-data');
		if (!data.length) return;

		var editRow = $('#edit-' + id);
		var roles = data.data('roles') ? String(data.data('roles')).split(',') : [];
		var ssoOnly = data.data('sso-only') === 1 || data.data('sso-only') === '1';

		editRow.find('.oasso-qe-roles input[type="checkbox"]').each(function() {
			$(this).prop('checked', roles.indexOf($(this).val()) !== -1);
		});
		editRow.find('input[name="oasso_restrict_sso_only"]').prop('checked', ssoOnly);
	};
})(jQuery);
JS;

		wp_add_inline_script( 'inline-edit-post', $js );
	}

	/**
	 * Check whether the module is enabled.
	 *
	 * @since 1.0.0
	 *
	 * @return bool True if the page_restriction module is enabled in settings.
	 */
	public function is_available(): bool {
		return oasso_is_module_enabled( 'page_restriction' );
	}

	/**
	 * Return the unique slug for this module.
	 *
	 * @since 1.0.0
	 *
	 * @return string Module slug.
	 */
	public function get_slug(): string {
		return 'page_restriction';
	}

	/**
	 * Check access on template_redirect.
	 *
	 * Verifies whether the current singular post/page has restriction meta.
	 * If the visitor lacks the required role (or is not logged in), handles
	 * the restriction according to global settings.
	 *
	 * Only runs on front-end singular views — skips admin, AJAX, REST,
	 * and non-singular requests.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function check_access(): void {
		// Only restrict front-end template rendering.
		if ( is_admin() || wp_doing_ajax() || $this->is_rest_request() ) {
			return;
		}

		// Require login for all pages — redirects unauthenticated visitors to SSO.
		$this->enforce_site_wide_login();

		// Only check singular content (posts, pages, CPTs).
		if ( ! is_singular() ) {
			return;
		}

		$post_id = get_queried_object_id();

		if ( ! $post_id ) {
			return;
		}

		$decision = $this->evaluate_post_access( $post_id );

		if ( 'allow' === $decision ) {
			return;
		}

		if ( 'deny-login' === $decision ) {
			// Return to the address that was asked for, not the permalink: for a
			// request such as /?page_id=12 the permalink in the redirect would
			// tell a visitor who is not signed in what the page is called.
			$this->redirect_to_sso( $this->get_current_url() );
			return;
		}

		// 'deny-role' — user is authenticated but lacks the required role/SSO link.
		$this->handle_role_denial();
	}

	/**
	 * Evaluate whether the current request may access a given post.
	 *
	 * Returns:
	 *  - 'allow'      — no restriction, or current user satisfies it
	 *  - 'deny-login' — restricted and viewer is anonymous (needs to log in)
	 *  - 'deny-role'  — restricted and viewer is logged in but unauthorised
	 *
	 * Centralised so template_redirect, REST, feed, and oEmbed paths all
	 * apply an identical policy. Previously the REST path short-circuited
	 * with a bypass (class-page-restrictor.php:364-368 in pre-1.4.9), which
	 * leaked restricted post content via /wp-json/wp/v2/posts/{id}.
	 *
	 * @since 1.4.9
	 *
	 * @param int $post_id The post to evaluate.
	 *
	 * @return string One of 'allow', 'deny-login', 'deny-role'.
	 */
	public function evaluate_post_access( int $post_id ): string {
		if ( $post_id <= 0 ) {
			return 'allow';
		}

		$sso_only      = (bool) get_post_meta( $post_id, self::META_SSO_ONLY, true );
		$allowed_roles = get_post_meta( $post_id, self::META_ROLES, true );

		if ( ! is_array( $allowed_roles ) ) {
			$allowed_roles = array();
		}

		$term_restrictions = $this->get_term_restrictions( $post_id );
		if ( $term_restrictions['sso_only'] ) {
			$sso_only = true;
		}
		if ( ! empty( $term_restrictions['roles'] ) ) {
			$allowed_roles = array_unique( array_merge( $allowed_roles, $term_restrictions['roles'] ) );
		}

		if ( ! $sso_only && empty( $allowed_roles ) ) {
			return 'allow';
		}

		// Administrators always have access.
		if ( current_user_can( 'manage_options' ) ) {
			return 'allow';
		}

		if ( oasso_is_bypass_active() ) {
			return 'allow';
		}

		if ( $sso_only ) {
			if ( ! is_user_logged_in() ) {
				return 'deny-login';
			}
			$has_sso = get_user_meta( get_current_user_id(), 'oasso_idp', true );
			if ( ! $has_sso ) {
				return 'deny-role';
			}
		}

		if ( empty( $allowed_roles ) ) {
			return 'allow';
		}

		if ( ! is_user_logged_in() ) {
			return 'deny-login';
		}

		$user              = wp_get_current_user();
		$has_required_role = ! empty( array_intersect( $allowed_roles, $user->roles ) );

		return $has_required_role ? 'allow' : 'deny-role';
	}

	/**
	 * Whether "Require Login for All Pages" applies to the current front-end
	 * request: the option is on, the visitor is not signed in, the emergency
	 * bypass is not active, the request is not one of the plugin's own
	 * sign-in endpoints, and the path is not listed in `bypass_urls`.
	 *
	 * @since 3.2.0 Extracted from check_access() so the canonical-redirect
	 *              filter can apply exactly the same rules.
	 *
	 * @return bool
	 */
	private function site_wide_login_applies(): bool {
		if ( ! oasso_get_setting( 'require_login_all_pages', false ) || is_user_logged_in() ) {
			return false;
		}

		// Honour the same bypass methods as force-SSO (OASSO_BYPASS constant, signed cookie).
		if ( oasso_is_bypass_active() ) {
			return false;
		}

		// Skip SSO/ACS endpoints to avoid redirect loops.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( isset( $_GET['oasso_sso'] ) || isset( $_GET['oasso_acs'] ) ) {
			return false;
		}

		// Check bypass URLs.
		$bypass_urls = oasso_get_setting( 'bypass_urls', array() );
		if ( ! empty( $bypass_urls ) && is_array( $bypass_urls ) ) {
			$current      = isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
			$current_path = wp_parse_url( $current, PHP_URL_PATH ) ?? '';

			foreach ( $bypass_urls as $bypass_url ) {
				$bypass_url = trim( $bypass_url );
				if ( ! empty( $bypass_url ) && 0 === strpos( $current_path, $bypass_url ) ) {
					return false;
				}
			}
		}

		return true;
	}

	/**
	 * Send the visitor to SSO when the site-wide gate applies to this request.
	 *
	 * @since 3.2.0
	 *
	 * @return void Exits after a redirect.
	 */
	private function enforce_site_wide_login(): void {
		if ( $this->site_wide_login_applies() ) {
			$this->redirect_to_sso( $this->get_current_url() );
		}
	}

	/**
	 * Withhold WordPress's canonical redirect from a visitor the site-wide
	 * gate is about to send to sign-in.
	 *
	 * Hooked on `redirect_canonical`. Returning false there cancels the
	 * redirect; check_access() then runs and answers the request at the
	 * address the visitor asked for. Two cases: the site-wide gate applies,
	 * or the request is for a single restricted post the visitor may not
	 * see. Every other request gets the redirect WordPress computed,
	 * unchanged.
	 *
	 * @since 3.2.0
	 *
	 * @param string|false $redirect_url  The canonical address WordPress wants to redirect to.
	 * @param string       $requested_url The address that was requested (unused).
	 *
	 * @return string|false
	 */
	public function filter_redirect_canonical( $redirect_url, $requested_url = '' ) {
		if ( is_admin() || wp_doing_ajax() || $this->is_rest_request() ) {
			return $redirect_url;
		}

		if ( $this->site_wide_login_applies() ) {
			return false;
		}

		// The same for one restricted page on an otherwise public site:
		// /?page_id=12 must not tell a visitor who may not see the page what
		// its address is. check_access() answers the request as asked.
		if ( is_singular() && 'allow' !== $this->evaluate_post_access( (int) get_queried_object_id() ) ) {
			return false;
		}

		return $redirect_url;
	}

	/**
	 * Whether the site-wide REST gate is switched on.
	 *
	 * It is a companion of "Require Login for All Pages": ticked on its own,
	 * with that option off, it gates nothing.
	 *
	 * @since 3.2.0
	 *
	 * @return bool
	 */
	public static function is_rest_gate_enabled(): bool {
		return (bool) oasso_get_setting( 'require_login_all_pages', false )
			&& (bool) oasso_get_setting( 'require_login_rest', false );
	}

	/**
	 * Refuse REST requests from visitors who are not signed in.
	 *
	 * Hooked on `rest_pre_dispatch`, which runs for every REST request
	 * (pretty and `?rest_route=` forms alike) before a route is matched.
	 * Returning a WP_Error there ends the request with that error.
	 *
	 * @since 3.2.0
	 *
	 * @param mixed            $result  Null, or an answer an earlier filter already gave.
	 * @param \WP_REST_Server  $server  The REST server (unused).
	 * @param \WP_REST_Request $request The request being dispatched.
	 *
	 * @return mixed The value passed in, or a 401 WP_Error.
	 */
	public function filter_rest_pre_dispatch( $result, $server, $request ) {
		// An earlier filter already answered (or refused): leave it be.
		if ( null !== $result ) {
			return $result;
		}

		if ( ! self::is_rest_gate_enabled() || is_user_logged_in() || oasso_is_bypass_active() ) {
			return $result;
		}

		$route = is_object( $request ) && method_exists( $request, 'get_route' ) ? (string) $request->get_route() : '';

		// Re-sanitise what is stored: the option can be hand-edited or
		// imported, and an entry such as "/" must never open everything.
		$allowlist = self::sanitize_rest_allowlist( oasso_get_setting( 'rest_allowlist', array() ) );

		if ( self::rest_route_is_allowed( $route, $allowlist ) ) {
			return $result;
		}

		return new \WP_Error(
			'oasso_rest_login_required',
			__( 'You must be signed in to use the REST API on this site.', 'open-access-sso' ),
			array( 'status' => 401 )
		);
	}

	/**
	 * Whether a REST route falls under one of the allow-listed prefixes.
	 *
	 * An entry matches the route it names and everything beneath it, on
	 * whole path segments: "/tnp" opens "/tnp" and "/tnp/o/1.gif", not
	 * "/tnpx".
	 *
	 * @since 3.2.0
	 *
	 * @param string   $route     Route as WP_REST_Request::get_route() gives it, e.g. "/wp/v2/pages".
	 * @param string[] $allowlist Sanitised prefixes, each starting with "/".
	 *
	 * @return bool
	 */
	public static function rest_route_is_allowed( string $route, array $allowlist ): bool {
		$route = '/' . trim( $route, '/' );

		foreach ( $allowlist as $prefix ) {
			if ( $route === $prefix || 0 === strpos( $route, $prefix . '/' ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Normalise the REST allow-list.
	 *
	 * Accepts the textarea's text (one entry per line) or an array. Each
	 * entry becomes "/namespace" or "/namespace/route": surrounding slashes
	 * and a pasted "/wp-json" prefix are removed. Anything that is not a
	 * plain path is dropped, as is an entry that would open every route.
	 *
	 * @since 3.2.0
	 *
	 * @param mixed $raw Text, an array of entries, or anything else (gives an empty list).
	 *
	 * @return string[] Unique, sanitised prefixes.
	 */
	public static function sanitize_rest_allowlist( $raw ): array {
		if ( is_string( $raw ) ) {
			$raw = preg_split( '/\R/', $raw );
		}

		if ( ! is_array( $raw ) ) {
			return array();
		}

		$prefix = '/' . trim( rest_get_url_prefix(), '/' );
		$clean  = array();

		foreach ( $raw as $entry ) {
			if ( ! is_string( $entry ) ) {
				continue;
			}

			$entry = '/' . trim( trim( $entry ), '/' );

			// Tolerate a full path copied from a URL: "/wp-json/tnp" means "/tnp".
			if ( $entry === $prefix || 0 === strpos( $entry, $prefix . '/' ) ) {
				$entry = '/' . trim( substr( $entry, strlen( $prefix ) ), '/' );
			}

			// Segments of letters, digits, "-", "_" and "." only. This refuses
			// wildcards, "..", empty segments and markup, and "/" on its own.
			if ( ! preg_match( '#^(/[A-Za-z0-9_\-]+(\.[A-Za-z0-9_\-]+)*)+$#', $entry ) ) {
				continue;
			}

			$clean[ $entry ] = true;
		}

		return array_keys( $clean );
	}

	/**
	 * Gate REST responses for restricted posts.
	 *
	 * Hooked into `rest_prepare_{$post_type}` for every public post type.
	 * Closes the leak where `/wp-json/wp/v2/posts/{id}` returned the full
	 * restricted body to anonymous callers.
	 *
	 * @since 1.4.9
	 *
	 * @param \WP_REST_Response $response The prepared REST response.
	 * @param \WP_Post          $post     The post being returned.
	 * @return \WP_REST_Response
	 */
	public function filter_rest_response( $response, $post, $request = null ) {
		if ( ! $post instanceof \WP_Post ) {
			return $response;
		}

		$decision = $this->evaluate_post_access( (int) $post->ID );

		if ( 'allow' === $decision ) {
			return $response;
		}

		$status = ( 'deny-login' === $decision ) ? 401 : 403;

		// Return a WP_REST_Response (not WP_Error). WP core's get_item() controller
		// calls link_header() on whatever this filter returns, and WP_Error has no
		// such method → fatal 500. The error-shape payload below matches what a
		// WP_Error serializes to, so callers see the same {code, message, data}
		// envelope they'd see from any other WP REST error.
		return new \WP_REST_Response(
			array(
				'code'    => 'oasso_restricted',
				'message' => __( 'You do not have permission to access this resource.', 'open-access-sso' ),
				'data'    => array( 'status' => $status ),
			),
			$status
		);
	}

	/**
	 * Gate the REST media (attachment) endpoint.
	 *
	 * An attachment can be restricted either directly (its own restriction
	 * meta) or — far more commonly — by inheriting the restriction of its
	 * parent post. The public-post-type loop in register_rest_filters() never
	 * covers `attachment`, so without this the media endpoint leaks a
	 * restricted attachment's metadata and real file URL to anonymous callers
	 * (CWE-639). Denies if EITHER the attachment or its parent denies access
	 * for the current viewer.
	 *
	 * @since 2.1.5
	 *
	 * @param \WP_REST_Response $response The prepared REST response.
	 * @param \WP_Post          $post     The attachment being returned.
	 * @return \WP_REST_Response
	 */
	public function filter_rest_attachment_response( $response, $post, $request = null ) {
		if ( ! $post instanceof \WP_Post ) {
			return $response;
		}

		$decision = $this->evaluate_post_access( (int) $post->ID );
		if ( 'allow' === $decision && (int) $post->post_parent > 0 ) {
			$decision = $this->evaluate_post_access( (int) $post->post_parent );
		}

		if ( 'allow' === $decision ) {
			return $response;
		}

		$status = ( 'deny-login' === $decision ) ? 401 : 403;

		return new \WP_REST_Response(
			array(
				'code'    => 'oasso_restricted',
				'message' => __( 'You do not have permission to access this resource.', 'open-access-sso' ),
				'data'    => array( 'status' => $status ),
			),
			$status
		);
	}

	/**
	 * Post IDs the current viewer may NOT see (post-meta-level restrictions).
	 *
	 * Used to exclude restricted posts from delivery paths that bypass the
	 * per-post-type REST prepare filter — REST search and the XML sitemap
	 * (CWE-200). Covers post-meta-level restrictions (the common case);
	 * term-level restriction exclusion from these two surfaces is a documented
	 * follow-on. Bounded to 500 candidates to keep the query inexpensive.
	 *
	 * @since 2.1.5
	 *
	 * @return int[] Post IDs to exclude for the current viewer.
	 */
	private function restricted_post_ids_for_viewer(): array {
		$uid = (int) get_current_user_id();
		if ( null !== $this->restricted_ids_memo && $this->restricted_ids_memo_uid === $uid ) {
			return $this->restricted_ids_memo;
		}

		// All posts carrying post-meta restriction. NO posts_per_page cap: the
		// set is bounded by the number of restricted posts (not all posts), and
		// a cap would silently let restricted posts beyond it leak (review rss-2).
		// Prime the meta + term caches so the per-candidate evaluate_post_access()
		// lookups hit the object cache instead of firing uncached queries on this
		// anonymous hot path (review rss-4).
		$candidates = get_posts(
			array(
				'post_type'              => 'any',
				'posts_per_page'         => -1,
				'fields'                 => 'ids',
				'post_status'            => 'publish',
				'no_found_rows'          => true,
				'update_post_meta_cache' => true,
				'update_post_term_cache' => true,
				// phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query -- Required to find posts carrying restriction meta; result is bounded by the number of restricted posts and memoized per request.
				'meta_query'             => array(
					'relation' => 'OR',
					array(
						'key'   => self::META_SSO_ONLY,
						'value' => '1',
					),
					array(
						'key'     => self::META_ROLES,
						'compare' => 'EXISTS',
					),
				),
			)
		);

		$blocked = array();
		foreach ( (array) $candidates as $pid ) {
			if ( 'allow' !== $this->evaluate_post_access( (int) $pid ) ) {
				$blocked[] = (int) $pid;
			}
		}

		// Memoize for the rest of this request (the viewer is constant; the
		// sitemap provider re-invokes the filter once per post type).
		$this->restricted_ids_memo     = $blocked;
		$this->restricted_ids_memo_uid = $uid;

		return $blocked;
	}

	/**
	 * Exclude restricted posts from REST search results (CWE-200).
	 *
	 * @since 2.1.5
	 *
	 * @param array $query_args WP_Query args assembled by the search handler.
	 * @param mixed $request    The REST request (unused).
	 * @return array
	 */
	public function filter_rest_search_query( $query_args, $request = null ) {
		$blocked = $this->restricted_post_ids_for_viewer();
		if ( empty( $blocked ) ) {
			return $query_args;
		}

		// WP_Query treats post__in and post__not_in as mutually exclusive
		// (post__in wins). The search controller sets post__in from the public
		// ?include[] param BEFORE this filter runs, so relying on post__not_in
		// alone is bypassable — a restricted ID passed via include[] would still
		// be returned (review rss-1). Subtract blocked IDs from post__in when
		// present (forcing a no-match sentinel if it empties), AND add
		// post__not_in for the normal (no-include) path.
		if ( ! empty( $query_args['post__in'] ) ) {
			$filtered               = array_values( array_diff( (array) $query_args['post__in'], $blocked ) );
			$query_args['post__in'] = empty( $filtered ) ? array( 0 ) : $filtered;
		}

		$existing = isset( $query_args['post__not_in'] ) ? (array) $query_args['post__not_in'] : array();
		// phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_post__not_in -- Intentional access-control exclusion; the set is bounded by the number of restricted posts and memoized per request.
		$query_args['post__not_in'] = array_values( array_unique( array_merge( $existing, $blocked ) ) );

		return $query_args;
	}

	/**
	 * Exclude restricted posts from the XML sitemap (CWE-200).
	 *
	 * @since 2.1.5
	 *
	 * @param array  $args      WP_Query args for the sitemap provider.
	 * @param string $post_type The post type being listed (unused).
	 * @return array
	 */
	public function filter_sitemap_query_args( $args, $post_type = '' ) {
		$blocked = $this->restricted_post_ids_for_viewer();
		if ( ! empty( $blocked ) ) {
			$existing = isset( $args['post__not_in'] ) ? (array) $args['post__not_in'] : array();
			// phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_post__not_in -- Intentional access-control exclusion (XML sitemap); bounded + memoized per request.
			$args['post__not_in'] = array_values( array_unique( array_merge( $existing, $blocked ) ) );
		}
		return $args;
	}

	/**
	 * Replace feed/RSS content for restricted posts with the denial message.
	 *
	 * @since 1.4.9
	 *
	 * @param string $content The feed content.
	 * @return string
	 */
	public function filter_feed_content( string $content ): string {
		$post_id = get_the_ID();
		if ( ! $post_id ) {
			return $content;
		}

		$decision = $this->evaluate_post_access( (int) $post_id );
		if ( 'allow' === $decision ) {
			return $content;
		}

		return esc_html__( 'This content is restricted.', 'open-access-sso' );
	}

	/**
	 * Strip content from oEmbed responses for restricted posts so they
	 * cannot be embedded or previewed without authentication.
	 *
	 * @since 1.4.9
	 *
	 * @param array    $data The oEmbed response payload.
	 * @param \WP_Post $post The post being embedded.
	 * @return array
	 */
	public function filter_oembed_response( $data, $post ) {
		if ( ! $post instanceof \WP_Post ) {
			return $data;
		}

		if ( 'allow' === $this->evaluate_post_access( (int) $post->ID ) ) {
			return $data;
		}

		return array(
			'version' => '1.0',
			'type'    => 'link',
			'title'   => esc_html__( 'Restricted content', 'open-access-sso' ),
		);
	}

	/**
	 * Add the restriction meta box to post/page/CPT editors.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function add_restriction_meta_box(): void {
		$post_types = get_post_types( array( 'public' => true ), 'names' );

		foreach ( $post_types as $post_type ) {
			add_meta_box(
				'oasso-restrict-access',
				__( 'Open Access SSO — Restrict', 'open-access-sso' ),
				array( $this, 'render_meta_box' ),
				$post_type,
				'side',
				'default'
			);
		}
	}

	/**
	 * Render the restriction meta box in the post editor.
	 *
	 * Displays checkboxes for each WordPress role plus a "Logged in via SSO"
	 * checkbox. Pre-selects values from existing post meta.
	 *
	 * @since 1.0.0
	 *
	 * @param \WP_Post $post The current post object.
	 *
	 * @return void
	 */
	public function render_meta_box( $post ): void {
		wp_nonce_field( self::META_NONCE_ACTION, self::META_NONCE_FIELD );

		$saved_roles = get_post_meta( $post->ID, self::META_ROLES, true );
		$sso_only    = (bool) get_post_meta( $post->ID, self::META_SSO_ONLY, true );

		if ( ! is_array( $saved_roles ) ) {
			$saved_roles = array();
		}

		$all_roles = wp_roles()->get_names();
		?>

		<p class="description">
			<?php esc_html_e( 'Select which roles can view this content. Leave all unchecked for no role restriction.', 'open-access-sso' ); ?>
		</p>

		<div class="oasso-restrict-roles" style="margin-top: 8px;">
			<?php foreach ( $all_roles as $role_slug => $role_name ) : ?>
				<label style="display: block; margin-bottom: 4px;">
					<input
						type="checkbox"
						name="oasso_restrict_roles[]"
						value="<?php echo esc_attr( $role_slug ); ?>"
						<?php checked( in_array( $role_slug, $saved_roles, true ) ); ?>
					/>
					<?php echo esc_html( translate_user_role( $role_name ) ); ?>
				</label>
			<?php endforeach; ?>
		</div>

		<hr style="margin: 12px 0;" />

		<label style="display: block;">
			<input
				type="checkbox"
				name="oasso_restrict_sso_only"
				value="1"
				<?php checked( $sso_only ); ?>
			/>
			<?php esc_html_e( 'Logged in via SSO only', 'open-access-sso' ); ?>
		</label>

		<p class="description" style="margin-top: 8px;">
			<?php esc_html_e( 'When checked, only users who authenticated via SAML SSO can view this content.', 'open-access-sso' ); ?>
		</p>

		<?php
	}

	/**
	 * Save restriction meta box data on post save.
	 *
	 * Validates nonce, checks for autosave and user capability,
	 * then persists the role restriction and SSO-only settings.
	 *
	 * @since 1.0.0
	 *
	 * @param int $post_id The ID of the post being saved.
	 *
	 * @return void
	 */
	public function save_meta_box( $post_id ): void {
		// Verify nonce.
		if (
			! isset( $_POST[ self::META_NONCE_FIELD ] ) ||
			! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST[ self::META_NONCE_FIELD ] ) ), self::META_NONCE_ACTION )
		) {
			return;
		}

		// Skip autosave.
		if ( defined( 'DOING_AUTOSAVE' ) && DOING_AUTOSAVE ) {
			return;
		}

		// Check user capability.
		$post_type = get_post_type( $post_id );

		if ( 'page' === $post_type ) {
			if ( ! current_user_can( 'edit_page', $post_id ) ) {
				return;
			}
		} elseif ( ! current_user_can( 'edit_post', $post_id ) ) {
				return;
		}

		// Snapshot before writing so the A3 media recompute only fires on a
		// REAL restriction change (a no-change re-save must not move files —
		// operator decision, A3 spec §2.2).
		$old_roles    = get_post_meta( $post_id, self::META_ROLES, true );
		$old_sso_only = get_post_meta( $post_id, self::META_SSO_ONLY, true );

		// Save allowed roles.
		if ( isset( $_POST['oasso_restrict_roles'] ) && is_array( $_POST['oasso_restrict_roles'] ) ) {
			$roles = array_map( 'sanitize_key', wp_unslash( $_POST['oasso_restrict_roles'] ) );
			update_post_meta( $post_id, self::META_ROLES, $roles );
		} else {
			$roles = '';
			delete_post_meta( $post_id, self::META_ROLES );
		}

		// Save SSO-only flag.
		$sso_only = ! empty( $_POST['oasso_restrict_sso_only'] ) ? '1' : '';
		if ( '1' === $sso_only ) {
			update_post_meta( $post_id, self::META_SSO_ONLY, '1' );
		} else {
			delete_post_meta( $post_id, self::META_SSO_ONLY );
		}

		$restriction_changed = ( $old_roles !== $roles ) || ( (string) $old_sso_only !== $sso_only );
		if ( $restriction_changed ) {
			/**
			 * Fires when a post's restriction meta actually changed.
			 *
			 * @since 2.4.0
			 * @param int $post_id The post whose restriction changed.
			 */
			do_action( 'oasso_post_restriction_changed', $post_id );
		}
	}

	/**
	 * Check whether a post has restriction meta set.
	 *
	 * A post is considered restricted if it has either role restrictions
	 * or the SSO-only flag enabled.
	 *
	 * @since 1.0.0
	 *
	 * @param int $post_id The post ID to check.
	 *
	 * @return bool True if the post has any restriction meta set.
	 */
	public function is_restricted( $post_id ): bool {
		$roles    = get_post_meta( $post_id, self::META_ROLES, true );
		$sso_only = get_post_meta( $post_id, self::META_SSO_ONLY, true );

		$has_roles = is_array( $roles ) && ! empty( $roles );
		$has_sso   = ! empty( $sso_only );

		return $has_roles || $has_sso;
	}

	/**
	 * Handle denial for a logged-in user who lacks the required role.
	 *
	 * Depending on the global `restrict_action` setting, either:
	 * - Redirects to a custom URL
	 * - Displays a restriction message (default)
	 *
	 * Not used for unauthenticated users — those are always redirected to SSO.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	private function handle_role_denial(): void {
		$action  = oasso_get_setting( 'restrict_action', 'message' );
		$url     = oasso_get_setting( 'restrict_url', '' );
		$message = oasso_get_setting( 'restrict_message', '' );

		if ( 'redirect' === $action && ! empty( $url ) ) {
			wp_safe_redirect( esc_url_raw( $url ) );
			exit;
		}

		// Default: show denial message.
		if ( empty( $message ) ) {
			$message = __( 'You do not have permission to access this content.', 'open-access-sso' );
		}
		wp_die(
			wp_kses_post( $message ),
			esc_html__( 'Access Restricted', 'open-access-sso' ),
			array( 'response' => 403 )
		);
	}

	/**
	 * Redirect the visitor to SSO login.
	 *
	 * Single IdP: redirects directly to the SSO initiation endpoint.
	 * Multiple IdPs: redirects to wp-login.php which shows the IdP chooser
	 * (or the Force SSO chooser page if Force SSO is active).
	 *
	 * @since 1.0.0
	 *
	 * @param string $return_url URL to redirect to after login.
	 *
	 * @return void
	 */
	private function redirect_to_sso( string $return_url ): void {
		$idp_config   = new IdP_Config();
		$enabled_idps = $idp_config->get_enabled();

		if ( count( $enabled_idps ) === 1 ) {
			$sso_url = add_query_arg(
				array(
					'oasso_sso'    => '1',
					'idp'         => array_key_first( $enabled_idps ),
					'redirect_to' => $return_url,
					'_oasso_nonce' => wp_create_nonce( 'oasso-sso-initiate' ),
				),
				site_url( '/' )
			);
			wp_safe_redirect( $sso_url );
			exit;
		}

		// Multiple IdPs — send to login page; Force SSO will show the chooser,
		// or wp-login.php will show SSO buttons.
		wp_safe_redirect( wp_login_url( $return_url ) );
		exit;
	}

	/*
	|----------------------------------------------------------------------
	| Taxonomy Restriction
	|----------------------------------------------------------------------
	*/

	/**
	 * Render restriction fields on the term edit screen.
	 *
	 * @since 1.0.0
	 *
	 * @param \WP_Term $term The term being edited.
	 *
	 * @return void
	 */
	public function render_term_fields( $term ): void {
		$saved_roles = get_term_meta( $term->term_id, self::TERM_META_ROLES, true );
		$sso_only    = (bool) get_term_meta( $term->term_id, self::TERM_META_SSO_ONLY, true );

		if ( ! is_array( $saved_roles ) ) {
			$saved_roles = array();
		}

		$all_roles = wp_roles()->get_names();

		wp_nonce_field( 'oasso-restrict-term', '_oasso_term_restrict_nonce' );
		?>
		<tr class="form-field">
			<th scope="row"><?php esc_html_e( 'Access Restriction (Roles)', 'open-access-sso' ); ?></th>
			<td>
				<fieldset>
					<?php foreach ( $all_roles as $role_slug => $role_name ) : ?>
						<label style="display: block; margin-bottom: 4px;">
							<input
								type="checkbox"
								name="oasso_term_restrict_roles[]"
								value="<?php echo esc_attr( $role_slug ); ?>"
								<?php checked( in_array( $role_slug, $saved_roles, true ) ); ?>
							/>
							<?php echo esc_html( translate_user_role( $role_name ) ); ?>
						</label>
					<?php endforeach; ?>
				</fieldset>
				<p class="description">
					<?php esc_html_e( 'Restrict all posts in this term to selected roles. Leave unchecked for no role restriction.', 'open-access-sso' ); ?>
				</p>
			</td>
		</tr>
		<tr class="form-field">
			<th scope="row"><?php esc_html_e( 'SSO Only', 'open-access-sso' ); ?></th>
			<td>
				<label>
					<input
						type="checkbox"
						name="oasso_term_restrict_sso_only"
						value="1"
						<?php checked( $sso_only ); ?>
					/>
					<?php esc_html_e( 'Require SSO login for all posts in this term', 'open-access-sso' ); ?>
				</label>
			</td>
		</tr>
		<?php
	}

	/**
	 * Save term restriction fields.
	 *
	 * @since 1.0.0
	 *
	 * @param int $term_id The term ID being saved.
	 *
	 * @return void
	 */
	public function save_term_fields( int $term_id ): void {
		if (
			! isset( $_POST['_oasso_term_restrict_nonce'] ) ||
			! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_oasso_term_restrict_nonce'] ) ), 'oasso-restrict-term' )
		) {
			return;
		}

		// Authorise against the edited taxonomy's own capability. `edit_term`
		// is the meta capability WordPress maps to each taxonomy's configured
		// `edit_terms` cap, so custom taxonomies that do not use
		// `manage_categories` are handled correctly.
		if ( ! current_user_can( 'edit_term', $term_id ) ) {
			return;
		}

		// Save roles.
		if ( isset( $_POST['oasso_term_restrict_roles'] ) && is_array( $_POST['oasso_term_restrict_roles'] ) ) {
			$roles = array_map( 'sanitize_key', wp_unslash( $_POST['oasso_term_restrict_roles'] ) );
			update_term_meta( $term_id, self::TERM_META_ROLES, $roles );
		} else {
			delete_term_meta( $term_id, self::TERM_META_ROLES );
		}

		// Save SSO-only flag.
		if ( ! empty( $_POST['oasso_term_restrict_sso_only'] ) ) {
			update_term_meta( $term_id, self::TERM_META_SSO_ONLY, '1' );
		} else {
			delete_term_meta( $term_id, self::TERM_META_SSO_ONLY );
		}
	}

	/**
	 * Add the "Access" column to taxonomy list tables.
	 *
	 * @since 1.0.0
	 *
	 * @param array $columns Existing columns.
	 *
	 * @return array Modified columns.
	 */
	public function add_term_access_column( array $columns ): array {
		$columns['oasso_access'] = __( 'Access', 'open-access-sso' );
		return $columns;
	}

	/**
	 * Render the "Access" column for a taxonomy term.
	 *
	 * @since 1.0.0
	 *
	 * @param string $content    Existing column content.
	 * @param string $column     Column name.
	 * @param int    $term_id    Term ID.
	 *
	 * @return string Column content.
	 */
	public function render_term_access_column( string $content, string $column, int $term_id ): string {
		if ( 'oasso_access' !== $column ) {
			return $content;
		}

		$sso_only = (bool) get_term_meta( $term_id, self::TERM_META_SSO_ONLY, true );
		$roles    = get_term_meta( $term_id, self::TERM_META_ROLES, true );

		$has_roles = is_array( $roles ) && ! empty( $roles );

		if ( ! $has_roles && ! $sso_only ) {
			return '<span style="color:#999;">—</span>';
		}

		$labels = array();

		if ( $sso_only ) {
			$labels[] = __( 'SSO Only', 'open-access-sso' );
		}

		if ( $has_roles ) {
			$wp_roles   = wp_roles()->get_names();
			$role_names = array();
			foreach ( $roles as $role_slug ) {
				$role_names[] = isset( $wp_roles[ $role_slug ] ) ? $wp_roles[ $role_slug ] : $role_slug;
			}
			$labels[] = implode( ', ', $role_names );
		}

		$text = implode( ' · ', $labels );

		return sprintf(
			'<span style="color:#d63638;" title="%s">&#128274; %s</span>',
			esc_attr( $text ),
			esc_html( $text )
		);
	}

	/**
	 * Check if a post is restricted via any of its taxonomy terms.
	 *
	 * Returns the most restrictive term restriction found (roles + SSO-only).
	 *
	 * @since 1.0.0
	 *
	 * @param int $post_id The post ID.
	 *
	 * @return array{roles: string[], sso_only: bool} Combined term restrictions.
	 */
	private function get_term_restrictions( int $post_id ): array {
		$result = array(
			'roles'    => array(),
			'sso_only' => false,
		);

		$taxonomies = get_object_taxonomies( get_post_type( $post_id ), 'names' );

		foreach ( $taxonomies as $taxonomy ) {
			$terms = get_the_terms( $post_id, $taxonomy );
			if ( ! is_array( $terms ) ) {
				continue;
			}

			foreach ( $terms as $term ) {
				$term_sso = (bool) get_term_meta( $term->term_id, self::TERM_META_SSO_ONLY, true );
				if ( $term_sso ) {
					$result['sso_only'] = true;
				}

				$term_roles = get_term_meta( $term->term_id, self::TERM_META_ROLES, true );
				if ( is_array( $term_roles ) && ! empty( $term_roles ) ) {
					$result['roles'] = array_unique( array_merge( $result['roles'], $term_roles ) );
				}
			}
		}

		return $result;
	}

	/**
	 * Get the full URL of the current request.
	 *
	 * @since 1.0.0
	 *
	 * @return string Current request URL.
	 */
	private function get_current_url(): string {
		$scheme = is_ssl() ? 'https' : 'http';
		$host   = isset( $_SERVER['HTTP_HOST'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) ) : '';
		$uri    = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';

		return $scheme . '://' . $host . $uri;
	}

	/**
	 * Determine whether the current request is a REST API request.
	 *
	 * @since 1.0.0
	 *
	 * @return bool True if processing a REST request.
	 */
	private function is_rest_request(): bool {
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return true;
		}

		// Fallback: check the request URI against the REST prefix.
		$rest_prefix = trailingslashit( rest_get_url_prefix() );

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Only used for string comparison.
		$request_uri = isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : '';

		return ( false !== strpos( $request_uri, $rest_prefix ) );
	}
}

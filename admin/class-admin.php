<?php
/**
 * Admin module.
 *
 * Registers the plugin admin menu, enqueues assets, routes tab-based
 * page views, and handles form submissions for IdP management and
 * general settings.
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
 * Class Admin
 *
 * WordPress admin integration — menus, assets, form handlers.
 *
 * @since 1.0.0
 */
class Admin implements Module_Interface {

	/**
	 * Admin menu slug (also used as the main page slug).
	 *
	 * @since 1.0.0
	 * @var string
	 */
	const MENU_SLUG = 'open-access-sso';

	/**
	 * IdP configuration model instance.
	 *
	 * @since 1.0.0
	 * @var IdP_Config
	 */
	private $idp_config;

	/**
	 * Ordered list of tabs displayed in the admin UI.
	 *
	 * Keys are tab slugs, values are translatable labels.
	 *
	 * @since 1.0.0
	 * @var array<string, string>
	 */
	private $tabs = array();

	/**
	 * Constructor.
	 *
	 * @since 1.0.0
	 */
	public function __construct() {
		$this->idp_config = new IdP_Config();
	}

	/**
	 * Initialise the admin module.
	 *
	 * Registers WordPress hooks for menu pages, asset enqueueing,
	 * and form submission handling.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function init(): void {
		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'admin_init', array( $this, 'handle_form_submissions' ) );
		add_action( 'wp_ajax_oasso_check_cert', array( $this, 'ajax_check_cert' ) );
		add_action( 'admin_notices', array( $this, 'render_cert_pin_alerts' ) );

		// A3 task 7: batched media relocation admin UX (spec §7).
		add_action( 'wp_ajax_oasso_media_relocate_batch', array( $this, 'ajax_media_relocate_batch' ) );
		add_action( 'admin_post_oasso_dismiss_media_alert', array( $this, 'handle_dismiss_media_alert' ) );
		add_action( 'wp_ajax_oasso_media_restore_batch', array( $this, 'ajax_media_restore_batch' ) );
		add_action( 'wp_ajax_oasso_media_sweep', array( $this, 'ajax_media_sweep' ) );
		// Final-review finding B: the source-residue cleanup health action.
		add_action( 'wp_ajax_oasso_media_residue_cleanup', array( $this, 'ajax_media_residue_cleanup' ) );
		add_action( 'admin_notices', array( $this, 'notice_media_module_off_warning' ) );
		add_action( 'admin_notices', array( $this, 'render_media_relocation_alerts' ) );
		// `hide_admin_bar_subscribers` is wired from Login_Handler — the admin
		// bar renders on the FRONT-END for logged-in users, but this Admin
		// module is gated on is_admin() and so its init() never runs on a
		// front-end request. Keeping the hook here was a no-op on every
		// production install (1.5.5 fix).
	}

	/**
	 * Check whether this module can run.
	 *
	 * The admin module is only available in the WordPress admin context.
	 *
	 * @since 1.0.0
	 *
	 * @return bool
	 */
	public function is_available(): bool {
		return is_admin();
	}

	/**
	 * Return the module slug.
	 *
	 * @since 1.0.0
	 *
	 * @return string
	 */
	public function get_slug(): string {
		return 'admin';
	}

	/*
	|----------------------------------------------------------------------
	| Menu Registration
	|----------------------------------------------------------------------
	*/

	/**
	 * Register the admin menu and submenu pages.
	 *
	 * All tabs are rendered on a single page; submenu items provide
	 * direct links to individual tabs.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function register_menu(): void {
		$this->build_tabs();

		$capability = 'manage_options';

		// Main menu page.
		add_menu_page(
			__( 'Open Access SSO', 'open-access-sso' ),
			__( 'Open Access SSO', 'open-access-sso' ),
			$capability,
			self::MENU_SLUG,
			array( $this, 'render_page' ),
			'dashicons-shield',
			81
		);

		// Submenu items — one per tab.
		foreach ( $this->tabs as $tab_slug => $tab_label ) {
			$menu_slug = ( 'dashboard' === $tab_slug )
				? self::MENU_SLUG
				: self::MENU_SLUG . '&tab=' . $tab_slug;

			add_submenu_page(
				self::MENU_SLUG,
				$tab_label . ' — ' . __( 'Open Access SSO', 'open-access-sso' ),
				$tab_label,
				$capability,
				$menu_slug,
				array( $this, 'render_page' )
			);
		}
	}

	/**
	 * Build the tab list.
	 *
	 * WooCommerce tab is only shown when WooCommerce is active.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	private function build_tabs(): void {
		$this->tabs = array(
			'dashboard'        => __( 'Dashboard', 'open-access-sso' ),
			'idp'              => __( 'Identity Providers', 'open-access-sso' ),
			'service-provider' => __( 'Service Provider', 'open-access-sso' ),
			'role-map'         => __( 'Role Mapping', 'open-access-sso' ),
			'access'           => __( 'Access Control', 'open-access-sso' ),
		);

		if ( class_exists( 'WooCommerce' ) ) {
			$this->tabs['woocommerce'] = __( 'WooCommerce', 'open-access-sso' );
		}

		if ( oasso_is_module_enabled( 'audit_log' ) ) {
			$this->tabs['audit-log'] = __( 'Audit Log', 'open-access-sso' );
		}

		$this->tabs['import-export'] = __( 'Import / Export', 'open-access-sso' );

		if ( oasso_get_setting( 'debug_mode', false ) ) {
			$this->tabs['debug'] = __( 'Debug Log', 'open-access-sso' );
		}
	}

	/*
	|----------------------------------------------------------------------
	| Asset Enqueueing
	|----------------------------------------------------------------------
	*/

	/**
	 * Enqueue admin CSS and JS on plugin pages only.
	 *
	 * @since 1.0.0
	 *
	 * @param string $hook_suffix The current admin page hook suffix.
	 *
	 * @return void
	 */
	public function enqueue_assets( string $hook_suffix ): void {
		// Only load on our own pages.
		if ( false === strpos( $hook_suffix, self::MENU_SLUG ) && 'toplevel_page_' . self::MENU_SLUG !== $hook_suffix ) {
			return;
		}

		wp_enqueue_style(
			'oasso-admin',
			oasso_plugin_url( 'admin/assets/css/oasso-admin.css' ),
			array(),
			OASSO_VERSION
		);

		wp_enqueue_script(
			'oasso-admin',
			oasso_plugin_url( 'admin/assets/js/oasso-admin.js' ),
			array(),
			OASSO_VERSION,
			true
		);

		// A3: strings the batched media-migration JS needs (confirm dialog +
		// batch-loop progress copy — final-review finding E2 moved the latter
		// out of the JS file so they're translatable; the JS keeps literal
		// fallbacks for the (practically impossible) case this object is
		// missing, so a stale-cache / localization failure degrades gracefully).
		wp_localize_script(
			'oasso-admin',
			'oassoAdmin',
			array(
				'i18n' => array(
					'restoreAllConfirm' => __( 'Restore ALL relocated media to their public locations? Protected files will be downloadable by anyone with the direct URL.', 'open-access-sso' ),
					'remaining'         => __( ' remaining', 'open-access-sso' ),
					'done'              => __( 'Done. ', 'open-access-sso' ),
					'stopped'           => __( 'Stopped. ', 'open-access-sso' ),
					'networkError'      => __( 'Network error — click the button to resume.', 'open-access-sso' ),
					'purgeCacheNotice'  => __( 'Remember to purge your page cache / CDN.', 'open-access-sso' ),
					/* translators: %d: number of files that failed this batch. */
					'failedCount'       => __( '%d file(s) failed — see the audit log. ', 'open-access-sso' ),
					/* translators: %d: number of orphan directories removed. */
					'orphansSwept'      => __( '%d orphan director(y/ies) removed.', 'open-access-sso' ),
					/* translators: %d: number of files whose public copy was removed. */
					'residueCleaned'    => __( '%d file(s) had their public copy removed.', 'open-access-sso' ),
				),
			)
		);

		// Enqueue WordPress media library on IdP edit page.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$current_tab    = isset( $_GET['tab'] ) ? sanitize_key( $_GET['tab'] ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$current_action = isset( $_GET['action'] ) ? sanitize_key( $_GET['action'] ) : '';

		if ( 'idp' === $current_tab && in_array( $current_action, array( 'add', 'edit' ), true ) ) {
			wp_enqueue_media();
		}
	}

	/*
	|----------------------------------------------------------------------
	| Page Rendering
	|----------------------------------------------------------------------
	*/

	/**
	 * Render the admin page.
	 *
	 * Determines the current tab and includes the appropriate view file.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function render_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to access this page.', 'open-access-sso' ) );
		}

		if ( empty( $this->tabs ) ) {
			$this->build_tabs();
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Tab routing only.
		$current_tab = isset( $_GET['tab'] ) ? sanitize_key( $_GET['tab'] ) : 'dashboard';

		// Determine which sub-view to load for the IdP tab.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$action = isset( $_GET['action'] ) ? sanitize_key( $_GET['action'] ) : '';

		?>
		<div class="wrap oasso-wrap">
			<h1><?php esc_html_e( 'Open Access SSO', 'open-access-sso' ); ?></h1>

			<?php $this->render_notices(); ?>

			<nav class="nav-tab-wrapper oasso-tabs">
				<?php foreach ( $this->tabs as $tab_slug => $tab_label ) : ?>
					<a href="<?php echo esc_url( $this->tab_url( $tab_slug ) ); ?>"
						class="nav-tab <?php echo ( $current_tab === $tab_slug ) ? 'nav-tab-active' : ''; ?>">
						<?php echo esc_html( $tab_label ); ?>
					</a>
				<?php endforeach; ?>
			</nav>

			<div class="oasso-tab-content">
				<?php $this->render_tab( $current_tab, $action ); ?>
			</div>

			<p class="description oasso-donate-footer" style="margin-top:2em;">
				<?php
				printf(
					/* translators: %s: link to the maintainer's Ko-fi page. */
					esc_html__( 'Open Access SSO is free and open-source. If it helps you, you can %s.', 'open-access-sso' ),
					'<a href="' . esc_url( 'https://ko-fi.com/idgold' ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'support its development on Ko-fi', 'open-access-sso' ) . '</a>'
				);
				?>
			</p>
		</div>
		<?php
	}

	/**
	 * Render admin notices for success or error messages.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	private function render_notices(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( isset( $_GET['updated'] ) ) {
			echo '<div class="notice notice-success is-dismissible"><p>';
			esc_html_e( 'Settings saved successfully.', 'open-access-sso' );
			echo '</p></div>';
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( isset( $_GET['deleted'] ) ) {
			echo '<div class="notice notice-success is-dismissible"><p>';
			esc_html_e( 'Identity Provider deleted.', 'open-access-sso' );
			echo '</p></div>';
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( isset( $_GET['imported'] ) ) {
			echo '<div class="notice notice-success is-dismissible"><p>';
			esc_html_e( 'Configuration imported successfully.', 'open-access-sso' );
			echo '</p></div>';
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( isset( $_GET['error'] ) ) {
			echo '<div class="notice notice-error is-dismissible"><p>';
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended
			echo esc_html( sanitize_text_field( wp_unslash( $_GET['error'] ) ) );
			echo '</p></div>';
		}

		// Non-blocking, unlike 'error' above: the save succeeded, but the
		// admin should know about a config state that will quietly limit
		// what the site can do with it (e.g. handle_save_idp()'s
		// fetch_userinfo-with-no-endpoint notice).
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( isset( $_GET['warning'] ) ) {
			echo '<div class="notice notice-warning is-dismissible"><p>';
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended
			echo esc_html( sanitize_text_field( wp_unslash( $_GET['warning'] ) ) );
			echo '</p></div>';
		}

		// Pending certificate approval notices.
		$idp_list = $this->idp_config->list_all();
		foreach ( $idp_list as $slug => $idp ) {
			if ( ! $idp ) {
				continue;
			}
			if ( ( $idp['cert_rotation_strategy'] ?? '' ) !== 'require_approval' ) {
				continue;
			}
			if ( empty( $idp['pending_certificates'] ) ) {
				continue;
			}
			$edit_url = add_query_arg(
				array(
					'page'   => self::MENU_SLUG,
					'tab'    => 'idp',
					'action' => 'edit',
					'idp'    => $slug,
				),
				admin_url( 'admin.php' )
			);
			$count = count( $idp['pending_certificates'] );
			echo '<div class="notice notice-warning is-dismissible"><p>';
			printf(
				/* translators: 1: number of pending certs, 2: IdP name, 3: edit page URL */
				esc_html( _n(
					'%1$d pending certificate awaiting approval for IdP "%2$s".',
					'%1$d pending certificates awaiting approval for IdP "%2$s".',
					$count,
					'open-access-sso'
				) ) . ' <a href="%3$s">' . esc_html__( 'Review', 'open-access-sso' ) . '</a>',
				(int) $count,
				esc_html( $idp['name'] ?? $slug ),
				esc_url( $edit_url )
			);
			echo '</p></div>';
		}
	}

	/**
	 * Include the view file for the given tab.
	 *
	 * @since 1.0.0
	 *
	 * @param string $tab    The current tab slug.
	 * @param string $action Optional sub-action (e.g. 'edit' for IdP editing).
	 *
	 * @return void
	 */
	private function render_tab( string $tab, string $action = '' ): void {
		$views_dir = oasso_plugin_dir( 'admin/views/' );

		switch ( $tab ) {
			case 'idp':
				if ( 'edit' === $action || 'add' === $action ) {
					// Pass edit data to the view.
					$idp_slug   = '';
					$idp_config = null;

					if ( 'edit' === $action ) {
						// phpcs:ignore WordPress.Security.NonceVerification.Recommended
						$idp_slug   = isset( $_GET['idp'] ) ? sanitize_key( $_GET['idp'] ) : '';
						$idp_config = $this->idp_config->get( $idp_slug );
					}

					include $views_dir . 'page-idp-edit.php';
				} else {
					$idp_list     = $this->idp_config->list_all();
					$test_results = get_user_meta( get_current_user_id(), 'oasso_test_results', true );
					if ( ! is_array( $test_results ) ) {
						$test_results = array();
					}
					include $views_dir . 'page-idp-list.php';
				}
				break;

			case 'service-provider':
				include $views_dir . 'page-service-provider.php';
				break;

			case 'import-export':
				include $views_dir . 'page-import-export.php';
				break;

			case 'role-map':
				$idp_config_model = $this->idp_config;
				include $views_dir . 'page-role-mapping.php';
				break;

			case 'access':
				include $views_dir . 'page-access-control.php';
				break;

			case 'audit-log':
				include $views_dir . 'page-audit-log.php';
				break;

			case 'debug':
				include $views_dir . 'page-debug-log.php';
				break;

			case 'woocommerce':
				$idp_config_model = $this->idp_config;
				include $views_dir . 'page-woocommerce.php';
				break;

			case 'dashboard':
			default:
				$idp_list = $this->idp_config->list_all();
				include $views_dir . 'page-dashboard.php';
				break;
		}
	}

	/**
	 * Build the URL for a given tab.
	 *
	 * @since 1.0.0
	 *
	 * @param string $tab The tab slug.
	 *
	 * @return string Admin URL with appropriate query parameters.
	 */
	private function tab_url( string $tab ): string {
		$args = array( 'page' => self::MENU_SLUG );

		if ( 'dashboard' !== $tab ) {
			$args['tab'] = $tab;
		}

		return add_query_arg( $args, admin_url( 'admin.php' ) );
	}

	/*
	|----------------------------------------------------------------------
	| Form Handlers
	|----------------------------------------------------------------------
	*/

	/**
	 * Route form submissions to the appropriate handler.
	 *
	 * Checks the `oasso_action` POST parameter and delegates accordingly.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public function handle_form_submissions(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Each handler verifies its own nonce.
		$action = isset( $_POST['oasso_action'] ) ? sanitize_key( $_POST['oasso_action'] ) : '';

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$get_action = isset( $_GET['oasso_action'] ) ? sanitize_key( $_GET['oasso_action'] ) : '';

		switch ( $action ) {
			case 'save_idp':
				$this->handle_save_idp();
				break;

			case 'oidc_discover':
				$this->handle_oidc_discovery();
				break;

			case 'import_metadata':
				$this->handle_import_metadata();
				break;

			case 'save_settings':
				$this->handle_save_settings();
				break;

			case 'save_attr_map':
				$this->handle_save_attr_map();
				break;

			case 'save_role_rules':
				$this->handle_save_role_rules();
				break;

			case 'save_access_settings':
				$this->handle_save_access_settings();
				break;

			case 'save_woo_map':
				$this->handle_save_woo_map();
				break;

			case 'clear_debug_log':
				$this->handle_clear_debug_log();
				break;

			case 'dismiss_test_result':
				$this->handle_dismiss_test_result();
				break;

			case 'export_config':
				$this->handle_export_config();
				break;

			case 'import_config':
				$this->handle_import_config();
				break;

			case 'save_audit_settings':
				$this->handle_save_audit_settings();
				break;

			case 'prune_audit_log':
				$this->handle_prune_audit_log();
				break;

			case 'export_audit_csv':
				$this->handle_export_audit_csv();
				break;

			case 'save_redirect_rules':
				$this->handle_save_redirect_rules();
				break;

			case 'save_media_settings':
				$this->handle_save_media_settings();
				break;

			case 'approve_cert':
				$this->handle_approve_cert();
				break;

			case 'reject_cert':
				$this->handle_reject_cert();
				break;
		}

		// Delete uses GET with a nonce link.
		if ( 'delete_idp' === $get_action ) {
			$this->handle_delete_idp();
		}
	}

	/**
	 * Handle IdP add/edit form submission.
	 *
	 * Validates the nonce, sanitises input, saves via IdP_Config::save(),
	 * and redirects back with a success or error message.
	 *
	 * @since 1.0.0
	 * @since 3.0.0 Locks `protocol` to its stored value on every existing
	 *              IdP (only a brand-new IdP's posted protocol is trusted),
	 *              and collects the nested `oidc` block for OIDC providers.
	 *
	 * @return void
	 */
	private function handle_save_idp(): void {
		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-save-idp' ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		$slug = isset( $_POST['idp_slug'] ) ? sanitize_key( $_POST['idp_slug'] ) : '';
		$name = isset( $_POST['idp_name'] ) ? sanitize_text_field( wp_unslash( $_POST['idp_name'] ) ) : '';

		// Generate slug for new IdPs.
		if ( empty( $slug ) ) {
			if ( empty( $name ) ) {
				$this->redirect_with_error( 'idp', __( 'IdP name is required.', 'open-access-sso' ) );
				return;
			}
			$slug = $this->idp_config->generate_slug( $name );
		}

		// Read the existing config once: it tells us whether this is an
		// edit or a creation (needed for the protocol lock below), and it
		// is the source for every "carry forward what the form doesn't
		// send" case (cert bookkeeping, and — for OIDC — the client secret
		// and JWKS cache).
		$existing = $this->idp_config->get( $slug );

		// Protocol is chosen once, at creation, and is immutable after
		// that. The edit screen hides the control on an existing IdP, but
		// a hidden control is not a check by itself — an existing IdP's
		// protocol always comes from storage, never from the request, no
		// matter what a crafted POST contains. Only a brand-new IdP's
		// posted value is trusted, and even then only after validating it
		// against the known protocol list.
		if ( is_array( $existing ) ) {
			$protocol = (string) ( $existing['protocol'] ?? 'saml' );
		} else {
			$posted_protocol = isset( $_POST['protocol'] ) ? sanitize_key( $_POST['protocol'] ) : 'saml';
			$protocol        = in_array( $posted_protocol, IdP_Config::VALID_PROTOCOLS, true ) ? $posted_protocol : 'saml';
		}

		$data = array(
			'protocol'      => $protocol,
			'name'          => $name,
			'entity_id'     => isset( $_POST['idp_entity_id'] ) ? esc_url_raw( wp_unslash( $_POST['idp_entity_id'] ) ) : '',
			'metadata_url'  => isset( $_POST['idp_metadata_url'] ) ? esc_url_raw( wp_unslash( $_POST['idp_metadata_url'] ) ) : '',
			'sso_url'       => isset( $_POST['idp_sso_url'] ) ? esc_url_raw( wp_unslash( $_POST['idp_sso_url'] ) ) : '',
			'slo_url'       => isset( $_POST['idp_slo_url'] ) ? esc_url_raw( wp_unslash( $_POST['idp_slo_url'] ) ) : '',
			'certificate'   => isset( $_POST['idp_certificate'] ) ? sanitize_textarea_field( wp_unslash( $_POST['idp_certificate'] ) ) : '',
			'cert_pinned'   => isset( $_POST['idp_cert_pinned'] ),
			'sso_binding'   => isset( $_POST['idp_sso_binding'] ) ? sanitize_key( $_POST['idp_sso_binding'] ) : 'redirect',
			'slo_binding'   => isset( $_POST['idp_slo_binding'] ) ? sanitize_key( $_POST['idp_slo_binding'] ) : 'redirect',
			'nameid_format' => isset( $_POST['idp_nameid_format'] ) ? sanitize_text_field( wp_unslash( $_POST['idp_nameid_format'] ) ) : '',
			'enabled'         => isset( $_POST['idp_enabled'] ),
			'button_text'     => isset( $_POST['idp_button_text'] ) ? sanitize_text_field( wp_unslash( $_POST['idp_button_text'] ) ) : '',
			'button_bg_color' => isset( $_POST['idp_button_bg_color'] ) ? self::sanitize_hex_color( sanitize_text_field( wp_unslash( $_POST['idp_button_bg_color'] ) ) ) : '',
			'button_icon_url' => isset( $_POST['idp_button_icon_url'] ) ? esc_url_raw( wp_unslash( $_POST['idp_button_icon_url'] ) ) : '',
			'cert_rotation_strategy' => isset( $_POST['cert_rotation_strategy'] ) ? sanitize_key( $_POST['cert_rotation_strategy'] ) : 'manual',
			'cert_rotation_cron'     => isset( $_POST['cert_rotation_cron'] ) ? sanitize_key( $_POST['cert_rotation_cron'] ) : 'disabled',
			'cert_grace_days'        => isset( $_POST['cert_grace_days'] ) ? absint( $_POST['cert_grace_days'] ) : 7,
		);

		// Only an OIDC IdP carries an `oidc` block — IdP_Config::sanitize_config()
		// only stores one when the FINAL (post-lock) protocol is 'oidc', so this
		// mirrors that and never lets a switch attempt smuggle one in.
		if ( 'oidc' === $protocol ) {
			$data['oidc'] = $this->collect_oidc_post_data( $existing );
		}

		// Certificate pinning: an explicit admin save IS the trust act. Clearing
		// the anchor makes sanitize_config() re-seed it from the certificate on
		// this form (checkbox on), or leave it empty (checkbox off) — so the pin
		// always anchors exactly what the admin just reviewed and saved.
		$data['pinned_fingerprint'] = '';

		// Preserve programmatically-managed cert fields.
		if ( $existing ) {
			$data['pending_certificates'] = $existing['pending_certificates'] ?? array();
			$data['last_cert_check']      = $existing['last_cert_check'] ?? '';
		}

		$result = $this->idp_config->save( $slug, $data );

		if ( $result ) {
			Cert_Checker::clear_pin_alert( $slug );

			$saved_config = $this->idp_config->get( $slug );
			$old_anchor   = is_array( $existing ) ? (string) ( $existing['pinned_fingerprint'] ?? '' ) : '';
			$new_anchor   = (string) ( $saved_config['pinned_fingerprint'] ?? '' );
			if ( $old_anchor !== $new_anchor ) {
				Hook_API::fire_cert_pin_changed( $slug, $saved_config, $old_anchor, $new_anchor );
			}

			$redirect_args = array(
				'page'    => self::MENU_SLUG,
				'tab'     => 'idp',
				'updated' => '1',
			);

			// The design assumed an admin saving fetch_userinfo on with no
			// endpoint would be warned at save time; that warning was never
			// implemented, so the field description promising "sign-in is
			// refused" on a failed fetch was actively false for this state
			// — the fetch is silently skipped (see OIDC_RP::merge_userinfo()),
			// `groups` never arrives, and every user quietly lands on the
			// default role. Surface it here instead of failing the save:
			// this is a valid, saveable interim state (e.g. before
			// discovery has run), just one the admin should know about.
			$saved_oidc = is_array( $saved_config['oidc'] ?? null ) ? $saved_config['oidc'] : array();
			if ( 'oidc' === $protocol
				&& ! empty( $saved_oidc['fetch_userinfo'] )
				&& empty( $saved_oidc['userinfo_endpoint'] )
			) {
				$redirect_args['warning'] = __( 'UserInfo fetch is enabled but no UserInfo endpoint is configured, so it will be skipped at sign-in rather than attempted. If role mapping depends on claims (such as groups) that this provider only sends via UserInfo, those claims will not arrive and users may be under-assigned. Run discovery or enter the endpoint manually.', 'open-access-sso' );
			}

			wp_safe_redirect(
				add_query_arg(
					$redirect_args,
					admin_url( 'admin.php' )
				)
			);
			exit;
		}

		$this->redirect_with_error( 'idp', __( 'Failed to save IdP configuration.', 'open-access-sso' ) );
	}

	/**
	 * Build the `oidc` config block from POSTed form fields.
	 *
	 * @since 3.0.0
	 *
	 * @param array|null $existing The IdP's current stored config, or null if it does not exist yet.
	 *
	 * @return array Raw (pre-sanitize_config()) `oidc` block, ready to hand to IdP_Config::save().
	 */
	private function collect_oidc_post_data( ?array $existing ): array {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- this private helper is only ever called from handle_save_idp(), which verifies the 'oasso-save-idp' nonce (line 633) before reading any POST data, including calling this method. The sniff cannot see across the call boundary.
		$existing_oidc = ( is_array( $existing ) && isset( $existing['oidc'] ) && is_array( $existing['oidc'] ) )
			? $existing['oidc']
			: array();

		// The edit screen never renders the stored secret back to the browser
		// — not even masked, since a masked value still reaches the page
		// source — so the field posts blank on every ordinary edit, not just
		// when an admin means to clear it. IdP_Config::save() merges the
		// `oidc` block as a whole (wp_parse_args() is shallow, not per-key),
		// so without this re-read a blank field would erase a real secret.
		// NOT sanitized with sanitize_text_field(): a client secret is
		// opaque bytes chosen by the OP, and sanitize_text_field() strips
		// characters (e.g. `<`, `>`) that are legal in one and would
		// silently corrupt it — the exact reason IdP_Config::sanitize_oidc_config()
		// also leaves client_secret untouched. wp_unslash() alone is still
		// required (WordPress slashes superglobals).
		$posted_secret = isset( $_POST['oidc_client_secret'] ) ? (string) wp_unslash( $_POST['oidc_client_secret'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- opaque OP-issued secret; sanitizing would corrupt it (see IdP_Config::sanitize_oidc_config()). Encrypted at rest by IdP_Config::save().
		$client_secret = '' !== $posted_secret ? $posted_secret : (string) ( $existing_oidc['client_secret'] ?? '' );

		return array(
			'issuer'                 => isset( $_POST['oidc_issuer'] ) ? esc_url_raw( wp_unslash( $_POST['oidc_issuer'] ) ) : '',
			// No form field exposes this (discovery always uses the standard
			// /.well-known/ path); carried forward so a future manual-override
			// UI has somewhere to write it without a schema change.
			'discovery_url'          => (string) ( $existing_oidc['discovery_url'] ?? '' ),
			'client_id'              => isset( $_POST['oidc_client_id'] ) ? sanitize_text_field( wp_unslash( $_POST['oidc_client_id'] ) ) : '',
			'client_secret'          => $client_secret,
			'client_auth'            => isset( $_POST['oidc_client_auth'] ) ? sanitize_key( $_POST['oidc_client_auth'] ) : 'client_secret_basic',
			'scopes'                 => isset( $_POST['oidc_scopes'] ) ? sanitize_text_field( wp_unslash( $_POST['oidc_scopes'] ) ) : '',
			'authorization_endpoint' => isset( $_POST['oidc_authorization_endpoint'] ) ? esc_url_raw( wp_unslash( $_POST['oidc_authorization_endpoint'] ) ) : '',
			'token_endpoint'         => isset( $_POST['oidc_token_endpoint'] ) ? esc_url_raw( wp_unslash( $_POST['oidc_token_endpoint'] ) ) : '',
			'userinfo_endpoint'      => isset( $_POST['oidc_userinfo_endpoint'] ) ? esc_url_raw( wp_unslash( $_POST['oidc_userinfo_endpoint'] ) ) : '',
			'jwks_uri'               => isset( $_POST['oidc_jwks_uri'] ) ? esc_url_raw( wp_unslash( $_POST['oidc_jwks_uri'] ) ) : '',
			'end_session_endpoint'   => isset( $_POST['oidc_end_session_endpoint'] ) ? esc_url_raw( wp_unslash( $_POST['oidc_end_session_endpoint'] ) ) : '',
			'id_token_signed_response_alg' => isset( $_POST['oidc_id_token_signed_response_alg'] ) ? sanitize_text_field( wp_unslash( $_POST['oidc_id_token_signed_response_alg'] ) ) : '',
			'nameid_claim'                 => isset( $_POST['oidc_nameid_claim'] ) ? sanitize_text_field( wp_unslash( $_POST['oidc_nameid_claim'] ) ) : '',
			'fetch_userinfo'               => isset( $_POST['oidc_fetch_userinfo'] ),
			'claim_source_priority'        => isset( $_POST['oidc_claim_source_priority'] ) ? sanitize_key( $_POST['oidc_claim_source_priority'] ) : 'userinfo',

			// None of these four are form fields — they are runtime state
			// written by handle_oidc_discovery() and OIDC_Discovery's JWKS
			// refresh. Carried forward for the same shallow-merge reason as
			// client_secret above: an ordinary "rename this IdP" save must
			// not silently wipe a working JWKS cache or discovery timestamp.
			'jwks_cache'           => $existing_oidc['jwks_cache'] ?? array(),
			'jwks_cache_ttl'       => $existing_oidc['jwks_cache_ttl'] ?? 43200,
			'jwks_last_refresh'    => $existing_oidc['jwks_last_refresh'] ?? 0,
			'discovery_fetched_at' => $existing_oidc['discovery_fetched_at'] ?? 0,
		);
		// phpcs:enable WordPress.Security.NonceVerification.Missing
	}

	/**
	 * Handle "Fetch from discovery" for an OIDC provider.
	 *
	 * This IS the connectivity check for an OIDC IdP. There is no OIDC
	 * counterpart to the SAML "Test Connection" action — that flow returns
	 * the admin to an attribute-inspection screen, whereas an OIDC
	 * equivalent would have to complete a real authorization round trip and
	 * log the administrator in through the provider, replacing their own
	 * session (see Login_Handler::handle_test_initiate(), which refuses a
	 * non-SAML provider and points here instead). Discovery proves DNS,
	 * TLS, reachability, and issuer match without any of that.
	 *
	 * @since 3.0.0
	 *
	 * @return void
	 */
	private function handle_oidc_discovery(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'open-access-sso' ) );
		}

		// Distinct from the surrounding form's oasso-save-idp nonce: the
		// discovery button lives inside that same <form> (there is no
		// nested <form> — see admin/views/partials/idp-fields-oidc.php),
		// but a nonce is checked against one specific action string, so it
		// needs a field name of its own rather than sharing _wpnonce.
		check_admin_referer( 'oasso-oidc-discover', 'oasso_discover_nonce' );

		$slug   = isset( $_POST['idp_slug'] ) ? sanitize_key( $_POST['idp_slug'] ) : '';
		$config = empty( $slug ) ? null : $this->idp_config->get( $slug );

		if ( null === $config || 'oidc' !== ( $config['protocol'] ?? 'saml' ) ) {
			$this->redirect_with_error( 'idp', __( 'Discovery is only available for an existing OpenID Connect provider. Save the provider once, then run discovery.', 'open-access-sso' ) );
			return;
		}

		// Discover against whatever issuer is currently in the form, not
		// necessarily the one last saved — an admin fixing a typo expects
		// clicking the button to use the corrected value.
		$issuer = isset( $_POST['oidc_issuer'] )
			? esc_url_raw( wp_unslash( $_POST['oidc_issuer'] ) )
			: (string) ( $config['oidc']['issuer'] ?? '' );

		try {
			$endpoints = OIDC_Discovery::fetch( $issuer );
		} catch ( \RuntimeException $e ) {
			$this->redirect_with_error( 'idp', $e->getMessage() );
			return;
		}

		// Read-modify-write the FULL stored config, not a partial `oidc`
		// array: IdP_Config::save() merges shallowly, so handing it
		// anything less would blank every sibling field (client_secret,
		// scopes, ...) this request didn't happen to touch.
		$oidc = is_array( $config['oidc'] ?? null ) ? $config['oidc'] : array();

		$oidc['issuer']                = $issuer;
		$oidc['discovery_fetched_at']  = time();
		foreach ( $endpoints as $key => $value ) {
			$oidc[ $key ] = $value;
		}

		$config['oidc'] = $oidc;

		$this->idp_config->save( $slug, $config );

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'    => self::MENU_SLUG,
					'tab'     => 'idp',
					'action'  => 'edit',
					'idp'     => $slug,
					'updated' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Handle IdP deletion.
	 *
	 * Validates the nonce, deletes via IdP_Config::delete(), and redirects.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	private function handle_delete_idp(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$slug = isset( $_GET['idp'] ) ? sanitize_key( $_GET['idp'] ) : '';

		if ( empty( $slug ) ) {
			return;
		}

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		if ( ! isset( $_GET['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_GET['_wpnonce'] ), 'oasso-delete-idp-' . $slug ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		$this->idp_config->delete( $slug );
		Cert_Checker::clear_pin_alert( $slug );

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'    => self::MENU_SLUG,
					'tab'     => 'idp',
					'deleted' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Handle metadata import (XML file upload or URL).
	 *
	 * Parses the imported metadata and redirects to the IdP edit form
	 * with the parsed data pre-filled.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	private function handle_import_metadata(): void {
		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-import-metadata' ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		try {
			$config = null;

			// Check for file upload first.
			if ( ! empty( $_FILES['metadata_file']['tmp_name'] ) ) {
				$tmp_name = sanitize_text_field( $_FILES['metadata_file']['tmp_name'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
				$xml      = file_get_contents( $tmp_name ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
				$config   = $this->idp_config->import_metadata_xml( $xml );
			} elseif ( ! empty( $_POST['metadata_url'] ) ) {
				$url    = esc_url_raw( wp_unslash( $_POST['metadata_url'] ) );
				$config = $this->idp_config->import_metadata_url( $url );
			} else {
				$this->redirect_with_error( 'idp', __( 'Please provide a metadata XML file or URL.', 'open-access-sso' ) );
				return;
			}

			// Check if an IdP with this entity_id already exists.
			$slug       = null;
			// Defaults for the new-IdP path, which has no prior anchor to
			// compare against and must not fire the audit hook below.
			$old_anchor = '';
			$repin      = false;
			$existing   = $this->idp_config->list_all();
			foreach ( $existing as $existing_slug => $existing_config ) {
				if ( ! empty( $config['entity_id'] ) && ( $existing_config['entity_id'] ?? '' ) === $config['entity_id'] ) {
					$slug = $existing_slug;
					break;
				}
			}

			if ( null === $slug ) {
				$slug = $this->idp_config->generate_slug( $config['name'] );
			} else {
				// Only update fields that metadata actually provides.
				// Preserve admin-configured fields (name, bindings, nameid_format, etc.).
				$metadata_fields = array( 'entity_id', 'metadata_url', 'sso_url', 'slo_url', 'certificate' );
				foreach ( $metadata_fields as $field ) {
					if ( ! empty( $config[ $field ] ) ) {
						$existing_config[ $field ] = $config[ $field ];
					}
				}
				$config = $existing_config;

				// Re-importing metadata for an existing, pinned IdP is the third
				// explicit trust act named in Hook_API::fire_cert_pin_changed()'s
				// docblock (alongside saving the IdP form and approving a pending
				// certificate). Capture the pre-clear anchor now so the audit hook
				// fired after save() below can report the transition.
				$old_anchor = (string) ( $existing_config['pinned_fingerprint'] ?? '' );
				$repin      = ! empty( $config['cert_pinned'] );

				// Metadata re-import is an explicit admin act: clear the anchor so
				// sanitize_config() re-anchors the pin to the imported certificate.
				if ( ! empty( $config['cert_pinned'] ) ) {
					$config['pinned_fingerprint'] = '';
				}
			}

			$this->idp_config->save( $slug, $config );
			Cert_Checker::clear_pin_alert( $slug );

			// Audit-log the pin transition for the re-import-of-existing-pinned-IdP
			// path only, mirroring handle_save_idp() above. New IdPs have no prior
			// anchor, and a re-import that leaves the anchor unchanged (e.g. the
			// certificate didn't actually change) doesn't warrant a log entry.
			if ( $repin ) {
				$saved_config = $this->idp_config->get( $slug );
				$new_anchor   = (string) ( $saved_config['pinned_fingerprint'] ?? '' );
				if ( $old_anchor !== $new_anchor ) {
					Hook_API::fire_cert_pin_changed( $slug, $saved_config, $old_anchor, $new_anchor );
				}
			}

			wp_safe_redirect(
				add_query_arg(
					array(
						'page'    => self::MENU_SLUG,
						'tab'     => 'idp',
						'action'  => 'edit',
						'idp'     => $slug,
						'updated' => '1',
					),
					admin_url( 'admin.php' )
				)
			);
			exit;

		} catch ( \RuntimeException $e ) {
			$this->redirect_with_error( 'idp', $e->getMessage() );
		}
	}

	/**
	 * Handle general settings save.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	private function handle_save_settings(): void {
		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-save-settings' ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		// Determine which form was submitted to avoid overwriting unrelated settings.
		$form = isset( $_POST['oasso_form'] ) ? sanitize_key( $_POST['oasso_form'] ) : '';

		// General settings (Dashboard > General Settings form).
		if ( 'general' === $form || '' === $form ) {
			oasso_update_setting( 'force_sso', isset( $_POST['force_sso'] ) );
			oasso_update_setting( 'clock_skew', isset( $_POST['clock_skew'] ) ? min( absint( $_POST['clock_skew'] ), OASSO_CLOCK_SKEW_MAX ) : 120 );
			oasso_update_setting( 'auto_create_users', isset( $_POST['auto_create_users'] ) );
			oasso_update_setting( 'link_existing_by_email', isset( $_POST['link_existing_by_email'] ) );
			oasso_update_setting( 'allow_email_overwrite', isset( $_POST['allow_email_overwrite'] ) );
			// Gate administrator-level role assignment via SSO (default off).
			oasso_update_setting( 'allow_privileged_roles', isset( $_POST['allow_privileged_roles'] ) );
			oasso_update_setting( 'hide_admin_bar_subscribers', isset( $_POST['hide_admin_bar_subscribers'] ) );
			oasso_update_setting( 'sso_remember_me', isset( $_POST['sso_remember_me'] ) );
			// Force-SSO API surfaces (default off — secure by default). Only
			// take effect when force_sso is on; see Login_Handler guards (A1).
			oasso_update_setting( 'force_sso_allow_app_passwords', isset( $_POST['force_sso_allow_app_passwords'] ) );
			oasso_update_setting( 'force_sso_allow_xmlrpc', isset( $_POST['force_sso_allow_xmlrpc'] ) );
			oasso_update_setting( 'debug_mode', isset( $_POST['debug_mode'] ) );
			// Bypass key (3.1.0). Three mutually exclusive intents, in priority
			// order: remove, generate, set-a-typed-value. An empty or absent
			// field now means "leave unchanged" — the input is no longer
			// pre-filled with the stored value (it is a one-way hash, so it
			// cannot be), and treating empty as "clear" would wipe the
			// break-glass key on every plain save of this page. Clearing is
			// what the explicit Remove button is for.
			$bypass_remove   = isset( $_POST['oasso_bypass_remove'] );
			$bypass_generate = isset( $_POST['oasso_bypass_generate'] );
			$bypass_key_raw  = isset( $_POST['bypass_secret_key'] )
				? sanitize_text_field( wp_unslash( $_POST['bypass_secret_key'] ) )
				: '';

			if ( $bypass_remove ) {
				oasso_update_setting( 'bypass_secret_key', '' );
			} elseif ( $bypass_generate ) {
				// 32 alphanumeric characters: no symbols, so the value is safe
				// to paste into a URL without encoding. Minted server-side on
				// WordPress's CSPRNG so the plaintext never sits in the form.
				$generated = wp_generate_password( 32, false, false );
				oasso_update_setting( 'bypass_secret_key', oasso_hash_bypass_key( $generated ) );
				$this->stash_bypass_reveal( $generated );
			} elseif ( '' !== $bypass_key_raw ) {
				// Reject weak bypass keys. The key short-circuits all SSO, so
				// must resist online brute-forcing even against the per-IP rate
				// limiter in oasso_is_bypass_active().
				if ( strlen( $bypass_key_raw ) < 24 ) {
					$this->redirect_with_error( 'general', __( 'The emergency bypass key must be at least 24 characters. Use a long, random value.', 'open-access-sso' ) );
				}
				oasso_update_setting( 'bypass_secret_key', oasso_hash_bypass_key( $bypass_key_raw ) );
				$this->stash_bypass_reveal( $bypass_key_raw );
			}
		}

		// SP settings (Service Provider form).
		if ( 'sp' === $form || '' === $form ) {
			$sp_certificate      = isset( $_POST['sp_certificate'] ) ? sanitize_textarea_field( wp_unslash( $_POST['sp_certificate'] ) ) : '';
			$sp_private_key      = isset( $_POST['sp_private_key'] ) ? sanitize_textarea_field( wp_unslash( $_POST['sp_private_key'] ) ) : '';
			$sign_authn_requests = isset( $_POST['sign_authn_requests'] );

			// Validate signing certificate and private key match.
			if ( ! empty( $sp_certificate ) && ! empty( $sp_private_key ) ) {
				$mismatch = $this->validate_cert_key_pair( $sp_certificate, $sp_private_key );
				if ( $mismatch ) {
					$this->redirect_with_error( 'service-provider', $mismatch );
				}
			}

			oasso_update_setting( 'sp_certificate', $sp_certificate );
			oasso_update_setting( 'sp_private_key', $sp_private_key );
			oasso_update_setting( 'sign_authn_requests', $sign_authn_requests );

			// Optional separate encryption certificate and key.
			$sp_encryption_certificate = isset( $_POST['sp_encryption_certificate'] ) ? sanitize_textarea_field( wp_unslash( $_POST['sp_encryption_certificate'] ) ) : '';
			$sp_encryption_private_key = isset( $_POST['sp_encryption_private_key'] ) ? sanitize_textarea_field( wp_unslash( $_POST['sp_encryption_private_key'] ) ) : '';

			// Validate encryption certificate and private key match.
			if ( ! empty( $sp_encryption_certificate ) && ! empty( $sp_encryption_private_key ) ) {
				$mismatch = $this->validate_cert_key_pair( $sp_encryption_certificate, $sp_encryption_private_key );
				if ( $mismatch ) {
					$this->redirect_with_error( 'service-provider', __( 'Encryption: ', 'open-access-sso' ) . $mismatch );
				}
			}

			oasso_update_setting( 'sp_encryption_certificate', $sp_encryption_certificate );
			oasso_update_setting( 'sp_encryption_private_key', $sp_encryption_private_key );

			// Security: require an AudienceRestriction in incoming assertions
			// (on by default — see SAML_SP::validate_audience()).
			oasso_update_setting( 'require_audience', isset( $_POST['require_audience'] ) );

			// Security: require an enforceable expiry boundary on incoming assertions
			// (on by default — see SAML_SP::validate_expiry_present()).
			oasso_update_setting( 'require_assertion_expiry', isset( $_POST['require_assertion_expiry'] ) );

			// Security: A4 assertion timing bounds (CWE-294 residual). 0 disables either
			// check — see SAML_SP::validate_issue_instant() / validate_assertion_lifetime().
			oasso_update_setting( 'assertion_max_age', isset( $_POST['assertion_max_age'] ) ? absint( wp_unslash( $_POST['assertion_max_age'] ) ) : 600 );
			oasso_update_setting( 'assertion_max_lifetime', isset( $_POST['assertion_max_lifetime'] ) ? absint( wp_unslash( $_POST['assertion_max_lifetime'] ) ) : 86400 );

			// Security: A5 pre-decryption hardening. The gate is off by default because
			// an IdP that signs only the Assertion (NetIQ Access Manager) cannot satisfy
			// it; the floor is off by default so no deployment pays the worker-occupancy
			// cost unless it opts in.
			oasso_update_setting( 'require_signed_response_for_encrypted', isset( $_POST['require_signed_response_for_encrypted'] ) );
			oasso_update_setting( 'saml_failure_min_ms', isset( $_POST['saml_failure_min_ms'] ) ? min( 5000, absint( wp_unslash( $_POST['saml_failure_min_ms'] ) ) ) : 0 );
		}

		// Module toggles (Dashboard > Modules form).
		if ( 'modules' === $form || '' === $form ) {
			$modules = isset( $_POST['enabled_modules'] ) && is_array( $_POST['enabled_modules'] )
				? array_map( 'sanitize_key', $_POST['enabled_modules'] )
				: array( 'core' );

			// Core is always enabled.
			if ( ! in_array( 'core', $modules, true ) ) {
				array_unshift( $modules, 'core' );
			}

			// A3 task 7: capture the PRE-save state so we can tell whether
			// media_restriction is being turned OFF while files are still
			// relocated — those files are unreachable at their original URLs
			// until the module runs again (spec §7).
			$media_was_enabled = oasso_is_module_enabled( 'media_restriction' );
			$media_now_enabled = in_array( 'media_restriction', $modules, true );

			oasso_update_setting( 'enabled_modules', $modules );

			if ( $media_was_enabled && ! $media_now_enabled
				&& count( Media_Relocator::query_relocated_ids() ) > 0 ) {
				update_option( 'oasso_media_module_off_warning', true );
			} elseif ( $media_now_enabled ) {
				// Module is back on: the warning no longer applies.
				delete_option( 'oasso_media_module_off_warning' );
			}

			// Create the protected directory when media_restriction is enabled.
			if ( $media_now_enabled ) {
				Media_Restriction::create_protected_directory();
			}

			// Flush rewrite rules to register/deregister module rewrite rules.
			flush_rewrite_rules();
		}

		$redirect_args = array(
			'page'    => self::MENU_SLUG,
			'updated' => '1',
		);

		if ( 'sp' === $form ) {
			$redirect_args['tab'] = 'service-provider';
		}

		wp_safe_redirect( add_query_arg( $redirect_args, admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Handle attribute mapping save.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	private function handle_save_attr_map(): void {
		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-save-attr-map' ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		$idp_slug = isset( $_POST['idp_slug'] ) ? sanitize_key( $_POST['idp_slug'] ) : '';

		if ( empty( $idp_slug ) ) {
			$this->redirect_with_error( 'idp', __( 'No IdP selected.', 'open-access-sso' ) );
			return;
		}

		$rules_raw = isset( $_POST['oasso_rules'] ) && is_array( $_POST['oasso_rules'] ) ? wp_unslash( $_POST['oasso_rules'] ) : array(); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Sanitized per-field below.

		$rules = array();
		foreach ( $rules_raw as $rule_data ) {
			$saml_attr = isset( $rule_data['saml_attr'] ) ? sanitize_text_field( wp_unslash( $rule_data['saml_attr'] ) ) : '';
			$wp_field  = isset( $rule_data['wp_field'] ) ? sanitize_key( $rule_data['wp_field'] ) : '';

			if ( empty( $saml_attr ) || empty( $wp_field ) ) {
				continue;
			}

			if ( 'custom_meta' === $wp_field && ! empty( $rule_data['meta_key'] ) ) {
				$wp_field = 'meta:' . sanitize_key( wp_unslash( $rule_data['meta_key'] ) );
			}

			// Refuse to persist a mapping onto a WordPress privilege/session
			// meta key (wp_capabilities, wp_user_level, session_tokens, …); a
			// compromised IdP could otherwise overwrite roles/sessions on login
			// (defense-in-depth; the write site enforces the same denylist).
			if ( 0 === strpos( $wp_field, 'meta:' ) && oasso_is_protected_meta_key( substr( $wp_field, 5 ) ) ) {
				continue;
			}

			$rules[] = array(
				'saml_attr' => $saml_attr,
				'wp_field'  => $wp_field,
			);
		}

		update_option( 'oasso_attr_map_' . $idp_slug, $rules );

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'    => self::MENU_SLUG,
					'tab'     => 'idp',
					'action'  => 'edit',
					'idp'     => $idp_slug,
					'updated' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Handle role mapping rules save.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	private function handle_save_role_rules(): void {
		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-save-role-rules' ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		$idp_slug = isset( $_POST['idp_slug'] ) ? sanitize_key( $_POST['idp_slug'] ) : '';

		if ( empty( $idp_slug ) ) {
			$this->redirect_with_error( 'role-map', __( 'No IdP selected.', 'open-access-sso' ) );
			return;
		}

		// Save settings.
		$default_role = isset( $_POST['oasso_default_role'] ) ? sanitize_key( $_POST['oasso_default_role'] ) : '';
		update_option( 'oasso_role_default_' . $idp_slug, $default_role );
		update_option( 'oasso_role_deny_unmapped_' . $idp_slug, isset( $_POST['oasso_deny_unmapped'] ) );
		update_option( 'oasso_role_preserve_' . $idp_slug, isset( $_POST['oasso_preserve_roles'] ) );

		// Save rules — form uses oasso_rules[N][field] naming.
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Individual values sanitized in the loop below.
		$raw_rules = isset( $_POST['oasso_rules'] ) && is_array( $_POST['oasso_rules'] ) ? wp_unslash( $_POST['oasso_rules'] ) : array();

		$rules = array();
		foreach ( $raw_rules as $rule ) {
			if ( ! is_array( $rule ) ) {
				continue;
			}

			$saml_attr = isset( $rule['saml_attr'] ) ? sanitize_text_field( $rule['saml_attr'] ) : '';
			if ( empty( $saml_attr ) ) {
				continue;
			}

			$match_type  = isset( $rule['match_type'] ) ? sanitize_key( $rule['match_type'] ) : 'exact';
			$match_value = isset( $rule['match_value'] ) ? sanitize_text_field( $rule['match_value'] ) : '';

			// Validate regex patterns so invalid patterns don't silently fail at login time.
			if ( 'regex' === $match_type && ! empty( $match_value ) && false === @preg_match( $match_value, '' ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				continue; // Skip rules with invalid regex — admin will see the rule disappear.
			}

			$rules[] = array(
				'saml_attr'   => $saml_attr,
				'match_type'  => $match_type,
				'match_value' => $match_value,
				'wp_role'     => isset( $rule['wp_role'] ) ? sanitize_key( $rule['wp_role'] ) : '',
				'priority'    => isset( $rule['priority'] ) ? absint( $rule['priority'] ) : 10,
			);
		}

		// Sort by priority.
		usort(
			$rules,
			function ( $a, $b ) {
				return $a['priority'] - $b['priority'];
			}
		);

		update_option( 'oasso_role_rules_' . $idp_slug, $rules );

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'    => self::MENU_SLUG,
					'tab'     => 'role-map',
					'idp'     => $idp_slug,
					'updated' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Handle access control settings save.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	private function handle_save_access_settings(): void {
		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-save-access-settings' ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		$restrict_action  = isset( $_POST['restrict_action'] ) ? sanitize_key( $_POST['restrict_action'] ) : 'message';
		$restrict_url     = isset( $_POST['restrict_url'] ) ? esc_url_raw( wp_unslash( $_POST['restrict_url'] ) ) : '';
		$restrict_message = isset( $_POST['restrict_message'] ) ? wp_kses_post( wp_unslash( $_POST['restrict_message'] ) ) : '';

		// Only allow known values.
		if ( ! in_array( $restrict_action, array( 'redirect', 'message' ), true ) ) {
			$restrict_action = 'message';
		}

		oasso_update_setting( 'require_login_all_pages', isset( $_POST['require_login_all_pages'] ) );

		// Site-wide REST gate (3.2.0): the checkbox, and the routes that stay
		// open. The allow-list arrives as one entry per line; the sanitiser
		// drops anything that is not a plain route prefix.
		oasso_update_setting( 'require_login_rest', isset( $_POST['require_login_rest'] ) );
		$rest_allowlist = isset( $_POST['rest_allowlist'] ) ? sanitize_textarea_field( wp_unslash( $_POST['rest_allowlist'] ) ) : '';
		oasso_update_setting( 'rest_allowlist', Page_Restrictor::sanitize_rest_allowlist( $rest_allowlist ) );

		oasso_update_setting( 'restrict_action', $restrict_action );
		oasso_update_setting( 'restrict_url', $restrict_url );
		oasso_update_setting( 'restrict_message', $restrict_message );

		// Domain restriction settings.
		$domain_restriction_mode = isset( $_POST['domain_restriction_mode'] ) ? sanitize_key( $_POST['domain_restriction_mode'] ) : 'none';
		$allowed_domains         = isset( $_POST['allowed_domains'] ) ? sanitize_text_field( wp_unslash( $_POST['allowed_domains'] ) ) : '';

		if ( 'none' === $domain_restriction_mode ) {
			oasso_update_setting( 'allowed_domains', '' );
			oasso_update_setting( 'domain_restriction_mode', 'none' );
		} else {
			oasso_update_setting( 'domain_restriction_mode', $domain_restriction_mode );
			oasso_update_setting( 'allowed_domains', $allowed_domains );
		}

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'    => self::MENU_SLUG,
					'tab'     => 'access',
					'updated' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Handle WooCommerce mapping save.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	private function handle_save_woo_map(): void {
		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-save-woo-map' ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		$idp_slug = isset( $_POST['idp_slug'] ) ? sanitize_key( $_POST['idp_slug'] ) : '';

		if ( empty( $idp_slug ) ) {
			$this->redirect_with_error( 'woocommerce', __( 'No IdP selected.', 'open-access-sso' ) );
			return;
		}

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Array unslashed; individual values sanitized below.
		$raw_mappings = isset( $_POST['oasso_woo_map'] ) && is_array( $_POST['oasso_woo_map'] ) ? wp_unslash( $_POST['oasso_woo_map'] ) : array();

		$allowed_fields = \OpenAccessSSO\Woo_Bridge::WOO_FIELDS;
		$mappings       = array();

		foreach ( $raw_mappings as $entry ) {
			$saml_attr      = isset( $entry['saml_attr'] ) ? sanitize_text_field( $entry['saml_attr'] ) : '';
			$billing_field  = isset( $entry['billing_field'] ) ? sanitize_key( $entry['billing_field'] ) : '';
			$shipping_field = isset( $entry['shipping_field'] ) ? sanitize_key( $entry['shipping_field'] ) : '';

			if ( empty( $saml_attr ) ) {
				continue;
			}

			// At least one field must be selected.
			if ( empty( $billing_field ) && empty( $shipping_field ) ) {
				continue;
			}

			// Validate against allowed fields.
			if ( ! empty( $billing_field ) && ! in_array( $billing_field, $allowed_fields, true ) ) {
				$billing_field = '';
			}
			if ( ! empty( $shipping_field ) && ! in_array( $shipping_field, $allowed_fields, true ) ) {
				$shipping_field = '';
			}

			$mappings[] = array(
				'saml_attr'      => $saml_attr,
				'billing_field'  => $billing_field,
				'shipping_field' => $shipping_field,
			);
		}

		update_option( 'oasso_woo_map_' . $idp_slug, $mappings );

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'    => self::MENU_SLUG,
					'tab'     => 'woocommerce',
					'idp'     => $idp_slug,
					'updated' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Handle clearing the debug log.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	private function handle_clear_debug_log(): void {
		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-clear-debug-log' ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		Debug_Logger::clear_log();

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'    => self::MENU_SLUG,
					'tab'     => 'debug',
					'updated' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Validate that a certificate and private key form a matching pair.
	 *
	 * @since 1.0.0
	 *
	 * @param string $certificate PEM-encoded X.509 certificate.
	 * @param string $private_key PEM-encoded private key.
	 *
	 * @return string|null Error message if validation fails, null if the pair matches.
	 */
	private function validate_cert_key_pair( string $certificate, string $private_key ): ?string {
		$cert_resource = openssl_x509_read( $certificate );
		if ( false === $cert_resource ) {
			return __( 'The certificate is not valid PEM-encoded X.509.', 'open-access-sso' );
		}

		$key_resource = openssl_pkey_get_private( $private_key );
		if ( false === $key_resource ) {
			return __( 'The private key is not valid PEM format.', 'open-access-sso' );
		}

		if ( ! openssl_x509_check_private_key( $cert_resource, $key_resource ) ) {
			return __( 'The certificate and private key do not match.', 'open-access-sso' );
		}

		return null;
	}

	/**
	 * Dismiss a stored test result for a specific IdP.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	private function handle_dismiss_test_result(): void {
		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-dismiss-test-result' ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		$idp_slug = isset( $_POST['idp_slug'] ) ? sanitize_key( $_POST['idp_slug'] ) : '';
		$user_id  = get_current_user_id();

		if ( ! empty( $idp_slug ) ) {
			$stored_results = get_user_meta( $user_id, 'oasso_test_results', true );
			if ( is_array( $stored_results ) && isset( $stored_results[ $idp_slug ] ) ) {
				unset( $stored_results[ $idp_slug ] );
				update_user_meta( $user_id, 'oasso_test_results', $stored_results );
			}
		}

		wp_safe_redirect(
			add_query_arg(
				array(
					'page' => self::MENU_SLUG,
					'tab'  => 'idp',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/*
	|----------------------------------------------------------------------
	| Import / Export Handlers
	|----------------------------------------------------------------------
	*/

	/**
	 * Export plugin configuration as a JSON file download.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	private function handle_export_config(): void {
		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-export-config' ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		$include_secrets = isset( $_POST['include_secrets'] );
		$payload         = $this->build_export_payload( $include_secrets );
		$json            = wp_json_encode( $payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES );

		if ( false === $json ) {
			$this->redirect_with_error( 'import-export', __( 'Failed to generate configuration export.', 'open-access-sso' ) );
			return;
		}

		nocache_headers();
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename=open-access-sso-config-' . gmdate( 'Ymd-His' ) . '.json' );
		echo $json; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON download response.
		exit;
	}

	/**
	 * Import plugin configuration from a JSON file.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	private function handle_import_config(): void {
		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-import-config' ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		if ( empty( $_POST['replace_existing_config'] ) ) {
			$this->redirect_with_error( 'import-export', __( 'Please confirm that the current plugin configuration should be replaced.', 'open-access-sso' ) );
			return;
		}

		if ( empty( $_FILES['config_file']['tmp_name'] ) ) {
			$this->redirect_with_error( 'import-export', __( 'Please choose a configuration JSON file to import.', 'open-access-sso' ) );
			return;
		}

		// $_FILES['tmp_name'] is PHP-SAPI-controlled (the upload temp path), not user input.
		// Do NOT pass it through wp_unslash — that strips backslashes and corrupts Windows
		// paths like C:\xampp\tmp\phpXXX.tmp, causing file_get_contents to fail with no
		// useful error. sanitize_text_field would preserve backslashes but adds no real
		// security here, since the value is server-set and nonce + capability were already
		// verified above. phpcs:ignore is the honest annotation for the path read.
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.InputNotValidated, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- $_FILES['tmp_name'] is server-controlled; nonce + capability verified above. WP_Filesystem would require FS_METHOD setup the host may not provide.
		$json = file_get_contents( $_FILES['config_file']['tmp_name'] );
		if ( false === $json || '' === trim( $json ) ) {
			$this->redirect_with_error( 'import-export', __( 'The selected configuration file is empty or unreadable.', 'open-access-sso' ) );
			return;
		}

		$data = json_decode( $json, true );
		if ( ! is_array( $data ) ) {
			$this->redirect_with_error( 'import-export', __( 'The configuration file does not contain valid JSON.', 'open-access-sso' ) );
			return;
		}

		if ( empty( $data['plugin'] ) || 'open-access-sso' !== $data['plugin'] ) {
			$this->redirect_with_error( 'import-export', __( 'This configuration file was not exported by Open Access SSO.', 'open-access-sso' ) );
			return;
		}

		if ( empty( $data['schema_version'] ) || 1 !== (int) $data['schema_version'] ) {
			$this->redirect_with_error( 'import-export', __( 'Unsupported configuration schema version.', 'open-access-sso' ) );
			return;
		}

		if ( ! isset( $data['settings'], $data['idps'] ) || ! is_array( $data['settings'] ) || ! is_array( $data['idps'] ) ) {
			$this->redirect_with_error( 'import-export', __( 'The configuration file is missing required Open Access SSO data sections.', 'open-access-sso' ) );
			return;
		}

		$refused = $this->apply_import_payload( $data );

		$redirect_args = array(
			'page'     => self::MENU_SLUG,
			'tab'      => 'import-export',
			'imported' => '1',
		);

		if ( ! empty( $refused ) ) {
			// Non-blocking: the rest of the import applied. Same channel
			// handle_save_idp() uses for its UserInfo-endpoint notice.
			$redirect_args['warning'] = sprintf(
				/* translators: %s: comma-separated IdP slugs */
				__( 'Import applied, except that the protocol of an existing Identity Provider cannot be changed by import. The connection settings for %s were left unchanged, while its attribute mappings, role rules and redirect rules were replaced from the file. Delete that provider first if you meant to replace it with the other protocol.', 'open-access-sso' ),
				implode( ', ', array_map( 'sanitize_key', $refused ) )
			);
		}

		wp_safe_redirect( add_query_arg( $redirect_args, admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Build a structured configuration export payload.
	 *
	 * @since 1.0.0
	 *
	 * @param bool $include_secrets Whether secret values should be included.
	 *
	 * @return array<string, mixed>
	 */
	private function build_export_payload( bool $include_secrets ): array {
		$idp_list  = oasso_get_idp_list();
		$settings  = get_option( 'oasso_settings', array() );
		$payload   = array(
			'plugin'            => 'open-access-sso',
			'schema_version'    => 1,
			'plugin_version'    => OASSO_VERSION,
			'exported_at'       => gmdate( 'c' ),
			'site_url'          => site_url( '/' ),
			'include_secrets'   => $include_secrets,
			'settings'          => $this->filter_settings_for_export( is_array( $settings ) ? $settings : array(), $include_secrets ),
			'idp_list'          => $idp_list,
			'idps'              => array(),
			'attr_maps'         => array(),
			'role_rules'        => array(),
			'role_defaults'     => array(),
			'role_flags'        => array(),
			'woo_maps'          => array(),
			'redirect_rules'    => array(),
			'redirect_defaults' => array(),
		);

		foreach ( $idp_list as $slug ) {
			$idp_export = $this->idp_config->get( $slug );
			$idp_export = is_array( $idp_export ) ? $idp_export : array();

			// The export used to read this option raw. That was safe while IdP
			// configs held only public certificates and URLs — it stopped
			// being safe the moment client_secret existed, because
			// filter_settings_for_export() strips GLOBAL settings only, so the
			// secret would have left in plaintext no matter what the
			// include-secrets checkbox said. Reading through the accessor
			// decrypts it; strip it back out here unless secrets were asked for.
			if ( ! $include_secrets && isset( $idp_export['oidc'] ) && is_array( $idp_export['oidc'] ) ) {
				foreach ( IdP_Config::SECRET_OIDC_KEYS as $secret_key ) {
					$idp_export['oidc'][ $secret_key ] = '';
				}
			}

			$payload['idps'][ $slug ]              = $idp_export;
			$payload['attr_maps'][ $slug ]         = get_option( 'oasso_attr_map_' . $slug, array() );
			$payload['role_rules'][ $slug ]        = get_option( 'oasso_role_rules_' . $slug, array() );
			$payload['role_defaults'][ $slug ]     = get_option( 'oasso_role_default_' . $slug, '' );
			$payload['role_flags'][ $slug ]        = array(
				'deny_unmapped'  => (bool) get_option( 'oasso_role_deny_unmapped_' . $slug, false ),
				'preserve_roles' => (bool) get_option( 'oasso_role_preserve_' . $slug, false ),
			);
			$payload['woo_maps'][ $slug ]          = get_option( 'oasso_woo_map_' . $slug, array() );
			$payload['redirect_rules'][ $slug ]    = get_option( 'oasso_redirect_rules_' . $slug, array() );
			$payload['redirect_defaults'][ $slug ] = get_option( 'oasso_redirect_default_' . $slug, '' );
		}

		return $payload;
	}

	/**
	 * Apply a validated import payload to plugin configuration storage.
	 *
	 * @since 1.0.0
	 *
	 * @param array<string, mixed> $payload Parsed import payload.
	 *
	 * @return string[] Slugs whose protocol change was refused (their prior
	 *                  provider config was left in place). Empty when none.
	 */
	private function apply_import_payload( array $payload ): array {
		$current_secret_settings = $this->get_current_secret_settings();
		$settings                = isset( $payload['settings'] ) && is_array( $payload['settings'] ) ? $payload['settings'] : array();

		foreach ( $this->get_secret_setting_keys() as $key ) {
			if ( ! array_key_exists( $key, $settings ) && array_key_exists( $key, $current_secret_settings ) ) {
				$settings[ $key ] = $current_secret_settings[ $key ];
			}
		}

		$settings = $this->sanitize_imported_settings( $settings );

		// Back-compat: a config exported before the privileged-role guard
		// existed has no `allow_privileged_roles` flag. If such an import
		// carries a role rule that maps to an administrator-level role,
		// preserve the operator's working setup by enabling the opt-in —
		// otherwise their admin mapping would silently stop granting admin
		// after import. An explicit flag in the payload is always respected.
		if ( ! array_key_exists( 'allow_privileged_roles', $settings )
			&& $this->import_has_privileged_role_rule( $payload ) ) {
			$settings['allow_privileged_roles'] = true;
		}

		// Computed BEFORE clearing anything: clear_existing_configuration()
		// must not delete the oasso_idp_{slug} option for a slug this import
		// is about to re-save, or IdP_Config::save()'s protocol lock (see
		// that method) never sees the prior config and its effect is lost on
		// every import — silently allowing an import to flip an existing
		// IdP's protocol, which the lock exists specifically to prevent.
		$idps     = isset( $payload['idps'] ) && is_array( $payload['idps'] ) ? $payload['idps'] : array();
		$idp_list = isset( $payload['idp_list'] ) && is_array( $payload['idp_list'] ) ? array_map( 'sanitize_key', $payload['idp_list'] ) : array_keys( $idps );
		$idp_list = array_values( array_unique( array_filter( $idp_list ) ) );

		$this->clear_existing_configuration( $idp_list );

		update_option( 'oasso_settings', $settings );

		$attr_maps         = isset( $payload['attr_maps'] ) && is_array( $payload['attr_maps'] ) ? $payload['attr_maps'] : array();
		$role_rules        = isset( $payload['role_rules'] ) && is_array( $payload['role_rules'] ) ? $payload['role_rules'] : array();
		$role_defaults     = isset( $payload['role_defaults'] ) && is_array( $payload['role_defaults'] ) ? $payload['role_defaults'] : array();
		$role_flags        = isset( $payload['role_flags'] ) && is_array( $payload['role_flags'] ) ? $payload['role_flags'] : array();
		$woo_maps          = isset( $payload['woo_maps'] ) && is_array( $payload['woo_maps'] ) ? $payload['woo_maps'] : array();
		$redirect_rules    = isset( $payload['redirect_rules'] ) && is_array( $payload['redirect_rules'] ) ? $payload['redirect_rules'] : array();
		$redirect_defaults = isset( $payload['redirect_defaults'] ) && is_array( $payload['redirect_defaults'] ) ? $payload['redirect_defaults'] : array();

		$applied_slugs = array();
		$refused_slugs = array();

		foreach ( $idp_list as $slug ) {
			if ( empty( $idps[ $slug ] ) || ! is_array( $idps[ $slug ] ) ) {
				// A slug with no provider config is not an IdP. Its option was
				// retained above only so the protocol lock could see a prior
				// config; with nothing to save, dropping it keeps the slug from
				// surviving half-configured (config kept, mappings wiped).
				delete_option( 'oasso_idp_' . $slug );
				continue;
			}

			$prior         = $this->idp_config->get( $slug );
			$wants         = isset( $idps[ $slug ]['protocol'] ) ? (string) $idps[ $slug ]['protocol'] : '';
			$flip_refused  = is_array( $prior ) && '' !== $wants && $wants !== (string) ( $prior['protocol'] ?? 'saml' );

			if ( $flip_refused ) {
				// IdP_Config::save() would lock the protocol and merge the rest,
				// leaving a provider config that is neither the old one nor the
				// imported one, then report success. Refuse the provider block
				// outright and say so; the protocol-agnostic siblings below are
				// still applied from the payload.
				$refused_slugs[] = $slug;
			} else {
				$this->idp_config->save( $slug, $idps[ $slug ], true );
			}

			update_option( 'oasso_attr_map_' . $slug, $this->sanitize_imported_attr_map( isset( $attr_maps[ $slug ] ) && is_array( $attr_maps[ $slug ] ) ? $attr_maps[ $slug ] : array() ) );
			update_option( 'oasso_role_rules_' . $slug, $this->sanitize_imported_role_rules( isset( $role_rules[ $slug ] ) && is_array( $role_rules[ $slug ] ) ? $role_rules[ $slug ] : array() ) );
			update_option( 'oasso_role_default_' . $slug, isset( $role_defaults[ $slug ] ) ? sanitize_key( $role_defaults[ $slug ] ) : '' );
			update_option( 'oasso_role_deny_unmapped_' . $slug, ! empty( $role_flags[ $slug ]['deny_unmapped'] ) );
			update_option( 'oasso_role_preserve_' . $slug, ! empty( $role_flags[ $slug ]['preserve_roles'] ) );
			update_option( 'oasso_woo_map_' . $slug, $this->sanitize_imported_woo_map( isset( $woo_maps[ $slug ] ) && is_array( $woo_maps[ $slug ] ) ? $woo_maps[ $slug ] : array() ) );

			// Redirect rules — sanitize via the same helper the save handler uses.
			Redirect_Rules::save_rules(
				$slug,
				Redirect_Rules::sanitize_rules( isset( $redirect_rules[ $slug ] ) && is_array( $redirect_rules[ $slug ] ) ? $redirect_rules[ $slug ] : array() )
			);
			Redirect_Rules::save_default_url(
				$slug,
				isset( $redirect_defaults[ $slug ] ) ? esc_url_raw( (string) $redirect_defaults[ $slug ] ) : ''
			);

			$applied_slugs[] = $slug;
		}

		// Only slugs that actually have a provider config are IdPs.
		oasso_update_option( 'idp_list', $applied_slugs );

		return $refused_slugs;
	}

	/**
	 * Determine whether an import payload contains a role rule that maps to an
	 * administrator-level role.
	 *
	 * Used to decide whether a legacy import (one without the
	 * `allow_privileged_roles` flag) should enable the opt-in so a working
	 * admin mapping is not silently disabled. {@see apply_import_payload()}.
	 *
	 * @since 2.1.2
	 *
	 * @param array $payload The decoded import payload.
	 *
	 * @return bool
	 */
	private function import_has_privileged_role_rule( array $payload ): bool {
		if ( empty( $payload['role_rules'] ) || ! is_array( $payload['role_rules'] ) ) {
			return false;
		}

		$role_mapper = new Role_Mapper();

		foreach ( $payload['role_rules'] as $rules ) {
			if ( ! is_array( $rules ) ) {
				continue;
			}
			foreach ( $rules as $rule ) {
				$wp_role = isset( $rule['wp_role'] ) ? (string) $rule['wp_role'] : '';
				if ( '' !== $wp_role && $role_mapper->is_privileged_role( $wp_role ) ) {
					return true;
				}
			}
		}

		return false;
	}

	/**
	 * Clear stored plugin configuration before import.
	 *
	 * @since 1.0.0
	 * @since 3.0.0 Added `$retained_slugs` — a slug the import is about to
	 *              re-save keeps its `oasso_idp_{slug}` option in place so
	 *              IdP_Config::save()'s protocol-immutability lock can see
	 *              the prior config when it runs (see that method and
	 *              apply_import_payload()). Every other per-slug option is
	 *              still cleared unconditionally: the import loop overwrites
	 *              them outright, so pre-clearing them changes nothing for a
	 *              retained slug and correctly purges a dropped one.
	 *
	 * @param string[] $retained_slugs Slugs the import will re-save; their
	 *                                 IdP config option is preserved rather
	 *                                 than deleted.
	 *
	 * @return void
	 */
	private function clear_existing_configuration( array $retained_slugs = array() ): void {
		$idp_list = oasso_get_idp_list();

		foreach ( $idp_list as $slug ) {
			if ( ! in_array( $slug, $retained_slugs, true ) ) {
				delete_option( 'oasso_idp_' . $slug );
			}
			delete_option( 'oasso_attr_map_' . $slug );
			delete_option( 'oasso_role_rules_' . $slug );
			delete_option( 'oasso_role_default_' . $slug );
			delete_option( 'oasso_role_deny_unmapped_' . $slug );
			delete_option( 'oasso_role_preserve_' . $slug );
			delete_option( 'oasso_woo_map_' . $slug );
			delete_option( 'oasso_redirect_rules_' . $slug );
			delete_option( 'oasso_redirect_default_' . $slug );
		}

		delete_option( 'oasso_idp_list' );
		delete_option( 'oasso_settings' );

		// Imported config gets a clean alert slate: stale pin/rotation alerts
		// would point at pending-certificate queues that no longer exist once
		// the IdP configs above are wiped.
		delete_option( Cert_Checker::PIN_ALERTS_OPTION );
	}

	/**
	 * Filter global settings for export, optionally omitting secrets.
	 *
	 * @since 1.0.0
	 *
	 * @param array<string, mixed> $settings        Global settings array.
	 * @param bool                 $include_secrets Whether secret values should be kept.
	 *
	 * @return array<string, mixed>
	 */
	private function filter_settings_for_export( array $settings, bool $include_secrets ): array {
		if ( $include_secrets ) {
			return $settings;
		}

		foreach ( $this->get_secret_setting_keys() as $key ) {
			unset( $settings[ $key ] );
		}

		return $settings;
	}

	/**
	 * Return the global settings keys considered secret.
	 *
	 * @since 1.0.0
	 *
	 * @return string[]
	 */
	private function get_secret_setting_keys(): array {
		return array(
			'bypass_secret_key',
			'sp_private_key',
			'sp_encryption_private_key',
		);
	}

	/**
	 * Capture currently configured secret settings.
	 *
	 * @since 1.0.0
	 *
	 * @return array<string, mixed>
	 */
	private function get_current_secret_settings(): array {
		$settings = get_option( 'oasso_settings', array() );
		$current  = array();

		if ( ! is_array( $settings ) ) {
			return $current;
		}

		foreach ( $this->get_secret_setting_keys() as $key ) {
			if ( array_key_exists( $key, $settings ) ) {
				$current[ $key ] = $settings[ $key ];
			}
		}

		return $current;
	}

	/**
	 * Sanitize imported global settings using the same rules as the admin forms.
	 *
	 * @since 1.0.0
	 *
	 * @param array<string, mixed> $settings Imported settings payload.
	 *
	 * @return array<string, mixed>
	 */
	private function sanitize_imported_settings( array $settings ): array {
		$sanitized = array();
		$bool_keys = array(
			'force_sso',
			'auto_create_users',
			'link_existing_by_email',
			'allow_email_overwrite',
			'allow_privileged_roles',
			'hide_admin_bar_subscribers',
			'sso_remember_me',
			'debug_mode',
			'sign_authn_requests',
			'sign_logout_requests',
			'want_assertions_signed',
			'require_encrypted_assertions',
			'require_audience',
			'require_assertion_expiry',
			'allow_sha1_fallback',
			'allow_legacy_decryption_algorithms',
			'media_protected_dir_require_sso',
			'media_relocate_files',
			'force_sso_allow_app_passwords',
			'force_sso_allow_xmlrpc',
			'require_signed_response_for_encrypted',
		);

		foreach ( $bool_keys as $key ) {
			if ( array_key_exists( $key, $settings ) ) {
				$sanitized[ $key ] = ! empty( $settings[ $key ] );
			}
		}

		if ( array_key_exists( 'clock_skew', $settings ) ) {
			$sanitized['clock_skew'] = min( absint( $settings['clock_skew'] ), OASSO_CLOCK_SKEW_MAX );
		}

		// A4 assertion timing bounds. absint() keeps a hand-edited negative out of
		// the validators, where it would silently disable the check.
		foreach ( array( 'assertion_max_age', 'assertion_max_lifetime' ) as $timing_key ) {
			if ( array_key_exists( $timing_key, $settings ) ) {
				$sanitized[ $timing_key ] = absint( $settings[ $timing_key ] );
			}
		}

		// A5 failure floor. Clamped, not merely absint()-ed: this value is slept out on
		// every failed ACS request, so an imported 3600000 would hold a PHP worker for an
		// hour per failure. The admin field advertises max 5000, but an HTML max attribute
		// is not enforcement, and settings import bypasses the form entirely. A site that
		// genuinely wants a longer floor can still return one from the
		// oasso_saml_failure_min_ms filter.
		if ( array_key_exists( 'saml_failure_min_ms', $settings ) ) {
			$sanitized['saml_failure_min_ms'] = min( 5000, absint( $settings['saml_failure_min_ms'] ) );
		}

		if ( array_key_exists( 'bypass_secret_key', $settings ) ) {
			// Idempotent by the storage tag. A 3.1.0+ export already carries a
			// one-way verifier and passes through verbatim — the hash is
			// self-contained, so it keeps working on the destination site. A
			// pre-3.1.0 export carries cleartext, which is hashed here so that
			// restoring an old backup cannot silently reintroduce the very
			// defect this release fixed.
			$imported_bypass = sanitize_text_field( (string) $settings['bypass_secret_key'] );

			$sanitized['bypass_secret_key'] = oasso_bypass_key_is_hashed( $imported_bypass )
				? $imported_bypass
				: oasso_hash_bypass_key( $imported_bypass );
		}

		if ( array_key_exists( 'enabled_modules', $settings ) && is_array( $settings['enabled_modules'] ) ) {
			$modules = array_values( array_unique( array_map( 'sanitize_key', $settings['enabled_modules'] ) ) );
			if ( ! in_array( 'core', $modules, true ) ) {
				array_unshift( $modules, 'core' );
			}
			$sanitized['enabled_modules'] = $modules;
		}

		if ( array_key_exists( 'sp_entity_id', $settings ) ) {
			$sanitized['sp_entity_id'] = esc_url_raw( (string) $settings['sp_entity_id'] );
		}

		$textarea_keys = array(
			'sp_certificate',
			'sp_private_key',
			'sp_encryption_certificate',
			'sp_encryption_private_key',
		);

		foreach ( $textarea_keys as $key ) {
			if ( array_key_exists( $key, $settings ) ) {
				$sanitized[ $key ] = sanitize_textarea_field( (string) $settings[ $key ] );
			}
		}

		if ( array_key_exists( 'restrict_action', $settings ) ) {
			$sanitized['restrict_action'] = sanitize_key( (string) $settings['restrict_action'] );
		}

		if ( array_key_exists( 'restrict_url', $settings ) ) {
			$sanitized['restrict_url'] = esc_url_raw( (string) $settings['restrict_url'] );
		}

		if ( array_key_exists( 'restrict_message', $settings ) ) {
			$sanitized['restrict_message'] = wp_kses_post( (string) $settings['restrict_message'] );
		}

		if ( array_key_exists( 'domain_restriction_mode', $settings ) ) {
			$sanitized['domain_restriction_mode'] = sanitize_key( (string) $settings['domain_restriction_mode'] );
		}

		if ( array_key_exists( 'allowed_domains', $settings ) ) {
			$sanitized['allowed_domains'] = sanitize_text_field( (string) $settings['allowed_domains'] );
		}

		if ( array_key_exists( 'bypass_urls', $settings ) && is_array( $settings['bypass_urls'] ) ) {
			$sanitized['bypass_urls'] = array_values(
				array_filter(
					array_map( 'esc_url_raw', $settings['bypass_urls'] )
				)
			);
		}

		// Audit Log retention. The save handler clamps `audit_max_rows` to a
		// minimum of 100 — match that here so an exported config with a
		// hand-edited too-low value can't import a self-DoSing setting.
		if ( array_key_exists( 'audit_retention_days', $settings ) ) {
			$sanitized['audit_retention_days'] = absint( $settings['audit_retention_days'] );
		}
		if ( array_key_exists( 'audit_max_rows', $settings ) ) {
			$sanitized['audit_max_rows'] = max( 100, absint( $settings['audit_max_rows'] ) );
		}

		// Page Restriction "require login on every page" toggle.
		if ( array_key_exists( 'require_login_all_pages', $settings ) ) {
			$sanitized['require_login_all_pages'] = ! empty( $settings['require_login_all_pages'] );
		}

		// Site-wide REST gate and its allow-list (3.2.0).
		if ( array_key_exists( 'require_login_rest', $settings ) ) {
			$sanitized['require_login_rest'] = ! empty( $settings['require_login_rest'] );
		}
		if ( array_key_exists( 'rest_allowlist', $settings ) ) {
			$sanitized['rest_allowlist'] = Page_Restrictor::sanitize_rest_allowlist( $settings['rest_allowlist'] );
		}

		// Media Restriction allowed-roles list (array of WP role slugs).
		if ( array_key_exists( 'media_protected_dir_roles', $settings ) && is_array( $settings['media_protected_dir_roles'] ) ) {
			$sanitized['media_protected_dir_roles'] = array_values(
				array_unique(
					array_filter(
						array_map( 'sanitize_key', $settings['media_protected_dir_roles'] )
					)
				)
			);
		}

		return $sanitized;
	}

	/**
	 * Sanitize imported attribute mappings.
	 *
	 * @since 1.0.0
	 *
	 * @param array<int, array<string, mixed>> $rules Imported mapping rules.
	 *
	 * @return array<int, array<string, string>>
	 */
	private function sanitize_imported_attr_map( array $rules ): array {
		$sanitized = array();

		foreach ( $rules as $rule ) {
			if ( ! is_array( $rule ) ) {
				continue;
			}

			$saml_attr = isset( $rule['saml_attr'] ) ? sanitize_text_field( (string) $rule['saml_attr'] ) : '';
			$wp_field  = isset( $rule['wp_field'] ) ? (string) $rule['wp_field'] : '';

			if ( empty( $saml_attr ) || empty( $wp_field ) ) {
				continue;
			}

			if ( 0 === strpos( $wp_field, 'meta:' ) ) {
				$wp_field = 'meta:' . sanitize_key( substr( $wp_field, 5 ) );
			} else {
				$wp_field = sanitize_key( $wp_field );
			}

			if ( empty( $wp_field ) ) {
				continue;
			}

			// Same refusal as handle_save_attr_map(): the write site would
			// refuse this at login anyway, but a rule the UI shows as active
			// and that never fires is a support call waiting to happen.
			if ( 0 === strpos( $wp_field, 'meta:' ) && oasso_is_protected_meta_key( substr( $wp_field, 5 ) ) ) {
				continue;
			}

			$sanitized[] = array(
				'saml_attr' => $saml_attr,
				'wp_field'  => $wp_field,
			);
		}

		return $sanitized;
	}

	/**
	 * Sanitize imported role mapping rules.
	 *
	 * @since 1.0.0
	 *
	 * @param array<int, array<string, mixed>> $rules Imported role rules.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	private function sanitize_imported_role_rules( array $rules ): array {
		$sanitized = array();

		foreach ( $rules as $rule ) {
			if ( ! is_array( $rule ) ) {
				continue;
			}

			$saml_attr = isset( $rule['saml_attr'] ) ? sanitize_text_field( (string) $rule['saml_attr'] ) : '';

			if ( empty( $saml_attr ) ) {
				continue;
			}

			$sanitized[] = array(
				'saml_attr'   => $saml_attr,
				'match_type'  => isset( $rule['match_type'] ) ? sanitize_key( (string) $rule['match_type'] ) : 'exact',
				'match_value' => isset( $rule['match_value'] ) ? sanitize_text_field( (string) $rule['match_value'] ) : '',
				'wp_role'     => isset( $rule['wp_role'] ) ? sanitize_key( (string) $rule['wp_role'] ) : '',
				'priority'    => isset( $rule['priority'] ) ? absint( $rule['priority'] ) : 10,
			);
		}

		usort(
			$sanitized,
			function ( $a, $b ) {
				return $a['priority'] - $b['priority'];
			}
		);

		return $sanitized;
	}

	/**
	 * Sanitize imported WooCommerce mapping rules.
	 *
	 * @since 1.0.0
	 *
	 * @param array<int, array<string, mixed>> $mappings Imported Woo mappings.
	 *
	 * @return array<int, array<string, string>>
	 */
	private function sanitize_imported_woo_map( array $mappings ): array {
		$sanitized      = array();
		$allowed_fields = \OpenAccessSSO\Woo_Bridge::WOO_FIELDS;

		foreach ( $mappings as $mapping ) {
			if ( ! is_array( $mapping ) ) {
				continue;
			}

			$saml_attr = isset( $mapping['saml_attr'] ) ? sanitize_text_field( (string) $mapping['saml_attr'] ) : '';

			if ( empty( $saml_attr ) ) {
				continue;
			}

			// New format: billing_field and shipping_field.
			if ( isset( $mapping['billing_field'] ) || isset( $mapping['shipping_field'] ) ) {
				$billing_field  = isset( $mapping['billing_field'] ) ? sanitize_key( (string) $mapping['billing_field'] ) : '';
				$shipping_field = isset( $mapping['shipping_field'] ) ? sanitize_key( (string) $mapping['shipping_field'] ) : '';

				if ( ! empty( $billing_field ) && ! in_array( $billing_field, $allowed_fields, true ) ) {
					$billing_field = '';
				}
				if ( ! empty( $shipping_field ) && ! in_array( $shipping_field, $allowed_fields, true ) ) {
					$shipping_field = '';
				}

				if ( empty( $billing_field ) && empty( $shipping_field ) ) {
					continue;
				}

				$sanitized[] = array(
					'saml_attr'      => $saml_attr,
					'billing_field'  => $billing_field,
					'shipping_field' => $shipping_field,
				);
				continue;
			}

			// Old format: single woo_field key.
			$woo_field = isset( $mapping['woo_field'] ) ? sanitize_key( (string) $mapping['woo_field'] ) : '';

			if ( empty( $woo_field ) || ! in_array( $woo_field, $allowed_fields, true ) ) {
				continue;
			}

			$sanitized[] = array(
				'saml_attr' => $saml_attr,
				'woo_field' => $woo_field,
			);
		}

		return $sanitized;
	}

	/**
	 * Handle audit log settings save.
	 *
	 * @since 1.1.0
	 *
	 * @return void
	 */
	private function handle_save_audit_settings(): void {
		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-save-audit-settings' ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		$retention_days = isset( $_POST['audit_retention_days'] ) ? absint( $_POST['audit_retention_days'] ) : 90;
		$max_rows       = isset( $_POST['audit_max_rows'] ) ? absint( $_POST['audit_max_rows'] ) : 10000;

		oasso_update_setting( 'audit_retention_days', $retention_days );
		oasso_update_setting( 'audit_max_rows', max( 100, $max_rows ) );

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'    => self::MENU_SLUG,
					'tab'     => 'audit-log',
					'updated' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Handle manual audit log prune.
	 *
	 * @since 1.1.0
	 *
	 * @return void
	 */
	private function handle_prune_audit_log(): void {
		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-prune-audit-log' ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		$deleted = Audit_Log::prune();

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'    => self::MENU_SLUG,
					'tab'     => 'audit-log',
					'updated' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Handle audit log CSV export.
	 *
	 * @since 1.1.0
	 *
	 * @return void
	 */
	private function handle_export_audit_csv(): void {
		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-export-audit-csv' ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		$args = array();

		if ( ! empty( $_POST['filter_event_type'] ) ) {
			$args['event_type'] = sanitize_key( $_POST['filter_event_type'] );
		}
		if ( ! empty( $_POST['filter_idp'] ) ) {
			$args['idp_slug'] = sanitize_key( $_POST['filter_idp'] );
		}
		if ( ! empty( $_POST['filter_date_from'] ) ) {
			$args['date_from'] = sanitize_text_field( wp_unslash( $_POST['filter_date_from'] ) );
		}
		if ( ! empty( $_POST['filter_date_to'] ) ) {
			$args['date_to'] = sanitize_text_field( wp_unslash( $_POST['filter_date_to'] ) );
		}
		if ( ! empty( $_POST['filter_search'] ) ) {
			$args['search'] = sanitize_text_field( wp_unslash( $_POST['filter_search'] ) );
		}

		$csv = Audit_Log::export_csv( $args );

		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="oasso-audit-log-' . gmdate( 'Y-m-d' ) . '.csv"' );
		echo $csv; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- CSV data.
		exit;
	}

	/**
	 * Handle redirect rules save (from IdP edit page).
	 *
	 * @since 1.1.0
	 *
	 * @return void
	 */
	private function handle_save_redirect_rules(): void {
		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-save-redirect-rules' ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		$idp_slug = isset( $_POST['idp_slug'] ) ? sanitize_key( $_POST['idp_slug'] ) : '';

		if ( empty( $idp_slug ) ) {
			$this->redirect_with_error( 'idp', __( 'No IdP selected.', 'open-access-sso' ) );
			return;
		}

		$raw_rules = isset( $_POST['oasso_redirect_rules'] ) && is_array( $_POST['oasso_redirect_rules'] )
			? wp_unslash( $_POST['oasso_redirect_rules'] ) // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
			: array();

		$rules = Redirect_Rules::sanitize_rules( $raw_rules );
		Redirect_Rules::save_rules( $idp_slug, $rules );

		$default_url = isset( $_POST['oasso_redirect_default'] ) ? esc_url_raw( wp_unslash( $_POST['oasso_redirect_default'] ) ) : '';
		Redirect_Rules::save_default_url( $idp_slug, $default_url );

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'    => self::MENU_SLUG,
					'tab'     => 'idp',
					'action'  => 'edit',
					'idp'     => $idp_slug,
					'updated' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Handle media settings save form submission.
	 *
	 * Verifies nonce, saves the media_protected_dir_roles setting, creates
	 * the protected directory, and redirects back with a success indicator.
	 *
	 * @since 1.2.0
	 *
	 * @return void
	 */
	private function handle_save_media_settings(): void {
		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-save-media-settings' ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		$roles = isset( $_POST['media_protected_dir_roles'] ) && is_array( $_POST['media_protected_dir_roles'] )
			? array_map( 'sanitize_key', $_POST['media_protected_dir_roles'] )
			: array();

		oasso_update_setting( 'media_protected_dir_roles', $roles );
		oasso_update_setting( 'media_protected_dir_require_sso', ! empty( $_POST['media_protected_dir_require_sso'] ) );
		// A3 kill switch: physically relocate protected files out of the
		// public uploads path (default on — spec §7).
		oasso_update_setting( 'media_relocate_files', ! empty( $_POST['media_relocate_files'] ) );

		Media_Restriction::create_protected_directory();

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'    => self::MENU_SLUG,
					'tab'     => 'access',
					'updated' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Handle AJAX certificate check request.
	 *
	 * Checks the IdP metadata URL for certificate changes and applies the
	 * configured rotation strategy if a new certificate is found.
	 *
	 * @since 1.2.0
	 *
	 * @return void
	 */
	public function ajax_check_cert(): void {
		$slug = isset( $_POST['idp_slug'] ) ? sanitize_key( $_POST['idp_slug'] ) : '';

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Permission denied.', 'open-access-sso' ) ) );
		}

		if ( ! check_ajax_referer( 'oasso-check-cert-' . $slug, 'nonce', false ) ) {
			wp_send_json_error( array( 'message' => __( 'Security check failed.', 'open-access-sso' ) ) );
		}

		$result = Cert_Checker::check( $slug );

		if ( 'new_cert_found' === $result['status'] && ! empty( $result['new_certs'] ) ) {
			$strategy_result = Cert_Checker::apply_strategy( $slug, $result['new_certs'] );
			wp_send_json_success( array(
				'status'  => $result['status'],
				'message' => $result['message'] . ' ' . $strategy_result['message'],
			) );
		}

		$success = 'error' !== $result['status'];
		if ( $success ) {
			wp_send_json_success( array(
				'status'  => $result['status'],
				'message' => $result['message'],
			) );
		} else {
			wp_send_json_error( array(
				'status'  => $result['status'],
				'message' => $result['message'],
			) );
		}
	}

	/**
	 * Acquire the bulk-migration mutex, reclaiming a stale one if needed.
	 *
	 * add_option()'s UNIQUE key on option_name is the arbiter: only the
	 * request whose INSERT succeeds owns the lock. The stale-reclaim path
	 * must therefore WIN the delete+re-INSERT race, not assume it — two
	 * requests can observe the same stale timestamp and both delete, but
	 * only one add_option() succeeds; the loser is a lock contender like
	 * any other (same pattern as Media_Relocator::acquire_lock()).
	 *
	 * @since 2.4.0
	 * @return bool True when this request owns the lock; false when another
	 *              batch holds it (caller responds 409).
	 */
	private function acquire_media_bulk_lock(): bool {
		if ( add_option( 'oasso_media_bulk_lock', time(), '', 'no' ) ) {
			return true;
		}

		$stamp = (int) get_option( 'oasso_media_bulk_lock', 0 );
		if ( ( time() - $stamp ) <= 300 ) {
			return false; // Live lock — another batch is running.
		}

		// Stale lock (crashed holder): reclaim, but only the add_option()
		// winner proceeds.
		delete_option( 'oasso_media_bulk_lock' );
		return add_option( 'oasso_media_bulk_lock', time(), '', 'no' );
	}

	/**
	 * AJAX: relocate the next batch of pending protected media (A3 spec §7).
	 * Time-budgeted and bulk-locked; the client loops until remaining = 0.
	 *
	 * @since 2.4.0
	 * @return void
	 */
	public function ajax_media_relocate_batch(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Insufficient permissions.', 'open-access-sso' ) ), 403 );
		}
		check_ajax_referer( 'oasso-media-batch' );

		if ( ! oasso_is_module_enabled( 'media_restriction' ) ) {
			wp_send_json_error( array( 'message' => __( 'The Media Restriction module is disabled.', 'open-access-sso' ) ), 400 );
		}

		if ( ! $this->acquire_media_bulk_lock() ) {
			wp_send_json_error( array( 'message' => __( 'Another migration batch is already running.', 'open-access-sso' ) ), 409 );
		}

		$processed  = 0;
		$failed     = array();
		$failed_ids = array(); // IDs already tried (and failed) THIS request.
		$deadline   = microtime( true ) + 10; // Per-request time budget (spec §7).

		try {
			// Final-review finding A: query_pending_ids() has no OFFSET/cursor,
			// so a naive fixed "first 10" selection lets persistent per-file
			// failures occupy the head of the queue forever — once those 10
			// fail, processed stays 0 and the JS loop (which only continues
			// while `remaining > 0 && processed > 0`) stops, stranding every
			// pending file behind them. Widen the fetch by the number of
			// failures seen so far and skip IDs already failed this request,
			// so each pass reaches past a stuck run instead of retrying
			// (and re-failing) the same IDs until the time budget runs out.
			do {
				$failed_before = count( $failed_ids );
				$batch         = array_diff( Media_Relocator::query_pending_ids( 10 + $failed_before ), $failed_ids );
				foreach ( $batch as $id ) {
					if ( $processed >= 10 || microtime( true ) > $deadline ) {
						break 2;
					}
					$result = Media_Relocator::relocate( $id );
					if ( true === $result ) {
						$processed++;
					} else {
						$code         = is_wp_error( $result ) ? $result->get_error_code() : 'unknown';
						$failed[]     = array(
							'id'      => $id,
							'message' => $code,
						);
						$failed_ids[] = $id;
						// Minor #6: lock races and precondition no-ops (e.g. another
						// process mid-relocate, or the attachment already changed
						// state) are transient, not faults — they still surface in
						// the JSON `failed` array for the UI but are not audited.
						// Only genuine failures are. Event-driven (adjudicated
						// deviation from the brief's direct Audit_Log::log() call):
						// Audit_Log::init() already subscribes to this action for
						// the recompute() auto-relocate path (task 4); reusing it
						// here keeps a single audit source of truth for the event.
						if ( in_array( $code, array( 'oasso_relocate_copy_failed', 'oasso_relocate_no_space', 'oasso_relocate_exception' ), true ) ) {
							do_action( 'oasso_media_relocation_failed', $id, $code );
						}
					}
				}
				// Loop again only if this pass taught us about new failures
				// (i.e. there's a reason to widen the fetch further); an
				// unchanged failure count means the batch is exhausted.
			} while ( count( $failed_ids ) > $failed_before && $processed < 10 && microtime( true ) <= $deadline );
		} finally {
			delete_option( 'oasso_media_bulk_lock' );
		}

		$remaining = count( Media_Relocator::query_pending_ids() );
		if ( 0 === $remaining && $processed > 0 ) {
			do_action( 'oasso_media_bulk_relocation_completed', $processed );
		}
		Media_Restriction::reset_url_caches();
		delete_transient( 'oasso_media_counts' );
		wp_send_json_success( array( 'processed' => $processed, 'failed' => $failed, 'remaining' => $remaining ) );
	}

	/**
	 * AJAX: restore a batch of relocated media (A3 spec §7). scope=all is the
	 * bulk rollback lever; scope=unprotected heals ONLY relocated-but-
	 * unprotected files (restoring protected files would republish them, so
	 * the health action must never use scope=all).
	 *
	 * @since 2.4.0
	 * @return void
	 */
	public function ajax_media_restore_batch(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Insufficient permissions.', 'open-access-sso' ) ), 403 );
		}
		check_ajax_referer( 'oasso-media-batch' );

		if ( ! oasso_is_module_enabled( 'media_restriction' ) ) {
			wp_send_json_error( array( 'message' => __( 'The Media Restriction module is disabled.', 'open-access-sso' ) ), 400 );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- checked above.
		$scope = isset( $_POST['scope'] ) && 'unprotected' === sanitize_key( wp_unslash( $_POST['scope'] ) ) ? 'unprotected' : 'all';

		if ( ! $this->acquire_media_bulk_lock() ) {
			wp_send_json_error( array( 'message' => __( 'Another migration batch is already running.', 'open-access-sso' ) ), 409 );
		}

		$select = static function () use ( $scope ): array {
			$relocated = Media_Relocator::query_relocated_ids();
			return 'unprotected' === $scope
				? Media_Relocator::find_relocated_unprotected( $relocated )
				: $relocated;
		};

		$processed  = 0;
		$failed     = array();
		$failed_ids = array(); // IDs already tried (and failed) THIS request.
		$deadline   = microtime( true ) + 10;

		try {
			// Final-review finding A (restore side): $select() already returns
			// the FULL candidate set (unlike query_pending_ids(), no SQL LIMIT),
			// so "widen the slice" just means slicing further into that same
			// list — skip IDs already failed this request and keep going past
			// a persistently-failing head instead of stalling at processed=0
			// (see the longer note in ajax_media_relocate_batch()).
			do {
				$failed_before = count( $failed_ids );
				$batch         = array_diff( array_slice( $select(), 0, 10 + $failed_before ), $failed_ids );
				foreach ( $batch as $id ) {
					if ( $processed >= 10 || microtime( true ) > $deadline ) {
						break 2;
					}
					$result = Media_Relocator::restore( $id );
					if ( true === $result ) {
						$processed++;
					} else {
						$code         = is_wp_error( $result ) ? $result->get_error_code() : 'unknown';
						$failed[]     = array(
							'id'      => $id,
							'message' => $code,
						);
						$failed_ids[] = $id;
						// Minor #6: lock races/preconditions are transient, not
						// faults — surfaced in the JSON `failed` array for the UI
						// but not audited. See the note in ajax_media_relocate_batch().
						if ( in_array( $code, array( 'oasso_restore_copy_failed', 'oasso_restore_exception' ), true ) ) {
							do_action( 'oasso_media_restore_failed', $id, $code );
						}
					}
				}
			} while ( count( $failed_ids ) > $failed_before && $processed < 10 && microtime( true ) <= $deadline );
		} finally {
			delete_option( 'oasso_media_bulk_lock' );
		}

		Media_Restriction::reset_url_caches();
		delete_transient( 'oasso_media_counts' );
		wp_send_json_success( array( 'processed' => $processed, 'failed' => $failed, 'remaining' => count( $select() ) ) );
	}

	/**
	 * AJAX: sweep orphan token directories (A3 spec §7 health action).
	 *
	 * @since 2.4.0
	 * @return void
	 */
	public function ajax_media_sweep(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Insufficient permissions.', 'open-access-sso' ) ), 403 );
		}
		check_ajax_referer( 'oasso-media-batch' );

		if ( ! oasso_is_module_enabled( 'media_restriction' ) ) {
			wp_send_json_error( array( 'message' => __( 'The Media Restriction module is disabled.', 'open-access-sso' ) ), 400 );
		}

		// Bulk-migration mutex (final-review wave 2): a bulk relocate batch
		// running concurrently produces token dirs that are pre-commit for a
		// moment (dir + copies exist, _oasso_token not yet in the DB) — the
		// sweep would classify them as orphans and delete the fresh copies;
		// the relocate then commits and unlinks the sources, destroying BOTH
		// copies. Holding the same lock as the batch endpoints serializes
		// against bulk runs; the age gate inside find_orphan_token_dirs()
		// covers non-bulk trigger-path relocations this lock cannot see.
		if ( ! $this->acquire_media_bulk_lock() ) {
			wp_send_json_error( array( 'message' => __( 'Another migration batch is already running.', 'open-access-sso' ) ), 409 );
		}

		try {
			$tokens = array();
			foreach ( Media_Relocator::query_relocated_ids() as $id ) {
				$token = Media_Relocator::get_token( $id );
				if ( '' !== $token ) {
					$tokens[] = $token;
				}
			}
			$swept = Media_Relocator::sweep_orphan_dirs( $tokens );
		} finally {
			delete_option( 'oasso_media_bulk_lock' );
		}

		// The orphan count is part of the cached card counts (wave 1) —
		// invalidate so the card reflects the sweep immediately.
		delete_transient( 'oasso_media_counts' );
		wp_send_json_success( array( 'swept' => $swept ) );
	}

	/**
	 * AJAX: remove confirmed-safe source residue — leftover public copies of
	 * relocated media whose bytes are proven identical to the surviving
	 * token-dir copy (final-review finding B, spec §7 health action).
	 *
	 * Runs under the bulk-migration mutex (serializes against batch runs);
	 * remove_source_residue() additionally takes the per-attachment mutex
	 * for each file it touches, covering non-bulk trigger-path restores the
	 * bulk lock cannot see (final-review wave 2).
	 *
	 * @since 2.4.0
	 * @return void
	 */
	public function ajax_media_residue_cleanup(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Insufficient permissions.', 'open-access-sso' ) ), 403 );
		}
		check_ajax_referer( 'oasso-media-batch' );

		if ( ! oasso_is_module_enabled( 'media_restriction' ) ) {
			wp_send_json_error( array( 'message' => __( 'The Media Restriction module is disabled.', 'open-access-sso' ) ), 400 );
		}

		if ( ! $this->acquire_media_bulk_lock() ) {
			wp_send_json_error( array( 'message' => __( 'Another migration batch is already running.', 'open-access-sso' ) ), 409 );
		}

		try {
			$cleaned = Media_Relocator::remove_source_residue( Media_Relocator::query_relocated_ids() );
		} finally {
			delete_option( 'oasso_media_bulk_lock' );
		}

		delete_transient( 'oasso_media_counts' );
		wp_send_json_success( array( 'cleaned' => count( $cleaned ) ) );
	}

	/**
	 * Persistent admin notice: media_restriction was disabled while files
	 * were still relocated to the private area — they are unreachable at
	 * their original URLs until the module runs again (A3 spec §7).
	 *
	 * @since 2.4.0
	 * @return void
	 */
	public function notice_media_module_off_warning(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		if ( ! get_option( 'oasso_media_module_off_warning', false ) ) {
			return;
		}

		// The warning exists to flag STRANDED relocated files. If none remain
		// (all restored out-of-band, or deleted), the state it describes is
		// gone — self-clear instead of nagging until the module save runs.
		if ( 0 === count( Media_Relocator::query_relocated_ids() ) ) {
			delete_option( 'oasso_media_module_off_warning' );
			return;
		}

		$dashboard_url = add_query_arg(
			array( 'page' => self::MENU_SLUG ),
			admin_url( 'admin.php' )
		);

		echo '<div class="notice notice-warning"><p>';
		printf(
			wp_kses(
				/* translators: %s: URL of the plugin dashboard (module toggles) */
				__( 'Open Access SSO: the Media / File Restriction module was turned off while some protected files remain relocated to the private area. Those files will not be reachable at their original URLs until you <a href="%s">re-enable the module</a>.', 'open-access-sso' ),
				array( 'a' => array( 'href' => array() ) )
			),
			esc_url( $dashboard_url )
		);
		echo '</p></div>';
	}

	/**
	 * Render persistent error notices for media relocation/restore failures
	 * caught by the fail-safe boundaries (host-disabled functions and other
	 * environment surprises). The alert body is deliberately token-free
	 * (spec AC2): attachment ID, canonical path, error class/code only —
	 * the full Throwable detail lives in the plugin debug log, which is the
	 * only observability channel on managed hosts without server logs.
	 * Alerts self-clear when a later relocate/restore of the same
	 * attachment succeeds.
	 *
	 * @since 2.4.0
	 * @return void
	 */
	public function render_media_relocation_alerts(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$alerts = get_option( Media_Relocator::ALERTS_OPTION, array() );
		if ( ! is_array( $alerts ) || empty( $alerts ) ) {
			return;
		}

		$log_url = add_query_arg(
			array(
				'page' => self::MENU_SLUG,
				'tab'  => 'debug',
			),
			admin_url( 'admin.php' )
		);

		foreach ( $alerts as $attachment_id => $alert ) {
			// The two failure directions are OPPOSITES — reporting a failed
			// restore as "still at its public URL" would tell the operator a
			// security problem exists that doesn't (the file stays private,
			// served via the gateway; only un-protecting it failed).
			if ( 'oasso_restore_exception' === ( $alert['code'] ?? '' ) ) {
				/* translators: 1: attachment ID, 2: uploads-relative file path, 3: PHP error class name, 4: URL of the plugin debug log */
				$text = __( 'Open Access SSO: restoring media file #%1$s (%2$s) to its public location <strong>failed with a server error</strong> (%3$s). The file remains protected and served through the gateway — nothing is exposed. Full details are in the <a href="%4$s">plugin debug log</a>; once the server issue is resolved, retry via the &#8220;Restore&#8221; health actions on the Access Control page.', 'open-access-sso' );
			} else {
				/* translators: 1: attachment ID, 2: uploads-relative file path, 3: PHP error class name, 4: URL of the plugin debug log */
				$text = __( 'Open Access SSO: protecting media file #%1$s (%2$s) <strong>failed with a server error</strong> (%3$s) — the file is still at its public URL. The page save itself was not affected. Full details are in the <a href="%4$s">plugin debug log</a>; once the server issue is resolved, retry via the &#8220;Relocate existing protected media&#8221; button on the Access Control page.', 'open-access-sso' );
			}

			$dismiss_url = wp_nonce_url(
				add_query_arg(
					array(
						'action'        => 'oasso_dismiss_media_alert',
						'attachment_id' => (int) $attachment_id,
					),
					admin_url( 'admin-post.php' )
				),
				'oasso-dismiss-media-alert-' . (int) $attachment_id
			);

			echo '<div class="notice notice-error"><p>';
			printf(
				wp_kses(
					$text,
					array(
						'strong' => array(),
						'a'      => array( 'href' => array() ),
					)
				),
				esc_html( (string) $attachment_id ),
				esc_html( (string) ( $alert['path'] ?? '' ) ),
				esc_html( (string) ( $alert['class'] ?? '' ) ),
				esc_url( $log_url )
			);
			echo ' <a href="' . esc_url( $dismiss_url ) . '">' . esc_html__( 'Dismiss this alert', 'open-access-sso' ) . '</a>';
			echo '</p></div>';
		}
	}

	/**
	 * admin-post handler: dismiss a media relocation-failure alert.
	 *
	 * Alerts self-clear when a later relocate/restore of the same attachment
	 * succeeds, but an alert for a since-deleted attachment (or an accepted
	 * degraded state) would otherwise strand forever — and on managed hosts
	 * there is no DB access to remove the option by hand.
	 *
	 * @since 2.4.0
	 * @return void
	 */
	public function handle_dismiss_media_alert(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'open-access-sso' ) );
		}
		$attachment_id = isset( $_GET['attachment_id'] ) ? (int) $_GET['attachment_id'] : 0;
		check_admin_referer( 'oasso-dismiss-media-alert-' . $attachment_id );

		$alerts = get_option( Media_Relocator::ALERTS_OPTION, array() );
		if ( is_array( $alerts ) && isset( $alerts[ $attachment_id ] ) ) {
			unset( $alerts[ $attachment_id ] );
			if ( array() === $alerts ) {
				delete_option( Media_Relocator::ALERTS_OPTION );
			} else {
				update_option( Media_Relocator::ALERTS_OPTION, $alerts, false );
			}
		}

		wp_safe_redirect( wp_get_referer() ? wp_get_referer() : admin_url() );
		exit;
	}

	/**
	 * Render persistent error notices for certificate rotations blocked by
	 * pinning. Email alone is easy to miss for a change that can take SSO
	 * down; this stays on every admin screen until the operator approves,
	 * rejects, or re-pins.
	 *
	 * @since 2.3.0
	 *
	 * @return void
	 */
	public function render_cert_pin_alerts(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$alerts = get_option( Cert_Checker::PIN_ALERTS_OPTION, array() );
		if ( ! is_array( $alerts ) || empty( $alerts ) ) {
			return;
		}

		foreach ( $alerts as $slug => $alert ) {
			$config = $this->idp_config->get( (string) $slug );
			if ( ! $config ) {
				continue;
			}

			$review_url = add_query_arg(
				array(
					'page'   => self::MENU_SLUG,
					'tab'    => 'idp',
					'action' => 'edit',
					'idp'    => $slug,
				),
				admin_url( 'admin.php' )
			);

			echo '<div class="notice notice-error"><p>';
			printf(
				wp_kses(
					/* translators: 1: IdP name, 2: URL of the IdP edit screen */
					__( 'Open Access SSO: a certificate change for IdP "%1$s" was <strong>blocked by certificate pinning</strong>. Single sign-on for this IdP may fail until you approve the new certificate or re-pin. <a href="%2$s">Review the pending certificate</a>.', 'open-access-sso' ),
					array(
						'strong' => array(),
						'a'      => array( 'href' => array() ),
					)
				),
				esc_html( $config['name'] ?? (string) $slug ),
				esc_url( $review_url )
			);
			echo '</p></div>';
		}
	}

	/**
	 * Handle certificate approval form submission.
	 *
	 * Moves the matching pending certificate to the active certificate field
	 * and removes it from the pending queue.
	 *
	 * @since 1.2.0
	 *
	 * @return void
	 */
	private function handle_approve_cert(): void {
		$slug = isset( $_POST['idp_slug'] ) ? sanitize_key( $_POST['idp_slug'] ) : '';

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Permission denied.', 'open-access-sso' ) );
		}

		if ( empty( $slug ) ) {
			$this->redirect_with_error( 'idp', __( 'No IdP selected.', 'open-access-sso' ) );
			return;
		}

		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-cert-action-' . $slug ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		$fingerprint = isset( $_POST['cert_fingerprint'] ) ? sanitize_text_field( wp_unslash( $_POST['cert_fingerprint'] ) ) : '';
		$idp         = $this->idp_config->get( $slug );

		if ( ! $idp ) {
			$this->redirect_with_error( 'idp', __( 'Identity Provider not found.', 'open-access-sso' ) );
			return;
		}

		$pending = $idp['pending_certificates'] ?? array();
		$approved = null;
		$remaining = array();

		foreach ( $pending as $cert ) {
			if ( ( $cert['fingerprint'] ?? '' ) === $fingerprint ) {
				$approved = $cert;
			} else {
				$remaining[] = $cert;
			}
		}

		if ( null === $approved ) {
			$this->redirect_with_error( 'idp', __( 'Pending certificate not found.', 'open-access-sso' ) );
			return;
		}

		$idp['certificate']          = $approved['cert'] ?? '';
		$idp['pending_certificates'] = $remaining;

		// Approving IS the explicit trust act for a pinned IdP: clear the
		// anchor so sanitize_config() re-anchors to the approved certificate.
		$old_anchor = (string) ( $idp['pinned_fingerprint'] ?? '' );
		if ( ! empty( $idp['cert_pinned'] ) ) {
			$idp['pinned_fingerprint'] = '';
		}

		$this->idp_config->save( $slug, $idp );
		Cert_Checker::clear_pin_alert( $slug );

		if ( ! empty( $idp['cert_pinned'] ) ) {
			$saved_config = $this->idp_config->get( $slug );
			$new_anchor   = (string) ( $saved_config['pinned_fingerprint'] ?? '' );
			// Mirrors handle_save_idp(): only fire (and audit-log) when the anchor
			// actually moved, so approving a cert identical to the current anchor
			// doesn't write a no-op cert_pin_updated row.
			if ( $old_anchor !== $new_anchor ) {
				Hook_API::fire_cert_pin_changed( $slug, $saved_config, $old_anchor, $new_anchor );
			}
		}

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'    => self::MENU_SLUG,
					'tab'     => 'idp',
					'action'  => 'edit',
					'idp'     => $slug,
					'updated' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Handle certificate rejection form submission.
	 *
	 * Removes the matching pending certificate from the pending queue.
	 *
	 * @since 1.2.0
	 *
	 * @return void
	 */
	private function handle_reject_cert(): void {
		$slug = isset( $_POST['idp_slug'] ) ? sanitize_key( $_POST['idp_slug'] ) : '';

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Permission denied.', 'open-access-sso' ) );
		}

		if ( empty( $slug ) ) {
			$this->redirect_with_error( 'idp', __( 'No IdP selected.', 'open-access-sso' ) );
			return;
		}

		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['_wpnonce'] ), 'oasso-cert-action-' . $slug ) ) {
			wp_die( esc_html__( 'Security check failed.', 'open-access-sso' ) );
		}

		$fingerprint = isset( $_POST['cert_fingerprint'] ) ? sanitize_text_field( wp_unslash( $_POST['cert_fingerprint'] ) ) : '';
		$idp         = $this->idp_config->get( $slug );

		if ( ! $idp ) {
			$this->redirect_with_error( 'idp', __( 'Identity Provider not found.', 'open-access-sso' ) );
			return;
		}

		$pending   = $idp['pending_certificates'] ?? array();
		$remaining = array();

		foreach ( $pending as $cert ) {
			if ( ( $cert['fingerprint'] ?? '' ) !== $fingerprint ) {
				$remaining[] = $cert;
			}
		}

		$idp['pending_certificates'] = $remaining;

		$this->idp_config->save( $slug, $idp );

		// All pending certs dealt with → the standing alert is resolved.
		if ( empty( $remaining ) ) {
			Cert_Checker::clear_pin_alert( $slug );
		}

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'    => self::MENU_SLUG,
					'tab'     => 'idp',
					'action'  => 'edit',
					'idp'     => $slug,
					'updated' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Redirect back to a tab with an error message.
	 *
	 * @since 1.0.0
	 *
	 * @param string $tab     Tab slug to redirect to.
	 * @param string $message Human-readable error message.
	 *
	 * @return void
	 */
	/**
	 * Hand a freshly set bypass key forward across the post-save redirect.
	 *
	 * The settings form redirects after POST, so the only way to show the
	 * plaintext once is to stash it. Kept to 60 seconds, scoped to the acting
	 * user, and deleted by the view the moment it is rendered. This is the one
	 * accepted plaintext window in the design; the alternatives were worse —
	 * rendering without the redirect breaks refresh-safety, and passing the key
	 * through the redirect URL puts it in browser history and server logs.
	 *
	 * @since 3.1.0
	 *
	 * @param string $plaintext The key to reveal exactly once.
	 *
	 * @return void
	 */
	private function stash_bypass_reveal( string $plaintext ): void {
		set_transient( 'oasso_bypass_reveal_' . get_current_user_id(), $plaintext, 60 );
	}

	private function redirect_with_error( string $tab, string $message ): void {
		$args = array(
			'page'  => self::MENU_SLUG,
			'tab'   => $tab,
			'error' => $message,
		);

		wp_safe_redirect( add_query_arg( $args, admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Sanitize a hex color value.
	 *
	 * Accepts 3 or 6 character hex colors with or without the leading #.
	 * Returns the sanitized value with leading # or empty string if invalid.
	 *
	 * @since 1.4.0
	 *
	 * @param string $color Raw color input.
	 *
	 * @return string Sanitized hex color or empty string.
	 */
	private static function sanitize_hex_color( string $color ): string {
		$color = trim( $color );

		if ( empty( $color ) ) {
			return '';
		}

		// Prepend # if missing.
		if ( '#' !== $color[0] ) {
			$color = '#' . $color;
		}

		// Match #RGB or #RRGGBB.
		if ( preg_match( '/^#([0-9a-fA-F]{3}){1,2}$/', $color ) ) {
			return $color;
		}

		return '';
	}
}

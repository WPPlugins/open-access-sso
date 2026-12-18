=== Open Access SSO ===
Contributors: idgold
Donate link: https://ko-fi.com/idgold
Tags: sso, saml, oidc, single-sign-on, authentication
Requires at least: 6.0
Tested up to: 7.2
Stable tag: 3.2.0
Requires PHP: 8.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Free, privacy-first SAML 2.0 and OpenID Connect single sign-on for WordPress. Role mapping, access control, multi-IdP. No premium tier, no tracking.

== Description ==

**Let your team sign in to WordPress with the company login they already use — one click, no extra password to manage, reset, or chase down.**

Open Access SSO connects your WordPress site to the identity provider your organisation already runs, so people log in through your trusted corporate sign-in instead of juggling yet another WordPress password. It works with any standard SAML 2.0 or OpenID Connect identity provider. That covers Microsoft Entra ID (Azure AD), Okta, OneLogin, Auth0, Keycloak, ADFS, Shibboleth, and NetIQ Access Manager (now OpenText), and it's completely free and open-source, with no premium tier, no license key, and no upsell.

Everything below is included. Nothing is locked, metered, or "Pro."

= Why site admins choose it =

* **Free, forever.** Every feature ships in the GPLv2-or-later codebase — full role mapping, multi-IdP, access control, and more, at no cost. No paid plan, no per-site license, no feature gates.
* **Privacy-first by design.** No telemetry, no analytics, no "phone home," and no external CDN. Your configuration never leaves your site.
* **Works with the identity provider you already have.** Point-and-click setup for any standards-compliant SAML 2.0 or OpenID Connect provider — no developer required for normal use.
* **Emergency admin access.** A built-in bypass lets an admin get back in even if SSO is misconfigured — through a constant in `wp-config.php` or a pre-set bypass key.
* **Open and original.** A clean-room, from-scratch implementation you can read and audit.

= Connect it to your identity provider =

* **One-click sign-in via SSO** — let users log in through your IdP instead of, or alongside, the WordPress login form, with optional single logout that signs them out of both at once.
* **Multi-IdP support** — connect several identity providers and let users pick with a login button or a simple `?idp=slug` link.
* **Encrypted logins handled out of the box** — including the encryption that modern providers (such as NetIQ Access Manager) turn on by default and that stock PHP can't unwrap on its own, so encrypted sign-in just works.
* **Attribute mapping** — map fields from your IdP (name, email, display name, and custom user data) straight onto WordPress profiles.

= Control who gets in, and what they see =

* **Powerful role mapping** — automatically assign WordPress roles based on a user's groups or attributes, with exact, contains, or regex matching, per-IdP rules, a default-role fallback, and an option to deny anyone who doesn't match. A built-in safeguard means SSO won't hand out admin-level roles unless you explicitly allow it.
* **Account linking** — connect a first SSO login to an existing WordPress account by email (administrators are never auto-linked, for safety).
* **Page and content access control** — restrict pages, posts, and custom post types to chosen roles or to "logged in via SSO" users, with a per-page editor control, the handy `[oasso_restrict]` shortcode, and category/tag-level rules. The same protection also covers the REST API, feeds, and oEmbed, so restricted content doesn't leak through a side door.
* **Protected files and blocks** — keep uploaded files behind a role check, and show or hide individual Gutenberg blocks by login status or role.
* **REST API sign-in requirement** — optionally refuse REST requests from visitors who are not signed in, with a list of routes that stay open for the plugins that need them.
* **Email-domain and redirect rules** — limit SSO sign-in to approved email domains and send users to the right place after login, per IdP.
* **WooCommerce integration** (optional) — map attributes to billing and shipping details and auto-link customers by email; loads only when WooCommerce is active.

= Stay in control after go-live =

* **Certificate monitoring** — track your IdP's signing-certificate expiry, get warned before it changes, detect rotation on a daily or weekly check, and optionally pin a certificate for change control, with manual, auto-trust, grace-period, or require-approval handling.
* **Searchable audit log** — a database-backed, filterable record of who signed in and when, with CSV export and a retention period you set.
* **Force-SSO with a safety net** — require SSO across the site while keeping an emergency way back in (a constant in `wp-config.php` or a pre-set bypass key), so a misconfiguration doesn't leave you stranded.
* **Import / export** — back up or move your entire configuration as a single JSON file.

= Easy setup, no coding =

Add a SAML identity provider three ways — upload its metadata XML, paste a metadata URL, or type the details in by hand — then register your site with the IdP using the SP metadata it generates for you. For an OpenID Connect provider, enter its issuer URL, fetch the rest from discovery, and add the client ID and secret. It's all in the WordPress admin. (Developers also get a documented, stable hook API when they want it.)

= Privacy you can verify =

The plugin keeps to itself. It reaches out to the network only to talk to the identity provider **you** configured. For SAML that is when you ask it to fetch your IdP's metadata from a URL, plus an optional, off-by-default certificate-rotation check that re-fetches that same address. For OpenID Connect it is the provider's discovery document when you ask for it, and the provider's token, signing-key and (if you enable it) UserInfo endpoints while a user signs in. It never contacts the author or any third party, and every setting stays in your own site's database. The External Services section below lists every request. The two bundled libraries it relies on (both MIT-licensed) make no network calls at all.

= Security without the homework =

Incoming logins are fully validated before anyone is signed in — the plugin checks the digital signature, the sender, the intended audience, expiry, and replay protection, and accepts only strong, modern cryptography by default. Your SP private keys are encrypted at rest, and the public endpoints are guarded against common abuse. Sensible, secure defaults are on out of the box; the deeper knobs are documented for the rare cases you need them.

= Free and open-source =

Open Access SSO is licensed GPLv2 or later, with the full source available on Codeberg. There is no premium edition and nothing to buy — what you install is the complete plugin. Its only third-party libraries (xmlseclibs and phpseclib, both MIT-licensed) are bundled and make no network calls.

= Requirements =

* WordPress 6.0 or newer
* PHP 8.1 or newer
* A SAML 2.0 or OpenID Connect identity provider you control or have access to

== Documentation ==

Full guides, setup walkthroughs, and hardening advice live on Codeberg:

* **Full README / technical reference** — https://codeberg.org/idgold/open-access-sso
* **Identity-provider setup guide** (Entra ID, Okta, NetIQ Access Manager, and more) — https://codeberg.org/idgold/open-access-sso/src/branch/main/docs/identity-provider-setup.md
* **Security & hardening guide** — https://codeberg.org/idgold/open-access-sso/src/branch/main/docs/security-and-hardening.md
* **Troubleshooting guide** — https://codeberg.org/idgold/open-access-sso/src/branch/main/docs/troubleshooting.md

== External Services ==

This plugin is a SAML 2.0 Service Provider (SP) and an OpenID Connect Relying Party. It sends no telemetry or analytics and never connects to any service operated by the plugin author. Its only external interactions are with the Identity Provider (IdP) that you, the site administrator, configure — for example Microsoft Entra ID, Okta, OneLogin, Keycloak, ADFS, Shibboleth, or NetIQ Access Manager. There is no built-in or default IdP; the IdP is chosen and operated by you or your organisation.

= Identity Provider metadata fetch =

When an administrator clicks "Fetch IdP Metadata from URL" in the plugin's admin screens, the plugin makes a single server-side HTTP GET request to the metadata URL the administrator entered. No site or user data is sent beyond a standard HTTP request; the response (SAML metadata XML) is parsed and stored in your site's database. This never happens on the front end.

Optionally, you can enable a certificate-rotation check for an IdP (off by default). When enabled, WP-Cron re-fetches that same administrator-entered metadata URL on a schedule (for example daily) so the plugin can warn you before the IdP's signing certificate expires or changes. This is the only scheduled outbound request the plugin makes, it is opt-in per IdP, and it contacts only the metadata URL you configured.

= SAML single sign-on flow =

When a visitor signs in through SSO, their browser is redirected to your configured IdP (carrying a standard SAML AuthnRequest). After the visitor authenticates, the IdP returns a signed SAML assertion to your site, which the plugin validates and uses to create or update the corresponding WordPress user. The data exchanged is the SAML authentication request and response — which includes the user identifier and whatever attributes your IdP is configured to release. This exchange happens only when a visitor initiates an SSO login.

= OpenID Connect sign-in flow =

This applies only if you add an OpenID Connect provider. A site that uses SAML alone makes none of these requests.

When an administrator clicks "Fetch from discovery" on the provider's settings screen, the plugin makes a single server-side HTTP GET request to that provider's discovery document (`/.well-known/openid-configuration` under the issuer URL the administrator entered). No site or user data is sent beyond a standard HTTP request; the endpoints it lists are stored in your site's database.

When a visitor signs in, their browser is redirected to the provider's authorization endpoint, carrying your client ID, your site's redirect address, the requested scopes and one-time values (state, nonce and a PKCE challenge). After the visitor authenticates, your site's server contacts the provider directly:

* the **token endpoint**, sending the one-time authorization code, your client ID, your client secret (if the provider is configured to use one), the PKCE verifier and the redirect address, and receiving the ID token and access token;
* the **JWKS URI**, a plain GET for the provider's public signing keys, used to verify the ID token. The keys are cached and fetched again only when they are stale or a token names a key the site has not seen;
* the **UserInfo endpoint**, only if you enabled it for that provider, sending the access token just received and getting back the user's claims.

When a visitor signs out and the provider offers an end-session endpoint, their browser is redirected there with a standard OpenID Connect logout request.

All of these go only to the endpoints of the provider you configured, and all must use `https://`. The data exchanged is the user identifier and whatever claims your provider is configured to release.

Because the IdP is a service you select and operate (or that your organisation operates), its terms of service and privacy policy are defined by that provider. Consult your chosen identity provider's own documentation for those terms (for example, the privacy and terms pages of Microsoft Entra ID, Okta, OneLogin, etc.).

== Installation ==

1. Download the .zip and upload via Plugins → Add New → Upload Plugin, or extract into `/wp-content/plugins/open-access-sso/`.
2. Activate through the Plugins menu.
3. Open **Open Access SSO** in the admin menu to configure.
4. Add an identity provider: upload the IdP metadata XML, paste a metadata URL, or enter the IdP fields manually.
5. Copy the SP metadata URL shown on the dashboard and register your WordPress site as a Service Provider in your IdP.
6. Test sign-on using the SSO button on the login page.

== Frequently Asked Questions ==

= Is it really free? =

Yes — completely. There is no premium tier, no license key, and nothing to unlock. Every feature you read about ships in the GPLv2-or-later codebase: role mapping, multi-IdP, access control, the audit log, WooCommerce integration, all of it. The full source is on Codeberg, so you can see exactly what you're installing.

= Will it work with my identity provider? =

Almost certainly. Open Access SSO speaks standard SAML 2.0 and OpenID Connect, so it works with any standards-compliant identity provider — Microsoft Entra ID (Azure AD), Okta, OneLogin, Auth0, Keycloak, ADFS, Shibboleth, and NetIQ Access Manager (now OpenText), among others. There's no built-in or default IdP; you bring your own, and you point the plugin at it. The identity-provider setup guide (see Documentation) walks through the common providers step by step.

= Do I need to be a developer to set it up? =

No. Setup is point-and-click in the WordPress admin. For SAML, you add your identity provider one of three easy ways — upload its metadata XML file, paste a metadata URL, or type the details in by hand — then copy the SP metadata the plugin generates and register your site with your IdP. For OpenID Connect, you enter the provider's issuer URL, fetch its endpoints with one click, and add the client ID and secret. No code required for normal use. (If you *are* a developer, there's a documented, stable hook API waiting for you.)

= Is my users' data safe, and does it track anyone? =

Yes, and no tracking whatsoever. The plugin has no telemetry, no analytics, no "phone home," and no external CDN. It reaches out to the network only to talk to the identity provider you configured: to fetch a SAML IdP's metadata when you ask (plus an optional, off-by-default certificate-rotation check that re-fetches that same address), and, for an OpenID Connect provider, its discovery, token, signing-key and optional UserInfo endpoints. It never contacts the plugin author or any third party, and every setting stays in your own site's database. Sign-ins are validated end to end before anyone is let in, and your SP private keys and OpenID Connect client secrets are encrypted at rest. For the full details, see the security & hardening guide in Documentation.

= What if SSO locks me out? =

You have a built-in emergency way back in. You can either add `define( 'OASSO_BYPASS', true );` to `wp-config.php` to switch off forced SSO entirely, or set a Bypass Secret Key on the dashboard ahead of time and visit `/wp-admin/?oasso_bypass_key=YOUR_KEY` to get back in without touching any files. The key route is rate-limited per IP address to frustrate brute-force guessing. The troubleshooting guide (see Documentation) covers recovery in detail.

= Can I use more than one identity provider? =

Yes. Configure as many IdPs as you need under Open Access SSO → Identity Providers. Your users pick the right one with a button on the login page or via a simple `?idp=slug` link.

= Can I assign WordPress roles automatically from my IdP? =

Yes — that's one of the headline features. Map WordPress roles from the groups or attributes your IdP sends, using exact, contains, or regex matching, with per-IdP rule sets, a default-role fallback, and an option to deny anyone who doesn't match a rule. For safety, SSO won't grant admin-level roles unless you explicitly turn that on, and existing administrator accounts are never auto-linked to an SSO login.

= Does it support encrypted logins? =

Yes, out of the box — including the modern encryption that some providers (such as NetIQ Access Manager) turn on by default and that stock PHP can't unwrap on its own. The plugin bundles a small MIT-licensed library to handle exactly that, so encrypted sign-in just works where a plain PHP setup would fall short. Encrypted user identifiers are supported too.

= Does it work with NetIQ Access Manager? =

Yes. NetIQ Access Manager (now part of OpenText) is a standard SAML 2.0 identity provider and is fully supported, including its default encrypted assertions.

= Can I keep an eye on certificates and sign-in activity? =

Yes. The plugin tracks each IdP's signing-certificate expiry and can warn you before it changes, detecting rotation on a daily or weekly check with your choice of manual, auto-trust, grace-period, or require-approval handling — and you can pin a specific certificate if you want strict change control. A searchable, database-backed audit log records who signed in and when, with CSV export and a retention period you set.

= Where do protected media files go? =

When a page with attached media is restricted, the plugin physically moves those files out of the public uploads folder into a private directory (`uploads/oasso-private/`) with an unguessable name, and serves them through an access-checked gateway URL. Direct links to the old file location stop working for everyone — that is the point. Unprotecting the page (or uninstalling the plugin) moves the files back. Files uploaded before version 2.4.0 are moved only when you click "Relocate existing protected media" under Access Control. After relocating, purge your page cache/CDN. If you deactivate the plugin, relocated files are unreachable (but not exposed) until you reactivate or restore them first.

= Is this related to the old "OpenSSO" product from Sun or Oracle? =

No. Open Access SSO is an independent open-source project. It is not affiliated with, and is not a continuation of, Sun Microsystems' or Oracle's discontinued "OpenSSO" product — the similar name is coincidental.

== Roadmap ==

Open Access SSO is actively developed. Here's what's planned next.

= Under consideration =

* Automated user provisioning and deprovisioning (SCIM)
* Scheduled group-to-role synchronisation
* A branded identity-provider chooser for sites with multiple providers
* Multi-factor authentication step-up hints
* Deeper WooCommerce customer field mapping

Have a feature request? Open an issue on the project repository.

== Screenshots ==

1. Open Access SSO dashboard - SSO status, configured Identity Providers, and module toggles.
2. Identity Provider configuration - SAML endpoints, signing certificate, and attribute mapping.
3. Role mapping rules - assign WordPress roles from SAML attribute values.
4. Per-page access control in the editor - restrict by role or require SSO login.

== Changelog ==

= 3.2.0 =
* New: "Require login for the REST API" on the Access Control tab, off by default. "Require Login for All Pages" has always covered page views only, so on a site relying on that option alone the REST API stayed readable without sign-in: pages and posts under `/wp-json/wp/v2/`, and the list of uploads. With the new option ticked, REST requests from visitors who are not signed in are refused (HTTP 401) while "Require Login for All Pages" is on. "REST routes that stay open" lists the namespaces or routes that must remain reachable, for plugins that need them. Signed-in users, including the block editor, are not affected. Content restricted individually in the editor was already protected in REST and still is.
* New: the Access Control tab shows a warning while "Require Login for All Pages" is on and the REST API is open.
* Fix: with "Require Login for All Pages" on, WordPress still sent its "canonical" redirect before the redirect to sign-in. A visitor who was not signed in could ask for `/?author=1` and be shown `/author/<login>/`, or ask for `/?p=12` and be shown that post's address, which reveals an account's login name or a page's slug and date. These requests now go straight to sign-in, and the visitor lands on the address they asked for after signing in. The same applies to a single restricted page on an otherwise public site: `/?page_id=12` no longer redirects a visitor who may not see the page to its address.
* Fix: the Access Control tab said bypass URLs were "configured in Dashboard". There is no such field; the text now refers to the emergency bypass.
* Docs: the security and hardening guide lists what Force SSO and "Require Login for All Pages" each cover and what they leave open.
* Nothing changes on upgrade until you tick the new option.

= 3.1.3 =
* Hardening: the plugin's own endpoints now tell browsers and proxies not to store their responses. The sign-in start, the SAML and OpenID Connect sign-in return, the Single Logout endpoint and the admin "Test Connection" round trip previously sent no `Cache-Control` header. Their responses carry one-time values (a SAML request, a state value, a return address, an error reference), so they now go out with WordPress's standard no-cache headers. Ordinary pages of your site are not affected and stay cacheable.
* Fix: the Access Control, Role Mapping and WooCommerce tabs now show a warning while their module is switched off on the Dashboard. These tabs stay visible and their settings can still be saved when the module is off, but nothing is enforced or applied, and until now only a sentence in the Access Control description said so. The warning links to the module switches. Email Domain Restriction, which sits on the Access Control tab, does not depend on the module and is still enforced, and the warning says so.
* Internal tidy-up in the Single Logout response handling, with no change in behaviour.
* Sign-in and sign-out behaviour is otherwise unchanged. No new settings.

= 3.1.2 =
* Security: a Single Logout request arriving over the HTTP-Redirect binding could be forged. The signature was checked against the first `SAMLRequest` in the URL while the last one was acted on, so someone holding any one HTTP-Redirect logout request your Identity Provider had signed could have a second, unsigned request in the same URL acted on, ending another user's sessions. No sign-in was possible this way and no data was exposed. The signature is now checked against the very message that is processed, and a URL repeating `SAMLRequest`, `SAMLResponse`, `RelayState`, `SigAlg` or `Signature` is refused. Present since 1.4.0. Sites whose Identity Provider is configured for POST logout were affected too, because the endpoint accepts either binding.
* Security: an inbound Single Logout request must now carry an ID and a recent issue time. A request with no `ID` is refused; previously it skipped the single-use check added in 3.1.1 and could be delivered repeatedly. A request with no `IssueInstant`, one dated in the future, or one issued more than five minutes ago (plus the configured clock skew) is refused; previously a request with no expiry of its own was accepted again about ten minutes after its first use. Both attributes are required by SAML 2.0, so a conforming Identity Provider whose clock agrees with this site's to within the clock skew is unaffected. If yours sends logout requests without them, or its clock is further off than that, those requests are now refused, and the reason is written to the debug log when debug mode is on.
* Security: the `RelayState` used when answering a logout request, or after a logout response, is now the one that travelled with the message — for HTTP-Redirect, the one the signature covers. Previously a value sent in a POST body could replace the one in the URL.
* Security: an inbound Single Logout request must name this site as its `Destination`. Previously the attribute was optional, so a logout request that omitted it — including one your Identity Provider had signed for a different service provider — was accepted here as well. SAML 2.0 requires `Destination` on a signed message. A request refused for this reason is written to the debug log when debug mode is on.
* Security: the Identity Provider's answer to a logout started from this site must now be signed — the message itself, or the URL for the HTTP-Redirect binding — and must name the logout request it answers. Previously an unsigned answer was accepted and recorded in the debug log as a validated logout. Signing out itself is unaffected: you are signed out of WordPress before the answer arrives. If your Identity Provider does not sign its logout responses, the debug log now records them as refused (when debug mode is on). A signed message of another kind, such as a sign-in response, is no longer accepted in place of a logout response.
* Security: the Clock Skew Tolerance setting is limited to 600 seconds wherever it is used. The limit was previously enforced only by the settings form, so a larger value arriving through a configuration import widened every expiry and replay check with it. A stored value above 600 is treated as 600, and the settings screen shows the value in effect.
* Fix: a signed HTTP-Redirect logout request is verified over its parameters exactly as the Identity Provider encoded them. Previously the plugin re-encoded them first, which could reject a valid request from a provider that percent-encodes differently. A URL containing an unencoded quote was rejected for the same kind of reason.
* Fix: a logout URL that sends `SAMLRequest`, `SAMLResponse`, `RelayState`, `SigAlg` or `Signature` as an array is ignored instead of causing a server error.

= 3.1.1 =
* Fix: a `redirect_to` destination containing `&` or `?` now survives the SSO round trip intact. Previously it was cut at the first `&`. The SSO confirmation screen also validates `redirect_to` like every other login screen.
* Fix: importing a configuration now replaces each Identity Provider's settings rather than merging over them. A key absent from the file resets to its default instead of keeping the value being replaced — including certificate pinning. Importing a file that would change an existing provider's protocol is refused for that provider (its connection settings are kept; its mappings and rules are still taken from the file) and reported as a warning, instead of being silently locked and reported as a success. A slug listed with no provider settings is dropped rather than left half-configured.
* Fix: attribute-mapping rules targeting protected meta keys are refused on import, as they already were on save. A rule refused at sign-in now writes a debug-log entry (when debug mode is on) naming the key.
* Security: the per-login session hints (`oasso_session_index`, `oasso_oidc_id_token`, `oasso_saml_attrs`) can no longer be written by an attribute mapping. A site that mapped onto these keys was breaking its own single logout; that mapping no longer applies.
* Security: an inbound Single Logout request is now single-use within its validity window. A captured, signed logout request can no longer be replayed to end a user's sessions again while it is still valid. An Identity Provider that retries with the *same* request ID is refused on the retry, as it already is for assertions.
* Fix: a PHP error thrown while processing a SAML response now takes the same path as a validation failure — audit entry, timing floor, error page — instead of a fatal error.
* Fix: an empty encrypted-key value in an assertion is reported as empty, not as invalid base64.
* Fix: linking an SSO identity to a user releases every previous holder of that identity, not only one, and when the user already held a different identity that release is now written to the audit log and announced through `oasso_identity_unlinked`, exactly as a move between users is.
* Fix: the daily replay-cache cleanup and certificate-check schedules are restored on upgrade if missing. Previously they were only created on activation, which WordPress does not run on update.
* Added a Copy button under the Service Provider metadata XML.
* Fix: the Service Provider metadata XML no longer ends with an empty line, so a copy of it pastes cleanly into an Identity Provider.
* The SSO buttons on the WordPress login screen now sit below the whole password form rather than between the password field and "Remember Me". If you restyled the login screen, re-check it after upgrading.

= 3.1.0 =
* Security: the emergency bypass key is now stored as a one-way hash instead of in clear text. A database dump, a backup, or a read of `wp-config.php` no longer yields the key itself.
* Security: the settings screen no longer displays the bypass key. It is shown once, when you set it, and cannot be looked up afterwards — closing its exposure to screenshots, screen sharing, support sessions and browser autofill.
* The Bypass Secret Key field gains a **Generate** button (32 random characters, safe to paste into a URL) and explicit **Replace** and **Remove** actions.
* Existing keys are hashed automatically on upgrade. You do not need to retype yours and it keeps working.
* Saving the settings page with the bypass field left empty now leaves the key unchanged rather than clearing it. Use **Remove** to clear it.

= 3.0.1 =
* Fix: a Single Logout request is now matched to a user within the Identity Provider that sent it. Previously an inbound logout request could end the sessions of a user linked through a *different* provider, if the two happened to share a NameID value. Sites with a single Identity Provider are unaffected.
* Fix: `oasso_name_id` and `oasso_idp` — the user meta recording which SSO identity an account belongs to — can no longer be written by Attribute Mapping. A mapping rule targeting either key is now ignored, closing a path by which an Identity Provider could re-point an existing WordPress account at a different identity on every login. If you were deliberately mapping an attribute onto `meta:oasso_name_id`, that mapping will stop taking effect; choosing which attribute identifies a user becomes a supported setting in a future release.
* Fix: an inbound logout request matching no local session is now recorded in the debug log (when debug mode is enabled) instead of passing silently.

= 3.0.0 =
* New: OpenID Connect (OIDC) Relying Party support. Open Access SSO is no longer SAML-only — configure an OpenID Connect provider (for example Entra ID, Okta, Auth0, or Keycloak) as an Identity Provider alongside your existing SAML providers, using the same role mapping, attribute mapping, and access-control features you already use for SAML. Supply the issuer URL and use "Fetch from Discovery" to populate the provider's endpoints automatically; sign-in uses the authorization-code flow with PKCE.
* New: OIDC claims map onto the same Attribute Mapping and Role Mapping screens SAML attributes already use — a claim name plays the role a SAML attribute name would — and UserInfo is merged in, so a claim a provider only exposes there (commonly `groups`) still reaches role mapping.
* New: the multi-IdP selector (the login chooser and the `?idp=slug` link) treats SAML and OIDC providers alike, so a site can mix both protocols with no special configuration.
* New: RP-initiated logout for OIDC providers that support it, alongside the existing SAML Single Logout.
* New: Test Connection now works against an OIDC provider too, so you can discover the exact claim names your provider sends — some send non-obvious names such as `mail` or `emp_type` — before configuring Attribute Mapping, the same one-click check SAML has always had.
* Security: ID tokens are verified only with asymmetric signature algorithms (RS256/384/512, PS256/384/512, ES256/384/512). There is no HMAC or "none"-algorithm code path to disable — not merely a check that refuses them, but no code path that could reach them.
* Security: if UserInfo is configured for a provider, a fetch that fails during sign-in stops the sign-in rather than continuing with an incomplete set of claims — a timed-out HTTP call can never silently downgrade a user's role.
* Security: the OIDC login transaction is bound to the browser that started it (a single-use, time-limited server-side transaction plus a same-site cookie), on top of PKCE and a nonce.
* Behavior: SAML sign-in is unchanged. The OIDC engine only registers once at least one Identity Provider is configured with protocol OpenID Connect — a SAML-only site runs no new code path.

= Earlier versions =
The changes in versions 2.0.0 to 2.7.1 are listed in `changelog.txt`, in the plugin's folder.

== Upgrade Notice ==

= 3.2.0 =
New opt-in setting: require sign-in for the REST API, with a list of routes that stay open. If you use "Require Login for All Pages", your REST API is open until you tick it. Also stops /?author=N and /?p=N revealing a login name or page address before sign-in.

= 3.1.3 =
Hardening release. The plugin's sign-in, sign-out and test-connection endpoints now send no-cache headers. The settings tabs of a switched-off module (Access Control, Role Mapping, WooCommerce) now warn that their settings are not in effect. No new settings.

= 3.1.2 =
Security release for Single Logout: a forged logout request could end another user's sessions (no sign-in or data exposure). Logout requests must now be addressed to this site and recent; logout responses must be signed. Clock skew is capped at 600 s. No new settings.

= 3.1.1 =
Corrections release. Config import now replaces rather than merges (absent keys reset); inbound logout requests are single-use; SSO buttons move below the login form. No new settings. Re-check a restyled login screen.

= 3.1.0 =
Your bypass key keeps working and is hashed automatically. Two changes: it is never shown again after you set it, so record it now if you have not; and any active bypass session ends at upgrade — present the key in the URL once to restart it. The OASSO_BYPASS constant is unaffected.

= 3.0.1 =
Two fixes to SSO identity handling. If you deliberately mapped a SAML attribute onto meta:oasso_name_id, that mapping no longer applies — see the changelog.

= 3.0.0 =
SAML behaviour is unchanged — this major version reflects the plugin's identity, not a compatibility break. OpenID Connect activates only when you add an OpenID Connect identity provider.

= 2.7.1 =
Diagnostics only, no behaviour change to sign-in. Signing out via SSO is now recorded in the audit log — it never was before — and a completed Single Logout is now recorded in the debug log.

= 2.7.0 =
Behavior change: an encrypted assertion's wrapped session key is now single-use. Conforming identity providers are unaffected. If yours reuses session keys, a developer can opt out via the `oasso_require_single_use_session_key` filter. Both new settings are off by default.

= 2.5.0 =
Administrators can now be linked to an SSO identity from their user profile, without recreating the account. Failed sign-ins record the actual cause in the debug log.

= 2.4.0 =
Behavior change: media on a restricted page now moves out of the public uploads path into a private directory (CWE-284). Pre-existing protected files move only via the new admin button (Access Control). Deactivating the plugin makes relocated files unreachable — restore first if needed.

= 2.3.0 =
Certificate pinning now uses an independent anchor (CWE-295): pinned IdPs never auto-rotate — new certificates queue for your approval with an admin notice, and verification fails closed on a mismatch. Existing pinned IdPs are anchored automatically on upgrade; unpinned IdPs are unaffected.

= 2.2.0 =
Force SSO now blocks native password sign-in and disables XML-RPC + Application Passwords by default (CWE-287), enforced at the auth layer. Recover via OASSO_BYPASS or the bypass key. For a trusted API integration, re-enable Application Passwords or XML-RPC under General Settings.

= 2.1.5 =
Security hardening (REST media/search/sitemap, replay, privilege-meta) plus a multi-IdP sign-in fix. Behavior change: SSO auto-creates accounts only when the email comes from the IdP attribute mapping (no NameID/loose-key guessing); set your IdP email mapping if needed.

= 2.1.4 =
Security hardening (XML-DoS, decryption algorithm allowlist, admin XSS, CSV-export injection, assertion-expiry) plus RSA-OAEP-SHA-256 encrypted-assertion support (e.g. NetIQ) via bundled phpseclib. Drop-in from 2.1.x; default-on tighteners are met by conforming IdPs.

= 2.1.2 =
Security: SSO no longer grants administrator-level roles unless you enable "Allow Administrator-Level Roles via SSO" (General Settings, off by default). If you map an IdP identity or group to an admin role, enable it after upgrading. Re-importing such a config enables it automatically.

= 2.1.1 =
SAML signature, Issuer and Audience validation hardened. If SSO fails after upgrading because your IdP omits the AudienceRestriction, disable "Require audience restriction" in Service Provider settings. Upgrading from 2.0.x still needs the export/reinstall/import steps below.

= 2.1.0 =
Not a drop-in upgrade (internal prefix changed). Export your config (Tools > Import/Export), delete the old version, install 2.1.0, then re-import. Also rename OAS_BYPASS to OASSO_BYPASS in wp-config and point your IdP ACS/SLO URLs at ?oasso_acs / ?oasso_slo. See changelog.

= 2.0.4 =
WordPress.org review compliance and maintenance. No behaviour change; safe drop-in upgrade.

= 2.0.3 =
Adds an optional Ko-fi support link in the admin footer. No behaviour change.

= 2.0.2 =
Plugin Check polish; no behaviour change. Safe drop-in upgrade.

= 2.0.1 =
Fixes Test Connection silently failing for admins whose login is more than ~2 minutes old. Drop-in upgrade; no settings change required.

= 2.0.0 =
First public release.

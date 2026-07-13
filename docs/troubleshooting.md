# Troubleshooting Guide

This guide is for WordPress administrators running **Open Access SSO** (version 2.1.4 and later). It explains the plugin's two diagnostic logs and the Test Connection tool, walks through the most common SSO problems and their fixes, and ends with a checklist of what to capture before asking for help.

The plugin is privacy-first: it sends **no** telemetry, analytics, or phone-home traffic and loads **no** external CDN assets. The only outbound HTTP requests are the admin-initiated IdP-metadata fetch and the opt-in per-IdP certificate-rotation cron that re-fetches that same metadata URL. All configuration is stored in `wp_options`; the SP private keys are encrypted at rest.

A few conventions used throughout:

- "SP" is your site (the SAML Service Provider); "IdP" is your identity provider (Entra ID / Azure AD, Okta, Google Workspace, OneLogin, Auth0, ADFS, Keycloak, Shibboleth, SimpleSAMLphp, PingFederate, NetIQ Access Manager (now OpenText), or any other SAML 2.0 IdP).
- The admin lives under a single top-level menu, **Open Access SSO**. Tabs referenced below (Dashboard, Identity Providers, Service Provider, Role Mapping, Access Control, Audit Log, Debug Log) are tabs on that page.
- Settings shown with a backtick name (for example `require_audience`) are stored keys; the UI label is given alongside where one exists.

---

## 1. Diagnostic tools

### 1.1 The Debug Log

The Debug Log records the plugin's own view of each SAML exchange — what it received, what it decided, and why a message was rejected. It is the single most useful artifact when an SSO login fails.

**Enable it.** Go to **Dashboard → General Settings**, tick **Enable Debug Logging** ("Log SAML events for troubleshooting"), and save. This sets `debug_mode` on. Enabling it also reveals a new **Debug Log** tab (the tab is only present while `debug_mode` is on). A "Debug Logging Active" badge appears on the Dashboard as a reminder.

**View it.** Open the **Debug Log** tab. Entries are shown most-recent-first in a table with five columns:

- **Time (UTC)** — when the event was recorded (always UTC, not site time).
- **Event** — a short machine code such as `acs_received`, `response_error`, `slo_request_error`, or `sha1_signature_accepted`.
- **Message** — a human-readable description (for failures, this is the underlying validation error).
- **IP** — the remote address that triggered the event.
- **Context** — an expandable "Show details" block with structured data (for example the IdP slug, and on a decryption failure the key-transport algorithm and OAEP digest the IdP used).

**What gets logged.** Events are written at the public endpoints and inside the validator: the ACS endpoint receiving a response (`acs_received`), a failed response (`response_error`, with the exact validation error in context), AuthnRequest issuance, SLO request/response handling and errors, encrypted-message diagnostics (the declared key-transport algorithm and OAEP digest), and warnings when a relaxed setting is honored (`sha1_signature_accepted`, and the legacy-decryption warning). Nothing is logged at all while `debug_mode` is off.

**Retention.** The log keeps the **most recent 200 entries** and is stored in `wp_options` (not autoloaded). Use the **Clear Log** button to empty it. Turn `debug_mode` back **off** once you have finished diagnosing — it is a troubleshooting aid, not a setting to leave on permanently.

**Privacy note.** The Debug Log can contain SAML attribute values (names, email addresses, group memberships) and IP addresses. All context values are sanitized (HTML/script stripped) before storage, but the data is still personal data and is visible to anyone with `manage_options`. Clear the log when you are done, and **redact** these values before sharing the log with anyone. The plugin never logs the SP private key or the bypass secret.

### 1.2 The Audit Log

The Audit Log is a separate, longer-lived record aimed at security review rather than protocol debugging. It is a database-backed table (not options) that records who logged in, when, from where, and the outcome.

**Enable it.** Go to **Dashboard → Enabled Modules**, tick **Audit Log**, and save. This adds the **Audit Log** tab (only present while the module is enabled).

**What it records.** One row per significant event, by `event_type`:

- `login_success` — a user logged in via SSO.
- `login_failed` — an SSO login attempt failed (the underlying error is included).
- `login_denied` — login was refused by policy (for example deny-unmapped or an `oasso_allow_login` filter).
- `role_changed` — a user's roles changed as a result of role mapping.
- `logout` — an SSO user logged out.

Each row stores the event type, message, user, username, IdP slug, and timestamp. The tab provides search/filtering, pagination, **CSV export**, manual **prune**, and **Retention Settings**: `audit_retention_days` (Retention Period — 30/60/90/180/365 or Forever; default 90) and `audit_max_rows` (Maximum Entries; default 10000, clamped to a minimum of 100). A daily cron prunes old rows. CSV export is formula-injection-safe (cells beginning with `=`, `+`, `-`, `@` are neutralized), so the file is safe to open in a spreadsheet.

**Debug Log vs. Audit Log.** Use the **Debug Log** to find out *why a single SSO attempt failed* (it has the raw validation errors). Use the **Audit Log** to answer *who logged in and what happened over time*.

### 1.3 Test Connection

Test Connection lets an administrator run a complete SSO round-trip to the IdP and inspect exactly which attributes come back — **without** creating a login session or changing any user.

**Run it.** On the **Identity Providers** tab, use the Test link for the IdP you want to check. You must be logged in as an administrator (`manage_options`); the test endpoint is admin-only and nonce-protected.

**What it does.** It issues a normal signed AuthnRequest, you authenticate at the IdP as usual, and the IdP posts the response back to the ACS endpoint. The plugin runs the **full** validation pipeline (signature, conditions, audience, expiry, replay, decryption) — so a test that *fails* tells you about the same problems a real login would hit. On success, instead of logging anyone in, it stores the returned **NameID**, **NameID format**, **SessionIndex**, and the full **attribute set** and redirects you back to the Identity Providers list with the result expanded. No WordPress session is created, no user is created or modified, and no roles are applied.

Use Test Connection to confirm the IdP is actually sending the attributes you expect (for example a `groups` or `email` attribute) before you build attribute mappings or role rules against them.

> Note on browsers and cookies: the test result is tied to your admin identity at the moment you start the test, so it does not depend on your auth cookie surviving the cross-origin POST back from the IdP. If a test ever reports "Test mode requires an active admin session," start the test again from the admin (do not bookmark or reuse an old test link).

---

## 2. Common issues and fixes

> For any login failure, the first step is the same: enable `debug_mode` (§1.1), reproduce the failure, then read the latest `response_error` entry. The **Message** column contains the precise reason — the fixes below map those reasons to actions.

### 2.1 SSO login fails right after upgrading the plugin

**Symptom:** logins that worked before an upgrade now fail; the Debug Log shows an error mentioning **AudienceRestriction** or **expiry boundary**.

**Cause:** versions 2.1.x enable two assertion tighteners by default. They reject assertions that older, more permissive versions accepted:

- `require_audience` (Service Provider tab, default **on**) rejects an assertion whose `AudienceRestriction` is missing or does not name this SP. The error reads: *"SAML assertion has no AudienceRestriction, so it cannot be confirmed as issued for this Service Provider…"*
- `require_assertion_expiry` (Service Provider tab, default **on**) rejects an assertion that carries no enforceable expiry (`NotOnOrAfter`). The error reads: *"SAML assertion has no expiry boundary…"*

**The right fix** is to make the IdP conform: configure it to send an `AudienceRestriction` whose value equals your SP Entity ID (shown on the Service Provider tab), and to include a `NotOnOrAfter` on the assertion. A SAML-conforming IdP sends both.

**Temporary relaxation** (only for a non-conforming IdP you cannot fix immediately): go to the **Service Provider** tab and untick **Require audience restriction** and/or **Require assertion expiry**. These weaken replay protection, so treat them as stop-gaps and re-enable them once the IdP is corrected.

### 2.2 "oaep decoding error" / encrypted-assertion fails to decrypt

**Symptom:** the IdP encrypts the assertion (or the NameID) and login fails; the Debug Log shows a session-key unwrap failure, and the context block names an OAEP digest such as `…xmlenc-sha256`.

**Cause and fix:** modern IdPs (notably NetIQ Access Manager, now OpenText) wrap the session key with **RSA-OAEP using a SHA-256 digest**. PHP's built-in OpenSSL can only unwrap OAEP with SHA-1, which produces the classic "oaep decoding error". Open Access SSO 2.1.4 unwraps the session key through the bundled **phpseclib** library, which honors the exact OAEP digest and MGF the IdP declares (SHA-1/256/384/512), so OAEP-SHA-256 works out of the box. If you are seeing this on 2.1.4, check:

- **The IdP is encrypting to the correct certificate.** It must encrypt to your **SP encryption certificate** (or signing certificate if you did not configure a separate one), set on the Service Provider tab. If the IdP has an old/wrong SP cert, the unwrap will fail. Re-export your SP metadata from the Service Provider tab and re-import it at the IdP.
- **The error message itself** is intentionally generic — *"Failed to decrypt the SAML session key…"* — so it cannot leak a padding oracle. The useful detail (key-transport algorithm, OAEP digest, MGF) is in the Debug Log **context** block.

**Legacy algorithms:** the plugin refuses **RSA-1.5** key transport and **3DES** data encryption by default (errors: *"unsupported or insecure key-transport algorithm. RSA-OAEP is required"*). The correct fix is to reconfigure the IdP to RSA-OAEP + AES-GCM/CBC. As a last resort you can set `allow_legacy_decryption_algorithms` (import-only; see §3), which re-enables RSA-1.5 and 3DES and writes a warning to the Debug Log each time it is honored. This is discouraged — RSA-1.5 is padding-oracle-prone and 3DES is obsolete.

### 2.3 Signature validation failures

**Symptom:** the Debug Log shows *"Unsupported or insecure SAML signature algorithm: …"* or a signature-verification failure.

**Causes and fixes:**

- **Weak algorithm.** The plugin accepts only **RSA-SHA256/384/512**. An IdP signing with RSA-SHA1 (or HMAC/DSA) is refused. Reconfigure the IdP to sign with SHA-256 or stronger. If a legacy IdP genuinely cannot, you can set `allow_sha1_fallback` (import-only; see §3) to accept RSA-SHA1; it logs a warning whenever honored. Prefer fixing the IdP.
- **Wrong / changed certificate.** Signature verification runs against the IdP certificate stored on the **Identity Providers → edit** screen. If the IdP rotated its signing certificate, verification will fail until you update the stored cert — see §2.7.
- **Clock skew.** Errors such as *"SAML assertion is not yet valid"* or *"…has expired (NotOnOrAfter exceeded)"* are usually clock drift between your server and the IdP, not signature problems. Open **Dashboard → General Settings → Clock Skew Tolerance** (`clock_skew`, default 120 seconds, range 0–600) and, if your clocks are loosely synchronized, raise it modestly. The better fix is to enable NTP on the WordPress host so the clocks agree.

### 2.4 InResponseTo / replay errors

**Symptom:** the Debug Log reports an `InResponseTo` mismatch, or a logout error such as *"LogoutResponse InResponseTo does not match any pending logout request (possible replay or expired request)."*

**Cause:** the plugin records each AuthnRequest/LogoutRequest ID in a replay store and requires the IdP's response to reference one of them; an ID is consumed once. Legitimate triggers for this error:

- **A stale or re-submitted response** — for example using the browser Back button to resend a SAML response, or refreshing the ACS POST. Start a fresh login; do not replay an old response.
- **IdP-initiated SSO** where the IdP sends an unsolicited assertion with no `InResponseTo`. Open Access SSO supports IdP-initiated SLO; for IdP-initiated *login*, prefer SP-initiated flow (start from your site's login button) so the request/response pair lines up.
- **A very slow round-trip** that outlived the request's TTL (derived from twice the clock skew, minimum 600 seconds). Retry the login; if it recurs, the clock skew may be too tight (§2.3).
- **Load-balanced / multi-server setups with an inconsistent object cache.** The replay store is database-backed with a transient fallback; ensure all app servers share the same database and a coherent cache so a request recorded on one node is visible to the node that receives the response.

### 2.5 First/last name or other attributes not populating

**Symptom:** users log in, but their first name, last name, display name, or a custom field stays empty.

**Cause:** the attribute names the IdP sends do not match the **Attribute Mapping** you configured (mappings are per-IdP).

**Fix:**

1. Run **Test Connection** (§1.3) for that IdP and read the returned attribute list. Note the *exact* attribute keys (they are often URIs such as `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname`, not friendly names).
2. Go to **Identity Providers → edit → Attribute Mapping** and map each WordPress field (email, first name, last name, display name, nickname, or custom user_meta) to the exact SAML attribute key from step 1.
3. Re-test. Note that **email** is special: by default the email is set at account creation and not changed on later logins unless **Allow IdP to Update User Email** (`allow_email_overwrite`) is on.

### 2.6 Roles not assigned (or the user gets the wrong role)

**Symptom:** SSO users all land on the default role, or are denied login, even though you wrote role rules.

**Causes and fixes:**

- **The rule does not match the attribute value.** Use **Test Connection** to see the real value of the attribute your rule keys on (for example `groups`). On the **Role Mapping** tab, confirm the rule's SAML attribute, match type (**exact / contains / regex**), and match value against that real value. Rules are evaluated in **priority order** (ascending); the first match wins. An invalid regex is dropped on save.
- **Admin-level role won't apply.** By design, role mapping will **not** grant a role with admin-level capabilities (`manage_options`, `edit_users`, …) unless **Allow Administrator-Level Roles via SSO** (`allow_privileged_roles`, Dashboard → General Settings) is on. With it off, a user who would map to such a role gets the default role instead. Granting admin via SSO is a deliberate decision — enable the setting only if you accept it; otherwise grant admin manually.
- **User is denied entirely.** If **Deny login if no rule matches** is enabled for that IdP (Role Mapping tab) and no rule matches, the user is refused (you will see `login_denied` in the Audit Log). Either add a matching rule, set a sensible **Default Role**, or turn off deny-unmapped.
- **Roles get overwritten / wiped.** By default each login overwrites the user's roles from the mapping. Turn on **Preserve existing roles (merge instead of overwrite)** on the Role Mapping tab if you assign some roles in WordPress and want SSO to add to them rather than replace them.

### 2.7 Certificate expired or rotated

**Symptom:** logins that worked suddenly fail signature verification, or you see an admin warning about pending certificates.

**Background:** Open Access SSO can monitor the IdP's metadata URL on a schedule and detect when the signing certificate changes, then apply your chosen **rotation strategy**. You can also **pin** the certificate so a silent change is refused.

**Fixes by configuration:**

- **Manual update.** If you manage the cert by hand, paste the IdP's new X.509 certificate on **Identity Providers → edit** and save. The fingerprint (SHA-256) is recomputed automatically.
- **Pinned certificate (`cert_pinned`).** When pinning is on, signature verification deliberately fails if the fingerprint changes — this is the protection working. Update (and re-approve) the new certificate to restore logins.
- **Rotation strategy.** Per IdP you can set `cert_rotation_strategy` to `manual`, `auto_trust` (adopt the new cert automatically — do **not** use on a pinned IdP), `grace_period` (trust old + new for `cert_grace_days`, default 7, range 1–90), or `require_approval`. With **require approval**, a newly detected cert is queued and an **admin-wide warning notice** appears ("N pending certificates awaiting approval for IdP …"); open the IdP edit screen and **Approve** the certificate to activate it.
- **Automatic check.** Set **Automatic Check** (`cert_rotation_cron`) to daily or weekly so rotations are detected before they break logins. A daily cron also promotes/expires grace-period certificates.

The recommended hardened posture is to **pin** the certificate and pair it with **require_approval** plus an automatic check, so a rotation notifies you instead of either silently breaking or silently being trusted.

### 2.8 "SAML Response exceeds the maximum allowed size"

**Symptom:** login fails immediately and the Debug Log shows *"SAML Response exceeds the maximum allowed size"* (or the equivalent for a LogoutRequest/LogoutResponse).

**Cause:** the plugin rejects any SAML message larger than **256 KB** before decoding it, as a denial-of-service guard. Legitimate assertions are far smaller, so this usually means the IdP is packing something unexpectedly large into the assertion — most often a very large number of `groups`/role claims.

**Fixes (in order of preference):**

1. **Trim the assertion at the IdP** — release only the groups/attributes this SP actually needs. This is almost always the correct fix and improves performance too.
2. **Raise the cap** with the `oasso_max_saml_message_bytes` filter if your IdP genuinely needs more headroom. In a small must-use plugin or your theme's `functions.php`:

   ```php
   // Raise the SAML message size cap to 512 KB (default is 256 KB).
   add_filter( 'oasso_max_saml_message_bytes', function () {
       return 512 * 1024;
   } );
   ```

   Raise it only as much as you need; the cap also bounds the inflate of redirect-binding messages, so keep it conservative.

### 2.9 Locked out by Force SSO (cannot reach wp-login)

**Symptom:** **Force SSO** or **Require Login for All Pages** is on, the IdP is down or misconfigured, and you cannot reach the normal login form.

**Recovery, in order of reliability:**

1. **Emergency constant (most reliable).** Add to `wp-config.php`:

   ```php
   define( 'OASSO_BYPASS', true );
   ```

   While defined and truthy, forced SSO and the plugin's access gates are bypassed, so you can log in with a normal WordPress username/password. Remove the line after fixing the configuration. This works even if the database-stored bypass key is unavailable.

2. **Bypass key via URL.** If you set a **Bypass Secret Key** (`bypass_secret_key`, minimum 24 characters; Dashboard → General Settings) *before* the lockout, append it to any URL:

   ```
   https://example.com/wp-login.php?oasso_bypass_key=YOUR-SECRET-KEY
   ```

   A correct key sets a short-lived, HMAC-signed `oasso_bypass` cookie that carries the bypass for the rest of the session. Failed attempts are rate-limited per IP (20 per 15 minutes), so set a long, random key. Because the key must be configured beforehand, always set it **before** enabling Force SSO.

### 2.10 Restricted media is still reachable, or restricted content appears in REST/sitemap

These are content-restriction behaviors that surprise admins. Here is the **current behavior** precisely:

- **REST API, feeds, oEmbed — gated.** When the Access Control (page restriction) module is on, restricted posts/pages are filtered out of REST responses, RSS/Atom feeds, and oEmbed output for users who lack access. Restricting a post does protect its content on those delivery paths.
- **XML sitemaps — NOT gated.** The plugin does not filter the core WordPress XML sitemaps. A restricted post's **URL** may still appear in `wp-sitemap.xml` even though its **content** is protected everywhere above. If a URL must be entirely hidden, exclude it from the sitemap separately (via a sitemap/SEO plugin or `wp_sitemaps_*` filters) — restriction controls access to the content, not its listing in the sitemap.
- **Media / file restriction — proxy model.** With the Media/File Restriction module on, the plugin rewrites protected attachment URLs to a proxy endpoint (`/oasso-file/{id}`) that enforces access (admins always pass; bypass methods and bypass URLs are honored; otherwise the user must be logged in, meet the SSO-only requirement if set, and hold an allowed role).

  Since 2.4.0, files attached to a restricted page are physically moved out of the
  public uploads folder ("relocation"), so the old direct URL returns 404 for
  everyone and the bytes are only reachable through the access-checked
  `/oasso-file/` gateway. Two things to know: (1) files that were already
  protected before 2.4.0 stay at their public URLs until you run "Relocate
  existing protected media" on the Access Control page; (2) after relocating or
  restoring, purge your page cache/CDN — cached HTML still references the old
  URLs and will show broken images until it refreshes. If the plugin is
  deactivated (or the Media module is turned off), relocated files are
  unreachable — but not exposed — until you re-enable it or restore them first.

  For defense in depth:
  - Put the files in the **protected directory** (`wp-content/uploads/oasso-protected/`). Files there are served only through the proxy. Set the **Allowed Roles (Protected Directory)** (`media_protected_dir_roles`) on the Access Control tab (empty = any logged-in user). Saving (re)creates the directory.
  - At the web-server level, deny direct HTTP access to the protected directory (and to any uploads you want gated) so only the PHP proxy can read them. The plugin enforces access in PHP; it cannot prevent the web server from serving a file it is configured to serve.
  - Note: the Media/File Restriction module expects the **Access Control** (page restriction) module to also be enabled; an admin notice reminds you if it is not.

---

## 3. Import-only escape hatches

A few relaxations have **no settings-UI checkbox** by design, because they weaken security. They are recognized only by the configuration **import** sanitizer, so you set them by importing a config JSON (Import / Export tab) that includes the key, or via a filter. Each writes a warning to the Debug Log whenever it is actually honored:

- `allow_sha1_fallback` (default off) — accept RSA-SHA1 SAML signatures (see §2.3).
- `allow_legacy_decryption_algorithms` (default off) — accept RSA-1.5 key transport and 3DES data encryption (see §2.2).

Prefer fixing the IdP over enabling either of these. Re-export your config to confirm what is currently set (secrets are omitted from a non-secret export).

---

## 4. What to capture before asking for help

When you open a support request (or a Codeberg issue), include the following. It lets a maintainer diagnose without a second round-trip — and **never** paste secrets.

- **Plugin version** (from the Plugins screen; this guide assumes 2.1.4+) and **WordPress + PHP versions**.
- **Which IdP** (Entra ID, Okta, NetIQ Access Manager, Keycloak, etc.) and which **binding** (Redirect or POST) for SSO/SLO.
- **What you did and what happened** — the exact step, the on-screen error, and whether it ever worked (for example "broke after upgrading from 2.0.x").
- **Debug Log lines.** Enable `debug_mode`, reproduce the failure once, then copy the relevant rows from the **Debug Log** tab — especially the latest `acs_received` and `response_error` entries and the expanded **Context** for the failure. Include the **Time (UTC)** and **Event** columns.
- **Audit Log row** for the attempt if relevant (`login_failed` / `login_denied`), which carries the IdP slug and outcome.
- **Test Connection result** — the returned **attribute keys** (you usually only need the keys/structure, not the live values) so mapping/role problems can be reproduced.
- **Your relevant settings** — `require_audience`, `require_assertion_expiry`, `clock_skew`, the IdP's rotation strategy/pinning, and whether either import-only escape hatch is set. The **Import / Export** tab can export your config **without** secrets — do that, not a full export.

**Do NOT include**, in logs, exports, or screenshots:

- The **SP private key** or SP encryption key (encrypted at rest; never appears in a non-secret export — keep it that way).
- The **bypass secret key** (`bypass_secret_key`) or any `oasso_bypass` cookie value.
- A **full SAML Response/assertion** containing live personal data — redact attribute *values* (names, emails, group lists) and IP addresses; the attribute *keys* and the error message are what matter.
- WordPress salts/keys from `wp-config.php`.

---

## Reference

- Plugin slug / text domain: `open-access-sso` · Option prefix: `oasso_` · Constant prefix: `OASSO_`
- License: GPLv2 or later
- Source: <https://codeberg.org/idgold/open-access-sso>
- Related docs: [Identity Provider Setup](identity-provider-setup.md) · [Security and Hardening](security-and-hardening.md)
- Bundled runtime dependencies (both MIT): `robrichards/xmlseclibs`, `phpseclib/phpseclib`

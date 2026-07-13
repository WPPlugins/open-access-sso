# Security and Hardening Guide

This guide is for security-conscious WordPress administrators running **Open Access SSO** (version 2.1.4 and later). It describes the protections the plugin enforces by default, the security-relevant settings you can adjust, a recommended hardened configuration, and how to recover access if you lock yourself out.

The plugin is privacy-first: it sends **no** telemetry, analytics, or phone-home traffic and loads **no** external CDN assets. The only outbound HTTP requests are the admin-initiated IdP-metadata fetch (XML by URL) and the opt-in per-IdP certificate-rotation cron that re-fetches that same metadata URL. All configuration is stored in `wp_options`; the SP private keys are encrypted at rest.

---

## 1. Built-in protections (always on)

These behaviors are enforced automatically and require no configuration. They apply to every SAML message the plugin processes at its public endpoints (the ACS and SLO URLs).

### Signature verification and the RSA algorithm allowlist
Every SAML Response/assertion (and signed logout message) must carry a valid XML signature from the configured IdP certificate. The plugin accepts **only** RSA-SHA256, RSA-SHA384, and RSA-SHA512 signatures. RSA-SHA1 is refused unless you explicitly opt in (see `allow_sha1_fallback` below). This holds for both the HTTP-POST and HTTP-Redirect bindings.

### Mandatory assertion Issuer
The assertion must contain an `Issuer`, and it is matched against the configured IdP Entity ID. An assertion with a missing or mismatched issuer is rejected.

### AudienceRestriction enforcement
By default, the assertion must contain an `AudienceRestriction` that names this site's SP Entity ID. This prevents an assertion minted for a different service from being replayed against your site. Controlled by `require_audience` (default on).

### Assertion-expiry enforcement
By default, the assertion must carry an enforceable expiry (a `NotOnOrAfter` in its `Conditions` or `SubjectConfirmationData`). Assertions with no expiry window are rejected so they cannot be replayed indefinitely. Controlled by `require_assertion_expiry` (default on).

### Replay protection
Each Response's `InResponseTo` / message ID is recorded in a database-backed replay store (with a legacy transient fallback) so a captured assertion cannot be submitted twice. A daily cron (`oasso_cleanup_replay_cache`) prunes expired entries. Clock-skew tolerance for timestamp checks is configurable (default 120 seconds, clamped 0–600).

### XML-DoS / DOCTYPE rejection, size cap, and bounded inflate
All IdP-supplied XML is parsed through a hardened routine that **rejects any DOCTYPE/DTD** (checked both by byte-scan and after parsing). This blocks internal-entity-expansion ("billion laughs") denial-of-service attacks (CWE-776) on top of WordPress/libxml's XXE and no-network defenses. In addition:
- Incoming SAML messages are subject to a **256 KB size cap** (checked before base64-decode; filterable via `oasso_max_saml_message_bytes`).
- Redirect-binding payloads are inflated with a **bounded DEFLATE** routine to stop decompression bombs (CWE-409).

### Encrypted-assertion decryption allowlist
For IdPs that encrypt assertions or NameIDs, the plugin restricts decryption to safe algorithms: **RSA-OAEP** key transport (with SHA-1/256/384/512 digests, including the SHA-256 digest used by NetIQ Access Manager and other modern IdPs) and **AES-CBC/GCM** data ciphers. Weak legacy algorithms — RSA-1.5 key transport and 3DES — are refused unless you explicitly opt in (see `allow_legacy_decryption_algorithms`).

### At-rest encryption of SP private keys
The SP signing key (`sp_private_key`) and the optional separate SP encryption key (`sp_encryption_private_key`) are AES-encrypted inside the `oasso_settings` option, keyed to your WordPress `AUTH_KEY` salt. The IdP's public certificate is intentionally not encrypted. If your WordPress salts are rotated, decryption fails closed: the affected key field surfaces as empty and an admin notice is shown, rather than leaking or mis-using a key.

### Admin XSS and CSV-injection hardening
Inline JSON emitted into admin pages is escaped to prevent stored cross-site scripting from attacker-controlled SAML values. Audit-log CSV exports neutralize spreadsheet formula-injection (cells beginning with `=`, `+`, `-`, `@`, etc.) so an exported log cannot execute formulas when opened in a spreadsheet program.

### Bypass-key brute-force protection
Failed emergency bypass-key attempts are rate-limited per IP address (20 attempts per 15-minute window). The plugin also refuses to save a bypass key shorter than 24 characters.

---

## 2. Security-relevant settings

The settings below are the ones that affect your security posture. Settings exposed in the admin UI are noted with their tab; a small number of escape-hatches are **import-only** (see section 2.7).

### 2.1 `require_audience` — default ON
**Service Provider tab.** When on, an assertion without an `AudienceRestriction` naming this SP, or with the wrong audience, is rejected.

**When to disable:** only if you have a non-conforming IdP that genuinely cannot emit an `AudienceRestriction` for this SP, and you accept the increased replay surface. Re-enable it as soon as the IdP is fixed. Leaving it on is strongly recommended.

### 2.2 `require_assertion_expiry` — default ON
**Service Provider tab.** When on, an assertion that carries no enforceable expiry is rejected. Keep this on. Disable only for a non-conforming IdP that omits expiry, and treat that as a temporary measure.

### 2.3 `allow_sha1_fallback` — default OFF (import-only)
Re-enables acceptance of **RSA-SHA1** SAML signatures (both bindings).

**Risk:** SHA-1 is cryptographically weak and deprecated for signatures. Enabling this widens the attack surface against signature forgery. Leave it off. If a legacy IdP only signs with SHA-1, the correct fix is to reconfigure the IdP to SHA-256, not to relax the SP. When this flag is honored, the plugin writes a warning to the debug log.

### 2.4 `allow_legacy_decryption_algorithms` — default OFF (import-only)
Re-enables **RSA-1.5** key transport and **3DES** data encryption during assertion/NameID decryption.

**Risk:** RSA-1.5 (PKCS#1 v1.5) key transport is vulnerable to padding-oracle (Bleichenbacher-style) attacks, and 3DES is obsolete. Leave it off; require your IdP to use RSA-OAEP + AES-GCM/CBC. When this flag is honored, the plugin writes a warning to the debug log.

### 2.5 `allow_privileged_roles` — default OFF
**Dashboard tab → General Settings.** When off, SSO role mapping will **not** assign any role that carries admin-level capabilities (such as `manage_options` or `edit_users`); a user who would otherwise map to such a role receives the default role instead.

**Why keep it off:** this prevents a compromised, misconfigured, or hostile IdP from minting WordPress administrators by asserting the right group/attribute value. Administrator access should be granted deliberately inside WordPress, not driven by IdP attributes. Only enable this if you fully trust the IdP to govern admin membership and you understand that an IdP compromise then becomes a full WordPress-admin compromise.

### 2.6 Certificate pinning and rotation strategies
**Identity Providers → (edit an IdP).**

- **Certificate pinning** (`cert_pinned`, "Pin this certificate"): when enabled, signature verification fails if the IdP certificate's fingerprint (SHA-256) changes from the pinned value. This defends against an attacker substituting a different signing certificate.
- **Rotation strategy** (`cert_rotation_strategy`) governs what the optional daily/weekly rotation cron does when it detects a new certificate at the IdP metadata URL:
  - `manual` (default) — detect only; you replace the certificate by hand.
  - `require_approval` — the new certificate is queued as "pending"; an admin-wide warning notice appears until you approve or reject it. Nothing is trusted automatically.
  - `grace_period` — the new certificate is added alongside the current one and **both** are trusted for a configurable window (`cert_grace_days`, 1–90, default 7), giving the IdP time to complete its rollover.
  - `auto_trust` — the new certificate is adopted automatically with no approval step.

**Important caveat:** `auto_trust` **self-updates the stored certificate**, including for a pinned IdP. That means a pinned IdP combined with `auto_trust` will silently replace the pinned fingerprint with whatever the metadata URL currently serves — which undermines the point of pinning. For any IdP where you have enabled pinning, use **`require_approval`** (or `grace_period` if you need automatic overlap), not `auto_trust`. Reserve `auto_trust` for IdPs you do not pin and whose metadata URL you fully trust over TLS.

### 2.7 Account linking: `link_existing_by_email` and `allow_email_overwrite`
**Dashboard tab → General Settings.** Both default OFF, and both are conservative on purpose.

- `link_existing_by_email` — when on, a first-time SSO user is matched to an existing WordPress account by email address. **Account-takeover consideration:** a compromised or untrusted IdP could assert a victim's email and claim their account. The plugin already refuses to link by email when the target account is already bound to a different SSO identity, and it **never** links to an account holding admin capability (`manage_options`); these are defense-in-depth guards. Even so, only enable email linking if you trust the IdP to assert email addresses honestly. Leave it off if SSO users should always get fresh accounts.
- `allow_email_overwrite` — when on, later SSO logins may update the WordPress `user_email` from the IdP. When off (default), the email is locked at account creation. **Account-takeover consideration:** enabling overwrite lets the IdP change a user's email after the fact, which can affect password-reset routing and email-based recovery for that account. Keep it off unless you specifically need the IdP to be authoritative for email on every login.

### 2.8 Force SSO and emergency bypass
**Dashboard tab → General Settings** (`force_sso`) and **Access Control tab** (`require_login_all_pages`). These redirect unauthenticated users to the IdP. They are powerful — a misconfigured IdP can lock everyone (including you) out of the login form — so always configure the bypass key (`bypass_secret_key`) before turning them on, and keep the `OASSO_BYPASS` constant in mind for emergencies. See section 4.

---

## 3. Recommended hardened configuration

Use this checklist for a high-assurance deployment:

- [ ] **Signatures:** leave `allow_sha1_fallback` **off**. Require the IdP to sign with RSA-SHA256 or stronger.
- [ ] **Encryption (if used):** leave `allow_legacy_decryption_algorithms` **off**. Require RSA-OAEP key transport + AES-GCM/CBC.
- [ ] **Audience:** keep `require_audience` **on**.
- [ ] **Expiry:** keep `require_assertion_expiry` **on**.
- [ ] **Privileged roles:** keep `allow_privileged_roles` **off**; grant WordPress admin manually.
- [ ] **Role mapping:** set a conservative **default role** (for example, Subscriber), and enable **"Deny login if no rule matches"** for IdPs where only mapped users should ever be admitted.
- [ ] **Certificate pinning:** **pin** the IdP certificate, and pair pinning with the **`require_approval`** rotation strategy (never `auto_trust` on a pinned IdP). Configure an automatic check (daily/weekly) so you are notified of rotations.
- [ ] **Account linking:** leave `link_existing_by_email` **off** unless you trust the IdP's email assertions; leave `allow_email_overwrite` **off** unless the IdP must own email.
- [ ] **Clock skew:** keep tolerance tight (the default 120 seconds is reasonable; lower it only if your clocks are well synchronized).
- [ ] **Bypass key:** set a strong `bypass_secret_key` of at least 24 characters (the plugin enforces this minimum) before enabling Force SSO or "Require Login for All Pages".
- [ ] **Transport:** serve the whole site over HTTPS so the bypass cookie is set with the secure flag and SAML messages are not exposed in transit.
- [ ] **Audit log:** enable the **Audit Log** module and set a retention period that meets your needs; review the log periodically and export it (CSV export is formula-injection-safe).
- [ ] **WordPress salts:** remember that rotating `AUTH_KEY`/salts will make the encrypted SP keys undecryptable (fail-closed). If you rotate salts, re-enter the SP private key(s) afterward.

---

## 4. Emergency access / lockout recovery

If Force SSO or "Require Login for All Pages" is on and your IdP becomes unreachable or misconfigured, use one of these to regain access without the IdP:

1. **`OASSO_BYPASS` constant (most reliable).** Add this line to `wp-config.php`:
   ```php
   define( 'OASSO_BYPASS', true );
   ```
   While defined and truthy, forced SSO and the plugin's access gates are bypassed, so you can reach `wp-login.php` and `wp-admin` with a normal WordPress username/password. Remove the line once you have fixed the configuration.

2. **Bypass key via URL.** If you set a **Bypass Secret Key** (`bypass_secret_key`, minimum 24 characters) under Dashboard → General Settings, append it to any URL:
   ```
   https://example.com/wp-login.php?oasso_bypass_key=YOUR-SECRET-KEY
   ```
   A correct key sets a short-lived, HMAC-signed `oasso_bypass` cookie (HMAC-keyed to your `AUTH_KEY` salt; secure flag on HTTPS) that carries the bypass for the rest of the session. Failed attempts are rate-limited per IP (20 per 15 minutes), so brute-forcing the key is impractical — but choose a long, random key regardless.

**Recommendation:** configure the bypass key **before** you enable Force SSO, and keep the `wp-config.php` approach documented for your operations team as the guaranteed fallback (it works even if the database-stored key is unavailable).

---

## Protected media relocation (2.4.0+)

When a page with attached media is restricted, the plugin moves each
attachment's files (original, every resized variant, and image-editor backups)
into `uploads/oasso-private/<random-128-bit-directory>/`. WordPress's own
records keep the file's ORIGINAL path — the private location is resolved only
while the plugin is active. This is deliberate: if the plugin is off, pages
emit the old (now dead) URL rather than the secret one, so a deactivation can
never expose the private path. On Apache the private directory is additionally
denied by `.htaccess`; on servers that ignore `.htaccess` (nginx), the
unguessable directory name plus the gateway is the control — and note that
files placed MANUALLY in `uploads/oasso-protected/` are NOT shielded from
direct URL access on such servers (use the Media Library + page restriction
instead). Every relocation, restore, and failure is recorded in the audit log.

---

## Reference

- Plugin slug / text domain: `open-access-sso` · Option prefix: `oasso_` · Constant prefix: `OASSO_`
- License: GPLv2 or later
- Source: <https://codeberg.org/idgold/open-access-sso>
- Bundled runtime dependencies (both MIT): `robrichards/xmlseclibs`, `phpseclib/phpseclib`

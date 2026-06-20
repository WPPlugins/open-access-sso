# Identity Provider Setup Guide

This guide explains how to connect an Identity Provider (IdP) to Open Access SSO so
your users can log in to WordPress with their existing organizational accounts.

Open Access SSO is a SAML 2.0 **Service Provider (SP)**. It works with any standards
compliant SAML 2.0 IdP. This guide gives concrete steps for the most common ones —
Microsoft Entra ID (Azure AD), Okta, NetIQ Access Manager (now OpenText), and Keycloak —
followed by a generic fallback that applies to every other IdP (Google Workspace,
OneLogin, Auth0, ADFS, Shibboleth, SimpleSAMLphp, PingFederate, and so on).

---

## The general flow

Connecting any IdP follows the same five steps. The IdP-side wording differs from
product to product, but the data you exchange is always the same.

1. **Add the IdP in the plugin.** In WordPress admin, go to
   **Open Access SSO → Identity Providers → Add New**. You can either import the IdP's
   metadata (XML file or URL) to auto-fill most fields, or enter them by hand.
2. **Give the IdP your SP details.** Open the **Service Provider** tab and copy the
   Entity ID, ACS URL, SLO URL, and/or the full SP metadata XML. Register these at the
   IdP as a new application / trust.
3. **Bring the IdP's details back into the plugin.** Copy the IdP's Entity ID, Sign-On
   URL, Logout URL, and signing certificate into the IdP record (or let metadata import
   fill them).
4. **Map attributes and roles.** Tell the plugin which SAML attributes carry the user's
   email, name, and group membership, and (optionally) how groups map to WordPress
   roles.
5. **Test.** Use the per-IdP **Test Connection** button on the Identity Providers list to
   run a real login round-trip before turning SSO on for everyone.

---

## Your Service Provider (SP) details

These are the values the IdP needs in order to trust your site. You will find all of
them on the **Open Access SSO → Service Provider** tab, each with a copy button, plus a
full **Metadata XML** box you can paste straight into an IdP that accepts SP metadata.

| What the IdP calls it | Value in Open Access SSO |
|---|---|
| **Entity ID** / Audience URI / SP Identifier | `https://your-site.example/` (your site's home URL with a trailing slash) |
| **ACS URL** / Reply URL / Assertion Consumer Service | `https://your-site.example/?oasso_acs=1` |
| **SLO URL** / Logout URL / Single Logout Service | `https://your-site.example/?oasso_slo=1` |

Notes:

- The **Entity ID is your site home URL**, e.g. `https://example.com/`. It is shown
  read-only on the Service Provider tab — you do not type it in.
- The **ACS endpoint** receives the SAML Response after login. It is the query string
  `?oasso_acs=1` on your home URL; there is no separate path or page.
- The **SLO endpoint** handles both IdP-initiated logout and the response to an
  SP-initiated logout. It is `?oasso_slo=1` on your home URL.
- There is **no separate metadata download URL** — the SP metadata is the XML in the
  textarea on the Service Provider tab. Copy it from there.

### SP signing and encryption keys (optional, but required by some IdPs)

Some IdPs require the SP to **sign its login requests**, and some **encrypt their
assertions**. Both need an SP key pair. On the **Service Provider** tab:

- Paste an **SP Certificate (X.509)** and the matching **SP Private Key** (PEM format).
  The plugin verifies the pair matches and stores the private key **encrypted at rest**.
- Tick **Sign Outgoing Requests** if the IdP requires signed AuthnRequests. This is
  reflected as `AuthnRequestsSigned="true"` in your SP metadata.
- For encrypted assertions, the same key pair is used to decrypt by default. You may
  optionally supply a **separate** SP Encryption Certificate and Encryption Private Key.

When an SP certificate is set, the SP metadata advertises both signing and encryption
key descriptors and the algorithms the plugin accepts (RSA-OAEP key transport, and
AES-128/256 in GCM and CBC modes). Assertions are always required to be signed
(`WantAssertionsSigned="true"`).

### Security defaults worth knowing before you start

These are on by default and you usually should keep them on. If a specific IdP fails
during testing with an audience or expiry error, the Service Provider tab lets you
relax them per the on-screen guidance:

- **Require Audience Restriction** — the assertion must name your SP Entity ID as its
  audience.
- **Require Assertion Expiry** — the assertion must carry an expiry timestamp.
- Signatures must use RSA-SHA256/384/512 (SHA-1 is rejected). Encrypted assertions must
  use RSA-OAEP key transport with AES-CBC/GCM data encryption.

---

## 1. Microsoft Entra ID (Azure AD)

**In Entra ID:**

1. Go to **Identity → Applications → Enterprise applications → New application →
   Create your own application**, choose **Integrate any other application
   (Non-gallery)**.
2. Open the app, then **Single sign-on → SAML**.
3. Under **Basic SAML Configuration**, set:
   - **Identifier (Entity ID)** = your SP Entity ID (`https://your-site.example/`)
   - **Reply URL (ACS)** = `https://your-site.example/?oasso_acs=1`
   - **Logout URL** = `https://your-site.example/?oasso_slo=1`
4. Under **SAML Certificates**, download the **Certificate (Base64)** — this is the IdP
   signing certificate.
5. From **Set up <app name>**, copy the **Login URL** (SSO URL), **Logout URL**, and
   **Microsoft Entra Identifier** (the IdP Entity ID). You can also copy the **App
   Federation Metadata Url** to import instead.
6. Assign users/groups to the app so they are allowed to sign in.

**Typical claims Entra ID emits** (these are the SAML attribute names you map in the
plugin — they are the plugin's built-in defaults, so a fresh IdP often needs no manual
attribute mapping):

- Email: `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`
- First name: `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname`
- Last name: `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname`
- Groups (if you add the optional groups claim): `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`

**In Open Access SSO:** Identity Providers → Add New. Either paste the **App Federation
Metadata Url** into **Metadata URL** and import, or enter Entity ID, SSO URL, SLO URL,
and the Base64 certificate manually. Entra ID uses the **HTTP-Redirect** binding for
SSO, which is the default.

---

## 2. Okta

**In Okta (Admin Console):**

1. Go to **Applications → Applications → Create App Integration → SAML 2.0**.
2. On the **Configure SAML** step:
   - **Single sign-on URL** = `https://your-site.example/?oasso_acs=1` (leave "Use this
     for Recipient and Destination" checked).
   - **Audience URI (SP Entity ID)** = `https://your-site.example/`
   - Optionally set a **Single Logout** URL = `https://your-site.example/?oasso_slo=1`.
3. Add **Attribute Statements** for the values you want, for example:
   - `email` → `user.email`
   - `firstName` → `user.firstName`
   - `lastName` → `user.lastName`
   - And a **Group Attribute Statement** named `groups` if you want role mapping.
4. Finish the wizard, then on the app's **Sign On** tab open **View SAML setup
   instructions** (or **Identity Provider metadata**). From there copy the
   **Identity Provider Single Sign-On URL** (SSO URL), the **Identity Provider Issuer**
   (IdP Entity ID), and the **X.509 Certificate**. The metadata link can be imported
   directly.
5. Assign people/groups to the app.

**Typical attribute names Okta emits:** whatever you named them in the Attribute
Statements above — commonly `email`, `firstName`, `lastName`, and `groups`. Because Okta
uses short names rather than the Microsoft claim URIs, set up the matching rows on the
plugin's Attribute Mapping after connecting.

**In Open Access SSO:** Identity Providers → Add New. Import Okta's metadata URL, or
enter Entity ID / SSO URL / certificate manually. Okta defaults to the HTTP-Redirect
binding.

---

## 3. NetIQ Access Manager (now OpenText)

> The SAML IdP is **NetIQ Access Manager** (now part of OpenText) — specifically its
> *Identity Server* component. *NetIQ Identity Manager (IDM)* is a separate provisioning
> product, **not** a SAML IdP; don't confuse the two.

NetIQ Access Manager deployments commonly require **signed AuthnRequests** and may **encrypt the
assertion**. Open Access SSO supports both, including RSA-OAEP key transport with a
**SHA-256** digest, which modern NetIQ Access Manager configurations use.

**Before you start, in Open Access SSO:** on the **Service Provider** tab, paste an SP
Certificate and SP Private Key, and tick **Sign Outgoing Requests**. If NetIQ encrypts
assertions, the same key pair decrypts them by default (or supply a separate encryption
cert/key). Copy your SP metadata XML from the same tab.

**In NetIQ:**

1. In the Administration Console, create a new **SAML 2.0 Service Provider** trust under
   the Identity Server cluster (Devices → Identity Servers → Edit → SAML 2.0 → New →
   Service Provider).
2. Import the SP by uploading the **SP metadata XML** you copied, or by entering the
   Entity ID (`https://your-site.example/`) and the ACS endpoint
   (`https://your-site.example/?oasso_acs=1`) manually.
3. Configure the trust to **require signed authentication requests** (this matches the
   plugin's signing). Confirm the SP signing certificate from your metadata is trusted.
4. If you want encrypted assertions, enable assertion encryption for this trust using
   the SP encryption certificate from your metadata; ensure the key transport is
   **RSA-OAEP** (SHA-256 is supported by the plugin) with an AES (CBC or GCM) data
   cipher.
5. Configure the attribute set the trust sends (see below), then export the **Identity
   Server / IdP metadata** (or note its metadata URL) so you can import it into the
   plugin. From it you will get the IdP Entity ID, SSO URL, SLO URL, and signing
   certificate.

**Typical attributes NetIQ emits:** these are configurable in the NetIQ attribute set.
LDAP-backed deployments often send `mail` (email), `givenName`, `sn` (surname), and a
group/role attribute such as `groupMembership` or a custom `roles` attribute. Map these
on the plugin's Attribute Mapping (and Role Mapping) after connecting.

**In Open Access SSO:** Identity Providers → Add New. Import the NetIQ Identity Server
metadata, or enter the values manually. Set the SSO/SLO bindings to match the NetIQ
trust (Redirect or POST).

---

## 4. Keycloak

**In Keycloak (Admin Console):**

1. Select your realm, go to **Clients → Create client**, choose **Client type: SAML**.
2. Set **Client ID** = your SP Entity ID (`https://your-site.example/`). The Client ID
   is the SAML Entity ID Keycloak expects.
3. Save, then under the client's **Settings**:
   - **Valid redirect URIs** = `https://your-site.example/?oasso_acs=1`
   - **Master SAML Processing URL** (or the ACS line in **Fine Grain SAML Endpoint
     Configuration**) = `https://your-site.example/?oasso_acs=1`
   - Set the **Logout Service** (Redirect/POST) to `https://your-site.example/?oasso_slo=1`.
   - The simplest route is to import the SP metadata XML: on the client **import**
     option, upload the SP metadata from the plugin's Service Provider tab.
4. Under **Client scopes** / **Mappers**, add mappers so the assertion carries email,
   first name, last name, and group membership.
5. Get the IdP details: visit the realm's SAML metadata at
   `https://<keycloak-host>/realms/<realm>/protocol/saml/descriptor`. From it you get
   the IdP Entity ID (`https://<keycloak-host>/realms/<realm>`), the SSO/SLO endpoint
   (`.../protocol/saml`), and the realm signing certificate.

**Typical attribute names Keycloak emits:** whatever your mappers are named. Common
choices are `email`, `firstName` / `givenName`, `lastName` / `surname`, and a `roles` or
`groups` attribute. Configure the matching rows on the plugin's Attribute Mapping after
connecting.

**In Open Access SSO:** Identity Providers → Add New. Paste the realm descriptor URL
into **Metadata URL** and import, or enter Entity ID / SSO URL / certificate manually.

---

## 5. Generic SAML 2.0 IdP

Any SAML 2.0 IdP (Google Workspace, OneLogin, Auth0, ADFS, Shibboleth, SimpleSAMLphp,
PingFederate, and others) connects with the same exchange.

**Give the IdP these SP values** (from the Service Provider tab):

- **Entity ID / Audience** = `https://your-site.example/`
- **ACS / Reply URL** = `https://your-site.example/?oasso_acs=1`
- **Single Logout URL** = `https://your-site.example/?oasso_slo=1`
- If the IdP accepts SP metadata, paste the **Metadata XML** from the Service Provider
  tab instead of entering each field.
- If the IdP requires signed requests or encrypts assertions, configure the SP key pair
  and tick **Sign Outgoing Requests** as described in
  [SP signing and encryption keys](#sp-signing-and-encryption-keys-optional-but-required-by-some-idps).

**Collect these from the IdP and add them in Identity Providers → Add New:**

- **Entity ID** of the IdP — matched against the assertion's Issuer.
- **SSO URL** — the IdP's Single Sign-On endpoint.
- **SLO URL** — the IdP's Single Logout endpoint (optional).
- **X.509 Certificate** — the IdP's signing certificate (paste the PEM, or import it
  from the metadata).
- **SSO / SLO Binding** — set **HTTP-Redirect** or **HTTP-POST** to match the IdP
  (Redirect is the default and the most common).
- **NameID Format** — Email Address (default), Persistent, Transient, Unspecified, or
  Windows Domain Qualified Name, to match what the IdP sends.

If the IdP publishes a metadata URL or XML file, use **Import from Metadata** on the Add
New screen — it auto-fills the Entity ID, SSO/SLO URLs, and certificate for you.

**Certificate handling (optional):** after the certificate is set, the plugin shows its
SHA-256 fingerprint. You can **Pin** the certificate (signature verification then fails
if the fingerprint ever changes) and configure a **Rotation Strategy** (Manual, Auto
Trust, Grace Period, or Require Approval) with an optional daily/weekly metadata
**Automatic Check** so you are warned before an IdP certificate rollover breaks logins.

---

## Attribute and role mapping after connecting

Once the trust is established, tell the plugin what the IdP's attributes mean.

- **Attribute Mapping** (Identity Providers → edit your IdP → Attribute Mapping
  section): map each SAML attribute name to a WordPress user field — `user_email`,
  `first_name`, `last_name`, `display_name`, `nickname`, and others — or to arbitrary
  user meta. If you leave it unconfigured, the plugin falls back to the Microsoft claim
  URIs for email, first name, and last name, which is why Entra ID often works with no
  manual mapping. For other IdPs, add rows that match the attribute names they emit.

- **Role Mapping** (Role Mapping tab): set a **Default Role**, and add ordered rules
  that match a SAML attribute value (exact / contains / regex) to a WordPress role —
  for example, a `groups` value containing `staff` maps to `editor`. You can also deny
  login when no rule matches, and choose whether to preserve a user's existing roles or
  overwrite them on each login. Assigning administrator-level roles via SSO is blocked
  unless explicitly enabled in General Settings.

---

## Verifying with Test Connection

Before enabling Force SSO or pointing users at the IdP, verify the round-trip.

1. Go to **Open Access SSO → Identity Providers**.
2. Click **Test Connection** on the IdP's row. The plugin runs a real SAML login
   round-trip and shows the result inline under **Test Results**, including the parsed
   SAML attributes it received.
3. If the test fails, the result explains where — common causes are a mismatched Entity
   ID/Audience, a wrong or expired IdP certificate, a binding mismatch (Redirect vs.
   POST), or the IdP omitting a required audience/expiry (relax those on the Service
   Provider tab per the on-screen guidance only if necessary).
4. You can also test the front-end button directly: visiting
   `https://your-site.example/?oasso_sso=1&idp=<slug>` starts login at that IdP. When
   more than one IdP is enabled, the login screen shows a chooser, and `?idp=<slug>`
   selects a specific one.

Keep an emergency way back in while testing Force SSO: define
`OASSO_BYPASS` to `true` in `wp-config.php`, or set a Bypass Secret Key (24+ characters)
in General Settings and append `?oasso_bypass_key=YOUR_KEY` to a login URL.

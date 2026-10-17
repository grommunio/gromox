This example registers a custom OAuth provider for Thunderbird's built-in
IMAP and Exchange Web Services (EWS) accounts through the supported
`oauth_provider` manifest API. Replace every example hostname and provider URL
before packaging the manifest as an XPI (a ZIP with `manifest.json` at its root).
Include the actual IMAP, EWS and authenticated Autodiscover hostnames.
Administrators can deploy the extension centrally.

Use the command line interface (CLI) recipe in `doc/oidc-keycloak.rst` with
`WITH_THUNDERBIRD=true`. It creates a separate public `gromox-thunderbird`
client with authorization code flow, S256 Proof Key for Code Exchange (PKCE),
the exact `https://localhost` redirect, and password/implicit grants disabled.
The example uses Thunderbird's embedded authentication window. For the system
browser, follow Thunderbird's HTTP loopback redirect requirements and update
the Keycloak registration accordingly. Thunderbird communicates directly with
Keycloak. It does not use Outlook's Active Directory Federation Services
(AD FS) compatibility bridge.

The provider requests `openid profile email gromox_imap gromox_mapi
offline_access`, the same list as the provider that gromox-http generates at
`/oidc/thunderbird.xpi`. The two custom scopes issue access token audiences
`gromox-imap` and `gromox-mapi`. `offline_access` asks Keycloak for an offline
session, so that token refresh keeps working after the realm's regular single
sign-on (SSO) session has expired.
The resulting token intentionally grants both protocol audiences, subject to
local mailbox privileges. The HTTP audience covers EWS as well as MAPI/HTTP.
For a deployment using only one protocol, remove the other custom scope from
the provider configuration and the client's optional Keycloak scopes.

Set a protected canonical mailbox claim (`preferred_username` in the recipe)
and match the accepted audience on each daemon. For IMAP, enable TLS and
`imap_auth_oidc = true`. For EWS, enable the HTTP bearer policy with
`http_auth_outlook = mixed` or `oidc`. Despite its name this switch also governs
`/EWS/Exchange.asmx`.

Install the provider before account creation. For built-in EWS, add an email
account, choose manual Microsoft Exchange/EWS configuration, enter
`https://mail.example.com/EWS/Exchange.asmx`, use the full canonical mailbox
address as the username, and select OAuth2. Select EWS rather than Microsoft
Graph or a third-party Exchange implementation. If an account already has
explicit Microsoft OAuth overrides, remove those overrides so it uses the
registered provider. There is no Microsoft tenant ID or Outlook application ID
in this Keycloak flow.

Built-in EWS supports mail sending through EWS as well as receiving. An IMAP
account still needs a separate SMTP submission service and its authentication
configuration. Gromox's delivery SMTP daemon does not implement SMTP AUTH.
POP3 XOAUTH2 is not implemented by this change. Calendar/address book and
third-party Exchange add-on support are separate capabilities. This provider
manifest does not add them.

This is a provisioning template. A successful OAuth exchange does not by itself
prove every Thunderbird EWS mailbox operation interoperates with the server.
Validate account creation, folder synchronization, sending and refresh on the
actual client. Current Mozilla documentation and implementation:

- [Custom OAuth for administrators](https://support.mozilla.org/en-US/kb/custom-oauth-administrators)
- [Custom OAuth for advanced users](https://support.mozilla.org/en-US/kb/custom-oauth-advanced-users)
- [Thunderbird and Exchange](https://support.mozilla.org/en-US/kb/thunderbird-and-exchange)
- [Provider lookup, including EWS](https://searchfox.org/comm-central/source/mailnews/base/src/OAuth2Providers.sys.mjs)
- [Provider manifest schema](https://searchfox.org/comm-central/source/mail/components/extensions/schemas/oauth_provider.json)

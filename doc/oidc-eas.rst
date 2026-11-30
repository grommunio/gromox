OpenID Connect for Exchange ActiveSync
======================================

Grommunio Sync can accept OpenID Connect (OIDC) bearer access tokens at
``https://mail.example.com/Microsoft-Server-ActiveSync``. It authenticates them through
Gromox's ``mapi_logon_oidc`` service, which verifies the issuer, signature,
audience and lifetime, checks the account and its Exchange ActiveSync (EAS)
privilege, and returns the canonical mailbox identity. The token and an
optional request username must identify the same mailbox. This interface is
separate from the static key ``mapi_logon_token`` used by web single sign-on
(SSO).

Server support does not establish that every mobile mail application can obtain
a token from a custom identity provider. A client must support the provider's
OAuth authorization code and refresh flows, send the resulting access token as
``Authorization: Bearer``, and accept the provider configuration. Neither an EAS
protocol version nor a generic "modern authentication" setting guarantees that
behavior with Keycloak. The device recipes below require validation on the
actual application. They are not reports of completed mobile interoperability
tests.

Server configuration
--------------------

In ``gromox.cfg``, enable the verifier for zcore and configure the actual
Keycloak issuer and a dedicated EAS audience:

.. code-block:: ini

   zcore_auth_oidc = yes
   oidc_issuer = https://mail.example.com/auth/realms/grommunio
   oidc_audiences = gromox-mapi gromox-imap gromox-eas
   oidc_userid_claim = preferred_username
   oidc_userid_claim_fallback =

All daemons share oidc_audiences, so add gromox-eas to the audiences already
listed for Outlook and IMAP. The fixed audience is a service boundary, not a
check of the HTTP Host header. The selected identity
claim must be controlled by account provisioning and not editable to another
mailbox's address.

Configure the corresponding Grommunio Sync installation:

.. code-block:: php

   define('OIDC_AUTH_MODE', 'mixed');
   define('OIDC_AUTHORIZATION_URI',
       'https://mail.example.com/adfs/oauth2/authorize');
   define('USE_FULLEMAIL_FOR_LOGIN', true);

``legacy`` is the default and preserves password authentication. ``mixed``
allows password and bearer authentication. ``oidc`` requires bearer
authentication. The authorization URI must be HTTPS when OIDC is enabled.
An invalid bearer credential must fail its request rather than fall back to
password authentication or a previous request's identity.

The authorization URI advertises where a compatible client starts its login.
It does not configure the client's token endpoint, public client ID, redirect
URI or scopes. Those come from a supported provider registration or managed
profile. This example uses the explicitly registered bridge profile below.
Use direct Keycloak endpoints only for clients known to request its regular
OIDC scopes. Preserve the Authorization header through the
HTTPS proxy to PHP, keep backend listeners private, and do not log bearer
values or OAuth request query strings. The trusted frontend must set PHP's
``HTTPS`` server variable to ``on``. A forwarded protocol header alone is not
sufficient. OIDC requires ``USE_FULLEMAIL_FOR_LOGIN=true``. Apply zcore verifier changes with a
planned process restart and reload the PHP configuration through the normal
Sync deployment mechanism.

Keycloak registration
---------------------

The optional EAS section in ``oidc-keycloak.rst`` creates a public client with
exact redirects, code flow, a protected username mapper and the ``gromox_eas``
scope. The scope puts ``gromox-eas`` in access tokens. Implicit grants, password
grants and service accounts remain disabled. The client ID and redirects must
come from the actual application. Choosing new strings in Keycloak does not
change a stock mobile application's built-in values.

For a client that supports arbitrary OAuth settings, use the realm's direct
authorization and token endpoints, request
``openid profile email gromox_eas``, and use S256 Proof Key for Code Exchange
(PKCE). Keycloak returns refresh tokens for authorization code sessions.
``offline_access`` is optional if the application and deployment need offline
sessions. Do not change realm-wide multi-factor authentication (MFA), login
flows or token lifetimes merely to add an EAS client.

For an Active Directory Federation Services (AD FS) style client, a bare
permission such as ``EAS.AccessAsUser.All`` or a resource-qualified scope may
need translation. An additional client
profile in the compatibility bridge can select ``gromox_eas`` as its backing
scope. Keep the HTTP resource hosts restricted by the bridge's host/resource
allowlists. Example profile, appended to the bridge configuration's ``clients``
array:

.. code-block:: json

   {
     "client_id": "f8d98a96-0999-43f5-8af3-69971c7bb423",
     "redirect_uris": [
       "com.apple.mobilemail://oauth-redirect",
       "com.apple.preferences.internetaccounts://oauth-redirect",
       "com.apple.preferences.internetaccounts://oauth-redirect/",
       "com.apple.Preferences://oauth-redirect",
       "com.apple.Preferences://oauth-redirect/"
     ],
     "keycloak_scopes": ["gromox_eas"],
     "resource_permissions": ["EAS.AccessAsUser.All"],
     "require_pkce": true
   }

This registers an allowed protocol shape, not proof of an Apple device login.
It uses the Apple native registration published in Microsoft's Exchange/AD FS
guide. If a validated client omits PKCE, ``require_pkce=false`` and an explicit
``EAS_PKCE=none`` in the Keycloak recipe permit omitted challenge fields for that
client. Malformed challenges and plain PKCE remain invalid at the bridge.
Omitting PKCE removes its authorization code protection. Outlook's special Web
Account Manager (WAM) exceptions do not apply automatically to these additional
client profiles.

Apple Mail on iOS and iPadOS
----------------------------

Starting with iOS 17.6.1 the Settings application adds an Exchange account
with modern authentication without a profile. It resolves the ActiveSync URL
through autodiscover, reads the Bearer challenge of that URL and opens
``/adfs/oauth2/v2.0/authorize`` on the advertised authority with
``scope=openid offline_access https://HOST/EAS.AccessAsUser.All``,
``display=ios``, S256 PKCE, a login hint and the redirect
``com.apple.Preferences://oauth-redirect`` without a trailing slash. HOST is
the host of the ActiveSync URL that autodiscover returned, so it must be one
of the bridge's ``public_hosts``. After the code arrived, the application reads
``/common/v2.0/.well-known/openid-configuration`` on the authority host and
takes the token endpoint from it, so the reverse proxy must forward that exact
path to gromox-http. The application then validates the ID token the way it
does for Entra ID: it substitutes the token's ``tid`` claim into the issuer
and aborts when the claim is missing. The Keycloak recipe therefore issues
the realm ID as ``tid`` in the Apple client's ID token, together with ``upn``
and ``unique_name``. Microsoft's registration lists the Apple
redirects with a trailing slash, while the observed request omits it, so both
spellings are registered in Keycloak and in the bridge profile above.

Apple's managed ``com.apple.eas.account`` payload exposes ``OAuth``,
``OAuthSignInURL`` and ``OAuthTokenRequestURL``. Supplying a sign-in URL disables
autodiscovery for that account, so the profile must also supply ``Host``. Enable
SSL and omit ``Password`` when using OAuth. After registering the Apple client
in Keycloak and the bridge as shown above, use this profile fragment:

.. code-block:: xml

   <dict>
     <key>PayloadType</key><string>com.apple.eas.account</string>
     <key>PayloadVersion</key><integer>1</integer>
     <key>PayloadIdentifier</key><string>com.example.mail.eas</string>
     <key>PayloadUUID</key><string>REPLACE-WITH-A-UNIQUE-PAYLOAD-UUID</string>
     <key>PayloadDisplayName</key><string>Company mail</string>
     <key>Host</key><string>mail.example.com</string>
     <key>EmailAddress</key><string>alice@example.com</string>
     <key>UserName</key><string>alice@example.com</string>
     <key>SSL</key><true/>
     <key>OAuth</key><true/>
     <key>OAuthSignInURL</key>
     <string>https://mail.example.com/adfs/oauth2/authorize</string>
     <key>OAuthTokenRequestURL</key>
     <string>https://mail.example.com/adfs/oauth2/token</string>
   </dict>

Embed this in a valid managed configuration profile, replace the example
identity and UUID, and deploy it to the test device through the normal mobile
device management (MDM) process. The bridge translates the registered client's
AD FS resource and scope parameters to ``gromox_eas``. Direct Keycloak
endpoints are an alternative only after verifying that the client sends regular
OIDC scopes accepted by Keycloak.
The Apple payload does not expose
arbitrary client ID, redirect URI, scope or PKCE controls. Inspect the resulting
authorization request and match its registration before claiming compatibility.
Do not add imagined payload keys for those fields.

Microsoft documents Apple's native client ID as
``f8d98a96-0999-43f5-8af3-69971c7bb423`` for its AD FS integration, with the three
redirects shown above. Managed direct Keycloak flows and flows discovered
through AD FS must
still be checked individually. A profile for one flow does not establish the
behavior of the other. The EAS payload described here is for mobile Apple Mail.
macOS Exchange mail may use Exchange Web Services (EWS) and is a separate
protocol configuration.

Android mail applications
-------------------------

There is no universal Android EAS client. The candidates below expose different
parts of the OAuth setup. None has completed a device test against this bridge.
Use a dedicated managed test account before changing a production device.

Managed Android clients
~~~~~~~~~~~~~~~~~~~~~~~

Select an EAS client whose supported configuration allows a custom OAuth
provider. For a client using the compatibility bridge, use
``https://mail.example.com/adfs`` as the authority and
``https://mail.example.com`` as the resource. The public client ID and exact
redirect URI must match the registration in Keycloak and the bridge's client
profile. Keep TLS and certificate verification enabled and leave the account
password unset.

Confirm that the app accepts the authority and reaches its authorization
endpoint. Inspect only the non-secret client ID, redirect URI, scope, response
mode and PKCE method. Do not infer an Android callback from the package name
or copy an iOS-specific redirect setting.

Use the exact callback in ``EAS_REDIRECT_URIS`` and the bridge profile, with
``gromox_eas`` as the backing scope and ``EAS.AccessAsUser.All`` as the resource
permission. Start with required S256 PKCE and verify that the authorization
request includes ``openid``. Retest sign-in, token renewal and synchronization.
An EAS audience does not authorize optional EWS or Graph features.

If the app rejects the authority before making an authorization request,
adding a Keycloak client cannot fix that client-side restriction.

Samsung Email
~~~~~~~~~~~~~

Samsung's Android Enterprise guide shows an Office 365 OAuth selection and
managed authority/resource URL fields. A controlled pilot can use the bridge's
``https://mail.example.com/adfs`` authority and ``https://mail.example.com``
resource, with ``mail.example.com`` as the Exchange server, SSL enabled and
certificate verification retained. Install a browser as required by Samsung.
These values are an inference from its configuration controls, not a Samsung
supported Keycloak recipe.

Use managed app configuration for ``com.samsung.android.email.provider``.
Samsung's older static schema does not include the OAuth fields shown in its
administrator guide. Use the current managed configuration form rather than
inventing raw JSON keys. Its public documentation does not supply the client
ID, exact redirect or PKCE behavior. Establish those from the initial request
before running the EAS client provisioning recipe.

Outlook for Android
~~~~~~~~~~~~~~~~~~~

Microsoft documents on-premises AD FS modern authentication for Outlook on
Android and iOS. Its published native Outlook registration reuses
``d3590ed6-52b3-4102-aeff-aad2292ab01c`` and lists additional redirects including
``msauth.com.microsoft.Outlook://auth``. This is a useful unmanaged client
candidate, but AD FS support does not establish compatibility with Keycloak.

The bridge reserves that client ID for the Outlook profile. Additional
``clients`` entries cannot replace it. The profile's ``redirect_uris`` and the
Keycloak client list the two mobile redirects next to the Windows broker
redirect, so a mobile Outlook authorization request with S256 PKCE passes the
same translation as a desktop request. Outlook mobile is cloud-backed:
Microsoft's AutoDetect service probes the ActiveSync URL with an empty Bearer
header and only continues when the challenge carries ``client_id`` and
``authorization_uri``, which Grommunio Sync sends. After the sign-in,
Microsoft's Outlook service, not the phone, synchronises the mailbox over
ActiveSync and renews the tokens through the bridge. Keycloak-issued refresh
tokens and a cache of the mailbox then live in Microsoft's cloud, which may be
unacceptable for a deployment that chose an on-premises identity provider.
Its actual discovery, redirect, scope and refresh requests must still be
validated per app version. In particular, do not apply Windows
broker exceptions automatically to mobile requests.

Other clients
~~~~~~~~~~~~~

Gmail's managed Exchange schema provides ``exchange_authentication_type`` with
``allow_modern_authentication``, which may fall back to Basic. It does not expose
arbitrary authorization/token endpoints, client IDs or scopes. Observed with
the Gmail app in October 2026: it probes the ActiveSync URL with an empty
Bearer header and abandons the setup with "Can't reach server" as soon as the
401 carries a Bearer challenge, without falling back to Basic. Grommunio Sync
therefore answers user agents listed in ``OIDC_BASIC_ONLY_USER_AGENTS``
(default ``Android-Mail/``) with the Basic challenge only while in ``mixed``
mode. ``oidc`` intentionally rejects a Basic fallback. A successful password
connection is not an OAuth result.

A client advertising OAuth for Microsoft 365 may still lack custom provider
support. Confirm EAS support independently. An Android client supporting IMAP
OAuth or EWS does not become an EAS client. For an app with ordinary OIDC
configuration, the direct Keycloak flow described above remains available.
Putting a short-lived bearer token into a password field is not an OAuth setup.

Validation and rollback
-----------------------

Test a dedicated device/account while preserving its original configuration.
Verify interactive login and MFA, an authenticated EAS operation, renewed access
after token expiry, denial for a disabled account or a missing EAS privilege,
and rejection of a mismatched request username. With a dedicated audience
configuration, also verify that a token issued only to ``gromox-imap`` or
``gromox-mapi`` is denied.
The implementation checks protocol privilege independently of a token's scope
string.

A server HTTP success or synthetic token test cannot confirm device account
creation, provisioning, sync, or refresh behavior. Record those results
separately. Device logging should capture parameter names and status codes,
not credentials, authorization codes, token values or message contents.

Returning Sync to ``OIDC_AUTH_MODE='legacy'`` restores its legacy authentication
policy. Restore only the profiles, clients and scopes created or changed for
this rollout. Do not use a user-wide logout operation to clean up one test
session. Do not remove a shared audience scope while another client uses it.

References
----------

* `Apple Exchange ActiveSync payload schema <https://github.com/apple/device-management/blob/release/mdm/profiles/com.apple.eas.account.yaml>`_
* `Gmail managed Exchange settings <https://support.google.com/work/android/answer/7065453>`_
* `Samsung managed app configuration <https://docs.samsungknox.com/dev/managed-configurations/samsung-email/>`_
* `Samsung Knox email configuration guide <https://docs.samsungknox.com/admin/knox-manage/assets/kba-604-how-to-configure-email-apps-in-android-enterprise-v1.pdf>`_
* `Microsoft on-premises modern authentication and native registrations <https://learn.microsoft.com/en-us/exchange/plan-and-deploy/post-installation-tasks/enable-modern-auth-in-exchange-server-on-premises>`_
* `Microsoft expanded Outlook client support <https://techcommunity.microsoft.com/blog/exchange/exchange-server-ad-fs-modern-authentication-expanded-outlook-client-support/4554410>`_

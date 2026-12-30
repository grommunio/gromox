Outlook and Keycloak protocol notes
===================================

The Gromox OpenID Connect (OIDC) verifier and the Outlook compatibility bridge
have separate roles. Gromox validates resource access tokens. The bridge adapts
the Microsoft client's authorization and refresh requests to Keycloak. It
preserves Keycloak's issuer, signatures and token contents. This document
records the protocol decisions and interoperability findings. It is not an
installation procedure.

An interactive Keycloak authorization code exchange, automatic refresh through
the Windows Web Account Manager (WAM) and an Outlook mailbox connection have
been demonstrated together. Server traces
confirmed successful MAPI/HTTP requests using Bearer against an OIDC-only
backend. These observations do not establish compatibility with every client
release or deployment environment.

Authority and client trust
--------------------------

Outlook's WAM can retain the Active Directory Federation Services (AD FS)
resource style request even when newer Microsoft authentication libraries use
qualified
scopes. The bridge accepts an explicitly allowed ``resource`` or a qualified
scope such as ``https://mail.example.com//user_impersonation`` or
``https://mail.example.com/.default`` and maps it to the configured Keycloak
client scopes. One request must select at most one configured resource.

The bridge is a built-in module of ``gromox-http``, configured by
``oidc_bridge.json``. The authority presented to clients is
``https://HOST/adfs``. Discovery and tokens retain the actual Keycloak issuer.
The advertised authorization and token endpoints point to the bridge. Keycloak
discovery must match the configured issuer and use its HTTPS origin. No
endpoint is chosen from request-supplied URLs.

With ``authority=auto``, the HTTP Host must match ``public_hosts`` before it can
select the public authority. Exact names and a wildcard matching one DNS label
are supported. Forwarded headers never select an authority. A request on the
Outlook paths whose Host is not allowlisted receives no Bearer challenge. In
mixed mode its Basic or Negotiate credentials are still accepted, and in oidc
mode it receives a plain 401 response. An explicit resource
allowlist can further restrict Microsoft resource URLs. Without that list,
resources must be HTTPS origins of allowed public hosts. Resource aliases map
to fixed Keycloak client scopes and JSON Web Token (JWT) audiences, such as
``gromox-mapi``.
They do not create wildcard issuer or audience acceptance. A deployment spanning
separate trust domains needs separate issuer/audience configuration.

Microsoft's on-premises Outlook path requires Windows authority trust and
``EnableExchangeOnPremModernAuth``. Server discovery cannot install that trust.
The successful path used WAM, without disabling it or forcing obsolete Active
Directory Authentication Library (ADAL) behavior. Requests to
``/common/UserRealm`` or ``/common/sso/final`` alone do not prove that WAM
misclassified an AD FS authority. The broker shares these code paths, and the
latter can be an error completion destination.

See Microsoft's `on-premises authentication requirements`_ and `AD FS OAuth
flows`_.

Native authorization code requests
----------------------------------

The observed native request uses ``response_type=code``,
``response_mode=form_post``, a nonce, the Outlook public client identifier and
its exact ``ms-appx-web`` broker redirect. It sends a resource, without scope,
state or Proof Key for Code Exchange (PKCE). This is an authorization code flow,
not an implicit or hybrid flow. The ID token is returned by the token endpoint.

Microsoft 365 Outlook uses a second shape when the Bearer challenge carries
``issuer_kind="ADFS"`` (see ``oauth2_issuer_kind``). This was observed with
version 16.0.20625 on Windows 11 24H2. Without that parameter, Office takes the
authority for Entra and fails client-side with
``Missing wamcompat_id_token in WAM case``. With it, Office logs
``IsOnPremAdfs:"1"``. It sends ``wam_compat``, ``mkt`` and the scope
``https://mail.example.com//openid offline_access openid profile``. It sends
neither resource nor nonce. The qualified ``openid`` scope selects the resource
the same way as ``//user_impersonation``.

Without a nonce, the ID token is not bound to the request. The remaining
controls are those of the first shape: the exact broker redirect, the
interactive Keycloak authentication and the backing audience.

Office keeps one AD FS account per authority. All hosts that serve Outlook must
therefore present the same one, with a fixed ``authority`` in oidc_bridge.json.
Otherwise Office fails locally with
``The passed in Authentication Parameters are invalid``.

``allow_native_broker_code`` admits these shapes only when explicitly enabled.
The resource and redirect must be configured. Omitted PKCE is accepted only when
both challenge fields are absent. Partial, empty or malformed challenges do not
downgrade to the unchallenged flow. A challenged grant still requires its correct
verifier at Keycloak. An unchallenged code lacks PKCE interception protection,
and matching a redirect URI does not authenticate the calling software.

The adapter adds ``openid profile email`` and its configured backing scopes to
the scope-less authorization request. Only the exact optional ``xms_cc/CP1``
capability structure is accepted in ``claims``. It advertises client capability,
not a required authentication result, and is omitted upstream. Other claims
requests, signed broker credential headers and primary refresh token flows are
rejected. Numeric version fields and bounded UI hints do not influence identity,
audience or grant permissions.

Named form callback
-------------------

Keycloak generates an unnamed HTML form for ``form_post`` responses. Inspection
of the installed Microsoft broker's static code showed that its field reader
looks up ``document.forms["hiddenform"]``. An unnamed form therefore produces
no authorization code for the broker even when browser form submission is valid.
The resulting failure was ``0xCAA90019`` in
``AppUITokenRequest::ProcessAuthCodeResponse``, before any token exchange.

Adding ``NAME="hiddenform"`` to Keycloak's form allowed WAM to read the code and
reach the token endpoint. A narrow reverse proxy substitution can match the
complete opening ``FORM`` tag with ``METHOD="POST"`` and the exact Outlook broker
callback, then add ``NAME="hiddenform"``. It must change neither the callback
destination nor its fields or method. Already named forms should not match
again. Apply this only to the existing Keycloak authorization/login-action
proxy location, or change Keycloak's form generator. Gromox does not install a
reverse proxy configuration or proxy Keycloak login pages.

Nginx's substitution module requires an uncompressed HTML response. Adding an
``Accept-Encoding`` proxy header override disables inheritance of all parent
``proxy_set_header`` directives, so the location must retain its existing Host
and forwarded header settings. Validate the configuration and actual sign-in
after changing a Keycloak response template or reverse proxy.

This dependency comes from broker inspection and observed behavior, not a
general OAuth form post requirement. Keycloak's `OIDC redirect builder`_
contains the form generation.

Signed account identity
-----------------------

Microsoft broker token extensions require ``unique_name`` and either ``upn``
or ``email``. A normal Keycloak ``preferred_username`` claim alone does not
satisfy these expectations. These claims must come from protected identity
properties, and the Gromox mailbox mapping claim must not be editable by users.

Office additionally needs a nonempty signed ID token ``oid`` to create its
WAM-backed identity in the observed path. Without it, the token exchange succeeds
but Office reports ``Failed to find OfficeIdentity matching the WAM Guest
Account``. Static inspection showed that Office's guest predicate is true for a
nonempty ``AltSecId`` or, for this provider, an empty ``OID`` property. The broker
extracts ``oid`` from the ID token and exposes the corresponding account data.
This guest branch is distinct from telemetry flags describing guest-resource
or Windows guest-logon scenarios.

Map ``oid`` from Keycloak's protected built-in user ID using
``oidc-usermodel-property-mapper``, ``user.attribute=id``, ``claim.name=oid`` and
``id.token.claim=true``. The actual imported user's opaque, non-UUID ID worked.
The inspected path uses strings rather than establishing a GUID requirement.
Do not manufacture an Entra tenant identifier, Microsoft account or unsigned
``client_info`` response. Keycloak remains the token issuer. See
`Keycloak UserPropertyMapper`_ and Microsoft's `broker ID token extensions`_.

The successful configuration retained a 1200-second access token lifetime and
the Keycloak client attributes ``exclude.issuer.from.auth.response=true`` and
``exclude.session.state.from.auth.response=true``. Excluding these optional
response fields did not by itself fix the unnamed form failure. Their necessity
after the form correction has not been established. Record them when reproducing
the successful configuration. Neither changes the signed token issuer.

Token binding policy
--------------------

The native token request contains ``tbidv2``. This is a token binding identifier,
not disposable telemetry. Implementing binding would require the corresponding
TLS/proof processing and resource-side enforcement. Adding a ``cnf`` claim would
not provide those protections. Gromox rejects confirmation-bound access tokens
because this verifier does not implement proof of possession validation.

Microsoft documents both older AD FS behavior that ignores this parameter and an
explicit ``IgnoreTokenBinding`` server policy. The separate
``allow_unbound_broker_tokens`` option follows that unbound policy. It defaults
to false and requires native compatibility mode. When enabled, it discards a
bounded ``tbidv2`` only for the permitted native code/refresh requests and
requires an ordinary Bearer response. Other binding requests remain rejected.
Bearer tokens have no token binding replay protection. Keep this option disabled
where bound tokens are required.

See the `AD FS token binding FAQ`_, `MS-OAPX common response structures`_ and
`MS-OAPX token binding identifier`_.

Refresh scope inheritance
-------------------------

OAuth refresh and code requests without scope must inherit the existing grant.
The bridge does not inject only its backing scopes into a resource-only request,
which could accidentally discard identity or offline scopes. Every successful
response must include all configured backing scopes. When the downstream
request omitted scope, the response also omits it, allowing the client to retain
its original scope names. Internal Keycloak scope names are not exposed.

The observed native WAM refresh sends exactly ``scope=openid`` without resource.
Forwarding that literally to Keycloak removes the mail scope and causes a refresh
failure. In the AD FS resource model, an omitted resource retains the originally
granted resource. The bridge therefore omits upstream scope for this exact form,
only in native mode with the fixed Outlook client, refresh token grant and exact
configured broker redirect. It verifies that ``openid`` and all backing scopes
remain granted and returns ``scope=openid`` downstream. It adds no permissions
and cannot restore a scope missing from the original grant. Other explicit
scope/resource requests keep their ordinary validation and translation.

The bridge stores no original grant state. It cannot reconstruct identity scopes
after an upstream downscope. See `MS-OAPX refresh processing`_ and
`OAuth refresh token rules`_.

Additional public clients
-------------------------

The ``clients`` array permits explicit client IDs with their own exact redirects,
backing Keycloak scopes and resource permission aliases. It cannot override
Outlook's fixed client. An Exchange ActiveSync (EAS) profile can map
``EAS.AccessAsUser.All`` to ``gromox_eas`` while preserving a fixed
``gromox-eas`` JWT audience. Bare profile permissions select that fixed grant.
Qualified scopes and resource parameters
still require an allowed resource origin. No profile can gain another profile's
scopes merely by requesting its aliases.

Additional profiles require S256 PKCE by default and always require authorization
state. An explicit ``require_pkce=false`` permits omitted challenge fields, with
a nonce required for unchallenged authorization. Partial, empty or plain
challenges cannot downgrade. Scope-less authorization additionally requires an
explicit allowed resource and that opt-out. The adapter adds identity scopes
and the profile's configured backing scopes. Token responses must grant all of
those backing scopes even when the request omitted scope. The native WAM
CP1, token binding and identity-only refresh exceptions remain exclusive to
Outlook's fixed client.

Apple and other mobile clients still need suitable device OAuth configuration
and an ActiveSync service that validates the resulting issuer, audience and
protected mailbox identity. These profile rules have protocol test coverage.
They do not establish successful authentication on an untested device.

Discovery and key transport
---------------------------

The verifier and bridge share a libcurl HTTPS transport. It verifies the
certificate chain and DNS name or IP address and requires TLS 1.2 or newer.
Without asynchronous DNS support in libcurl, every OIDC login is refused.
A ten-second deadline covers the request, including DNS and connection setup.
Response bodies and headers are limited to 1 MiB and 32 KiB respectively.
Redirects, compressed content and ambiguous framing are rejected. Proxy
environment variables are not used. Discovery fixes the token endpoint before
any authorization code or refresh token can be sent.

Client provisioning
-------------------

The built-in module serves ``/oidc/``, ``/oidc/outlook.reg``,
``/oidc/thunderbird.xpi`` and ``/oidc/client.json`` for an allowlisted Host.
Its OAuth endpoints are ``/adfs/.well-known/openid-configuration``,
``/adfs/oauth2/authorize`` and ``/adfs/oauth2/token``. The authorize and token
endpoints are also reachable under ``/adfs/oauth2/v2.0/``, the form requested
by clients that select the resource through a scope, such as the iOS Mail
application. That application also reads
``/common/v2.0/.well-known/openid-configuration`` on the authority host after
it received the authorization code, so the reverse proxy must forward this
exact path to gromox-http as well. The bridge answers it with the v2.0
endpoints.
These exact paths and the implemented OAuth endpoints are public even when
global HTTP authentication is enforced. They provide public client settings,
not mailbox credentials. Unknown paths keep normal HTTP policy. Responses use
``Cache-Control: no-store`` and ``X-Content-Type-Options: nosniff``.

The registry download contains machine authority trust plus the current user's
Outlook on-premises authentication setting. The Thunderbird add-on registers a
custom OAuth provider using the discovered Keycloak endpoints. Thunderbird
uses Keycloak directly for IMAP and built-in Exchange Web Services (EWS). It
does not receive Outlook's native broker exceptions. Its configured scopes can
request the fixed ``gromox-imap`` and ``gromox-mapi`` audiences. SMTP
authentication remains
separate. Provider hostnames must be explicit allowed DNS names, and generated
redirect URI registration still belongs to the dedicated Keycloak client.

Operational boundary
--------------------

The bridge runs in ``gromox-http`` and uses its listener and process lifecycle.
Without ``oidc_bridge.json`` its endpoints are inactive. A malformed file,
including one with an unknown key, is logged together with the reason and
disables the bridge. ``gromox-http`` then refuses to start only when
``http_auth_outlook`` is ``mixed`` or ``oidc`` with
``oauth2_authorization_uri=auto``, because it could not produce Bearer
challenges. Issuer discovery is not performed at startup. The bridge performs
it on the first request and retries it, at most once every ten seconds, until
it succeeds. Until then the ``/adfs/`` endpoints and the ``/oidc/`` downloads
answer with HTTP 503 and ``{"error":"temporarily_unavailable"}``, while Bearer
challenges are issued regardless. Rate limiting belongs at the
reverse proxy or identity provider. Its metadata is limited to
the implemented code and refresh flows. There is no federation metadata,
WS-Trust, device registration, cross-cloud discovery or primary refresh token
service.

Bridge diagnostics report only a fixed endpoint category and HTTP status.
The ``http_debug`` traffic dump stays available. Gromox replaces Authorization
header values, Windows broker credential headers and OAuth token, code and
code_verifier parameter values in it by ``[redacted]``.
Logs must never include authorization codes, tokens, nonce/state, identities,
binding IDs or arbitrary unknown values. Reverse proxy logging must follow the same rule.
Validate both mailbox access and automatic refresh rather than treating a
successful token HTTP response as proof of an Outlook connection.

.. _on-premises authentication requirements: https://learn.microsoft.com/en-us/exchange/plan-and-deploy/post-installation-tasks/enable-modern-auth-in-exchange-server-on-premises
.. _AD FS OAuth flows: https://learn.microsoft.com/en-us/windows-server/identity/ad-fs/overview/ad-fs-openid-connect-oauth-flows-scenarios
.. _OIDC redirect builder: https://github.com/keycloak/keycloak/blob/main/services/src/main/java/org/keycloak/protocol/oidc/utils/OIDCRedirectUriBuilder.java
.. _Keycloak UserPropertyMapper: https://github.com/keycloak/keycloak/blob/main/services/src/main/java/org/keycloak/protocol/oidc/mappers/UserPropertyMapper.java
.. _broker ID token extensions: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-oidce/55c0a84d-48e7-4043-91f8-9ebd0a51ab68
.. _AD FS token binding FAQ: https://learn.microsoft.com/en-us/windows-server/identity/ad-fs/overview/ad-fs-faq
.. _MS-OAPX common response structures: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-oapx/24c2b9e5-3589-4771-8283-99a4c1aa7d93
.. _MS-OAPX token binding identifier: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-oapx/6b65896d-8d7e-406f-8440-700242212530
.. _MS-OAPX refresh processing: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-oapx/32ce8878-7d33-4c02-818b-6c9164cc731e
.. _OAuth refresh token rules: https://www.rfc-editor.org/rfc/rfc6749#section-6

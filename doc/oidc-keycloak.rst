Keycloak provisioning from the command line
===========================================

These commands configure an existing grommunio-keycloak realm for Outlook and,
optionally, Thunderbird IMAP and Exchange Web Services (EWS) and an explicitly
registered mobile Exchange ActiveSync (EAS) client. They use Keycloak's own
``kcadm.sh`` administration command line interface (CLI) and Bash. Python and
jq are not needed. Run them as an administrator of the target realm.
They do not restart services or modify the grommunio web client, users, realm
login flows, password policies or realm token lifetimes.

The Outlook client uses a fixed access token audience, ``gromox-mapi``, shared
by the mail servers in this deployment. Thunderbird may request this audience
for EWS and ``gromox-imap`` for IMAP. Mobile EAS uses ``gromox-eas``. Adding a mail
hostname therefore does not require another Keycloak audience mapper. Each bridge must still restrict the
Microsoft resource URLs to the mail hosts it serves. Accepting arbitrary Host
headers or wildcard redirect URLs is not part of this configuration. Separate
trust domains should use separate realms or audiences.

The commands use ``username`` as the canonical SMTP mailbox identity. It must
be protected by the grommunio user provider and account provisioning. A user
must not be able to select another mailbox's username through self-registration,
profile editing or an upstream identity provider. The realm settings inspection
below is read-only. It does not establish the safety of an external user
provider by itself. Do not substitute a self-editable email address.

Authenticate the administration CLI
-----------------------------------

Adjust the server URL and the installed location of ``kcadm.sh``. Use the
Keycloak base URL, including ``/auth`` when that is its configured base path.
Do not append ``/realms/grommunio``. Omitting ``--password`` makes the CLI prompt
for it, keeping the password out of shell history and process arguments.
Protect the CLI configuration because it contains the administrator's session.
An existing automation login can use its own ``--config`` file instead.

.. code-block:: bash

   set -euo pipefail
   shopt -s inherit_errexit
   umask 077
   KCADM=/opt/grommunio-keycloak/bin/kcadm.sh
   KEYCLOAK_URL=https://mail.example.com/auth
   REALM=grommunio
   KC_CONFIG="$HOME/.keycloak/gromox-oidc.config"
   mkdir -p -- "${KC_CONFIG%/*}"
   "$KCADM" config credentials --config "$KC_CONFIG" \
       --server "$KEYCLOAK_URL" --realm master --user admin

   kc() { "$KCADM" "$@" --config "$KC_CONFIG" -r "$REALM"; }
   kc get "realms/$REALM" \
       --fields realm,enabled,editUsernameAllowed,registrationAllowed,registrationEmailAsUsername

Prepare the dedicated objects
-----------------------------

Continue in the same Bash shell. ``NATIVE_BROKER=true`` selects the observed
Windows Web Account Manager (WAM) code/form_post flow, which can omit Proof Key
for Code Exchange (PKCE). It must be paired with the bridge's explicit native
code and ordinary Bearer compatibility options.
``false`` requires S256 PKCE and is suitable only for clients that send it.
A matching native redirect does not authenticate the calling application.
Thunderbird always requires S256.

The descriptions identify objects managed by this recipe. A rerun reconciles
only those dedicated clients, scopes and named mappers. It refuses a conflicting
pre-existing client or scope before writing anything. In particular, it does
not adopt an existing client merely because its public client ID matches.
Do not attach the managed scopes to unrelated applications. The recipe restores
the listed settings on a rerun. Keep any desired customization in the recipe.
Existing managed object representations and newly created object paths are
recorded in a private backup directory before changes. Keycloak updates are
not a single transaction. Retain that directory until validation succeeds.

.. code-block:: bash

   NATIVE_BROKER=true
   WITH_THUNDERBIRD=false
   WITH_EAS=false
   EAS_CLIENT_ID=''
   EAS_REDIRECT_URIS=()
   EAS_PKCE=S256
   OUTLOOK_CLIENT=d3590ed6-52b3-4102-aeff-aad2292ab01c
   OUTLOOK_MARKER='Managed by Gromox OIDC recipe: Outlook'
   MAPI_MARKER='Managed by Gromox OIDC recipe: MAPI scope'
   TB_MARKER='Managed by Gromox OIDC recipe: Thunderbird'
   IMAP_MARKER='Managed by Gromox OIDC recipe: IMAP scope'
   EAS_MARKER='Managed by Gromox OIDC recipe: EAS client'
   EAS_SCOPE_MARKER='Managed by Gromox OIDC recipe: EAS scope'
   WORK=$(mktemp -d)
   SAVE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/gromox-oidc-backup.XXXXXXXX")
   trap 'rm -rf -- "$WORK"' EXIT
   printf 'Configuration backup: %s\n' "$SAVE_DIR"

   fail() { printf '%s\n' "$*" >&2; exit 1; }
   for flag in "$NATIVE_BROKER" "$WITH_THUNDERBIRD" "$WITH_EAS"; do
       case "$flag" in true|false) ;; *) fail 'Use true or false for feature switches' ;; esac
   done
   EAS_PKCE_METHOD=S256
   EAS_REDIRECTS_JSON=''
   if "$WITH_EAS"; then
       [[ $EAS_CLIENT_ID =~ ^[[:alnum:]][[:alnum:]_.:-]*$ ]] || fail 'Supply the exact mobile client ID'
       [[ ${#EAS_REDIRECT_URIS[@]} -gt 0 ]] || fail 'Supply exact mobile redirect URIs'
       case "$EAS_PKCE" in
           S256) ;;
           none) EAS_PKCE_METHOD= ;;
           *) fail 'EAS_PKCE must be S256 or explicitly none' ;;
       esac
       for uri in "${EAS_REDIRECT_URIS[@]}"; do
           [[ $uri =~ ^[[:alpha:]][[:alnum:]+.-]*: ]] || fail 'Redirect URI needs a scheme'
           case "$uri" in
               *\"*|*\\*|*\**|*\#*|*[[:space:][:cntrl:]]*) fail 'Redirect URI must be exact and JSON-safe' ;;
           esac
           case "${uri,,}" in
               http:*|javascript:*|data:*|file:*) fail 'Use HTTPS or the registered native application scheme' ;;
           esac
           [[ -z $EAS_REDIRECTS_JSON ]] || EAS_REDIRECTS_JSON+=,
           EAS_REDIRECTS_JSON+="\"$uri\""
       done
   fi

   # All looked-up names are fixed or validated identifiers without commas/newlines.
   object_id() {
       local endpoint=$1 field=$2 name=$3 rows id
       if [[ $endpoint == clients ]]; then
           rows=$(kc get "$endpoint" -q "clientId=$name" \
               --fields "id,$field" --format csv --noquotes)
       else
           rows=$(kc get "$endpoint" --fields "id,$field" --format csv --noquotes)
       fi
       id=$(awk -F, -v expected="$name" '$2 == expected {print $1}' <<< "$rows")
       [[ -z $id || $id =~ ^[[:alnum:]_-]+$ ]] || fail "Ambiguous object: $name"
       printf '%s' "$id"
   }

   owned_id() {
       local endpoint=$1 field=$2 name=$3 marker=$4 id description
       id=$(object_id "$endpoint" "$field" "$name")
       if [[ -n $id ]]; then
           description=$(kc get "$endpoint/$id" --fields description --format csv --noquotes)
           [[ $description == "$marker" ]] || fail "Unmanaged object already exists: $name"
       fi
       printf '%s' "$id"
   }

   apply_object() {
       local endpoint=$1 field=$2 name=$3 marker=$4 file=$5 id
       id=$(owned_id "$endpoint" "$field" "$name" "$marker")
       if [[ -n $id ]]; then
           kc get "$endpoint/$id" > "$SAVE_DIR/${endpoint//\//-}.$name.before.json"
           printf '%s\t%s\n' "$endpoint/$id" "$SAVE_DIR/${endpoint//\//-}.$name.before.json" >> "$SAVE_DIR/updated-paths.tsv"
           kc update "$endpoint/$id" -f "$file" -s "id=$id"
       else
           id=$(kc create "$endpoint" -f "$file" -i)
           [[ $id =~ ^[[:alnum:]_-]+$ ]] || fail "Invalid created ID for $name"
           printf '%s/%s\n' "$endpoint" "$id" >> "$SAVE_DIR/created-paths.txt"
       fi
       printf '%s' "$id"
   }

   # Check every managed name and required built-in scope before mutating.
   owned_id clients clientId "$OUTLOOK_CLIENT" "$OUTLOOK_MARKER" >/dev/null
   owned_id client-scopes name gromox_mapi "$MAPI_MARKER" >/dev/null
   if "$WITH_THUNDERBIRD"; then
       owned_id clients clientId gromox-thunderbird "$TB_MARKER" >/dev/null
       owned_id client-scopes name gromox_imap "$IMAP_MARKER" >/dev/null
   fi
   if "$WITH_EAS"; then
       owned_id clients clientId "$EAS_CLIENT_ID" "$EAS_MARKER" >/dev/null
       owned_id client-scopes name gromox_eas "$EAS_SCOPE_MARKER" >/dev/null
   fi
   for scope in profile email offline_access; do
       [[ -n $(object_id client-scopes name "$scope") ]] || fail "Missing realm scope: $scope"
   done

   create_scope_file() {
       # Arguments are fixed names and descriptions from this recipe.
       cat > "$WORK/scope.json" <<JSON
   {
     "name": "$1",
     "description": "$2",
     "protocol": "openid-connect",
     "attributes": {
       "include.in.token.scope": "true",
       "display.on.consent.screen": "true"
     }
   }
   JSON
   }

   apply_mapper() {
       local parent=$1 name=$2 id
       id=$(object_id "$parent/protocol-mappers/models" name "$name")
       if [[ -n $id ]]; then
           kc get "$parent/protocol-mappers/models/$id" > "$SAVE_DIR/${parent//\//-}.mapper.$name.before.json"
           printf '%s\t%s\n' "$parent/protocol-mappers/models/$id" "$SAVE_DIR/${parent//\//-}.mapper.$name.before.json" >> "$SAVE_DIR/updated-paths.tsv"
           # Mapper updates require the ID in both the URL and representation.
           kc update "$parent/protocol-mappers/models/$id" \
               -f "$WORK/mapper.json" -s "id=$id"
       else
           id=$(kc create "$parent/protocol-mappers/models" -f "$WORK/mapper.json" -i)
           [[ $id =~ ^[[:alnum:]_-]+$ ]] || fail "Invalid mapper ID for $name"
           printf '%s/protocol-mappers/models/%s\n' "$parent" "$id" >> "$SAVE_DIR/created-paths.txt"
       fi
   }

   audience_mapper() {
       cat > "$WORK/mapper.json" <<JSON
   {
     "name": "$2",
     "protocol": "openid-connect",
     "protocolMapper": "oidc-audience-mapper",
     "config": {
       "included.custom.audience": "$3",
       "access.token.claim": "true",
       "id.token.claim": "false",
       "introspection.token.claim": "true"
     }
   }
   JSON
       apply_mapper "$1" "$2"
   }

   property_mapper() {
       # Parent, mapper name, user property, claim, ID-token flag, access flag.
       cat > "$WORK/mapper.json" <<JSON
   {
     "name": "$2",
     "protocol": "openid-connect",
     "protocolMapper": "oidc-usermodel-property-mapper",
     "config": {
       "user.attribute": "$3",
       "claim.name": "$4",
       "jsonType.label": "String",
       "id.token.claim": "$5",
       "access.token.claim": "$6",
       "userinfo.token.claim": "false",
       "introspection.token.claim": "$6"
     }
   }
   JSON
       apply_mapper "$1" "$2"
   }

   create_scope_file gromox_mapi "$MAPI_MARKER"
   MAPI_SCOPE=$(apply_object client-scopes name gromox_mapi "$MAPI_MARKER" "$WORK/scope.json")
   audience_mapper "client-scopes/$MAPI_SCOPE" gromox-mapi-audience gromox-mapi
   property_mapper "client-scopes/$MAPI_SCOPE" gromox-mapi-username username preferred_username false true

   PKCE=S256
   if "$NATIVE_BROKER"; then PKCE=; fi
   cat > "$WORK/outlook.json" <<JSON
   {
     "clientId": "$OUTLOOK_CLIENT",
     "name": "Gromox Outlook",
     "description": "$OUTLOOK_MARKER",
     "protocol": "openid-connect",
     "enabled": true,
     "publicClient": true,
     "bearerOnly": false,
     "standardFlowEnabled": true,
     "implicitFlowEnabled": false,
     "directAccessGrantsEnabled": false,
     "serviceAccountsEnabled": false,
     "authorizationServicesEnabled": false,
     "fullScopeAllowed": false,
     "consentRequired": false,
     "redirectUris": [
       "ms-appx-web://Microsoft.AAD.BrokerPlugin/d3590ed6-52b3-4102-aeff-aad2292ab01c",
       "msauth.com.microsoft.Outlook://auth",
       "urn:ietf:wg:oauth:2.0:oob"
     ],
     "webOrigins": [],
     "attributes": {
       "pkce.code.challenge.method": "$PKCE",
       "exclude.issuer.from.auth.response": "true",
       "exclude.session.state.from.auth.response": "true",
       "access.token.lifespan": "1200"
     },
     "defaultClientScopes": ["profile", "email"],
     "optionalClientScopes": ["gromox_mapi", "offline_access"]
   }
   JSON
   OUTLOOK_ID=$(apply_object clients clientId "$OUTLOOK_CLIENT" "$OUTLOOK_MARKER" "$WORK/outlook.json")
   property_mapper "clients/$OUTLOOK_ID" gromox-outlook-unique-name username unique_name true false
   property_mapper "clients/$OUTLOOK_ID" gromox-outlook-upn username upn true false
   property_mapper "clients/$OUTLOOK_ID" gromox-outlook-oid id oid true false

   if "$WITH_THUNDERBIRD"; then
       create_scope_file gromox_imap "$IMAP_MARKER"
       IMAP_SCOPE=$(apply_object client-scopes name gromox_imap "$IMAP_MARKER" "$WORK/scope.json")
       audience_mapper "client-scopes/$IMAP_SCOPE" gromox-imap-audience gromox-imap
       property_mapper "client-scopes/$IMAP_SCOPE" gromox-imap-username username preferred_username false true
       cat > "$WORK/thunderbird.json" <<JSON
   {
     "clientId": "gromox-thunderbird",
     "name": "Gromox Thunderbird IMAP and EWS",
     "description": "$TB_MARKER",
     "protocol": "openid-connect",
     "enabled": true,
     "publicClient": true,
     "bearerOnly": false,
     "standardFlowEnabled": true,
     "implicitFlowEnabled": false,
     "directAccessGrantsEnabled": false,
     "serviceAccountsEnabled": false,
     "authorizationServicesEnabled": false,
     "fullScopeAllowed": false,
     "consentRequired": false,
     "redirectUris": ["https://localhost"],
     "webOrigins": [],
     "attributes": {"pkce.code.challenge.method": "S256"},
     "defaultClientScopes": ["profile", "email"],
     "optionalClientScopes": ["gromox_imap", "gromox_mapi", "offline_access"]
   }
   JSON
       TB_ID=$(apply_object clients clientId gromox-thunderbird "$TB_MARKER" "$WORK/thunderbird.json")
   fi

   if "$WITH_EAS"; then
       create_scope_file gromox_eas "$EAS_SCOPE_MARKER"
       EAS_SCOPE=$(apply_object client-scopes name gromox_eas "$EAS_SCOPE_MARKER" "$WORK/scope.json")
       audience_mapper "client-scopes/$EAS_SCOPE" gromox-eas-audience gromox-eas
       property_mapper "client-scopes/$EAS_SCOPE" gromox-eas-username username preferred_username false true
       cat > "$WORK/eas.json" <<JSON
   {
     "clientId": "$EAS_CLIENT_ID",
     "name": "Gromox mobile EAS",
     "description": "$EAS_MARKER",
     "protocol": "openid-connect",
     "enabled": true,
     "publicClient": true,
     "bearerOnly": false,
     "standardFlowEnabled": true,
     "implicitFlowEnabled": false,
     "directAccessGrantsEnabled": false,
     "serviceAccountsEnabled": false,
     "authorizationServicesEnabled": false,
     "fullScopeAllowed": false,
     "consentRequired": false,
     "redirectUris": [$EAS_REDIRECTS_JSON],
     "webOrigins": [],
     "attributes": {"pkce.code.challenge.method": "$EAS_PKCE_METHOD"},
     "defaultClientScopes": ["profile", "email"],
     "optionalClientScopes": ["gromox_eas", "offline_access"]
   }
   JSON
       EAS_ID=$(apply_object clients clientId "$EAS_CLIENT_ID" "$EAS_MARKER" "$WORK/eas.json")
       # iOS Mail reads the AD FS style identity claims from the ID token.
       property_mapper "clients/$EAS_ID" gromox-eas-unique-name username unique_name true false
       property_mapper "clients/$EAS_ID" gromox-eas-upn username upn true false
       # iOS Mail substitutes the tid claim into the issuer of the Entra ID style
       # discovery document and aborts without it; the realm ID is a stable tenant ID.
       REALM_ID=$(kc get "realms/$REALM" --fields id --format csv --noquotes)
       [[ $REALM_ID =~ ^[[:alnum:]_-]+$ ]] || fail 'Unexpected realm ID'
       cat > "$WORK/mapper.json" <<JSON
   {
     "name": "gromox-eas-tid",
     "protocol": "openid-connect",
     "protocolMapper": "oidc-hardcoded-claim-mapper",
     "config": {
       "claim.name": "tid",
       "claim.value": "$REALM_ID",
       "jsonType.label": "String",
       "id.token.claim": "true",
       "access.token.claim": "false",
       "userinfo.token.claim": "false",
       "introspection.token.claim": "false"
     }
   }
   JSON
       apply_mapper "clients/$EAS_ID" gromox-eas-tid
   fi

   kc get "clients/$OUTLOOK_ID" \
       --fields clientId,enabled,publicClient,standardFlowEnabled,implicitFlowEnabled,directAccessGrantsEnabled,serviceAccountsEnabled,redirectUris,attributes
   kc get "clients/$OUTLOOK_ID/optional-client-scopes" --fields name
   kc get "client-scopes/$MAPI_SCOPE/protocol-mappers/models" --fields name,protocolMapper,config
   printf 'Provisioning complete. Retain backup: %s\n' "$SAVE_DIR"

Optional mobile EAS registration
--------------------------------

Before running the preceding block, enable its ``WITH_EAS`` switch and replace
its empty client ID and redirect array assignments with values established for
the mobile application. These values must match the application's actual OAuth
request, including redirect capitalization and trailing slashes. The default
``EAS_PKCE=S256`` requires a challenge. Set ``none`` only for a specifically
validated client that cannot send PKCE. This removes that protection for codes
issued to this dedicated client. Do not reuse Outlook's exemption automatically.

For reference, Microsoft's Exchange/Active Directory Federation Services (AD FS)
deployment guide registers Apple's native Mail application with the following
values. They provide a concrete registration to investigate, not proof of
compatibility with Keycloak or of the request generated by a particular managed
profile. Replace the variable assignments at the start of the recipe with these
values. This fragment is not a separate provisioning command:

.. code-block:: bash

   WITH_EAS=true
   EAS_CLIENT_ID=f8d98a96-0999-43f5-8af3-69971c7bb423
   EAS_REDIRECT_URIS=(
       'com.apple.mobilemail://oauth-redirect'
       'com.apple.preferences.internetaccounts://oauth-redirect'
       'com.apple.preferences.internetaccounts://oauth-redirect/'
       'com.apple.Preferences://oauth-redirect'
       'com.apple.Preferences://oauth-redirect/'
   )

The dedicated scope ``gromox_eas`` issues only the ``gromox-eas`` access token
audience and protected canonical username. A direct Keycloak client requests
``openid profile email gromox_eas``. A client using AD FS resource or Microsoft
scope forms needs an explicitly configured compatible bridge profile. Merely
registering the client does not translate those forms. See ``oidc-eas.rst`` for
server settings, device provisioning and the remaining mobile validation work.

Server and client settings
--------------------------

On each Gromox server that belongs to this mail service, configure the same
Keycloak issuer and the fixed audiences in ``gromox.cfg``:

.. code-block:: ini

   http_auth_outlook = mixed
   imap_auth_oidc = true
   oidc_issuer = https://mail.example.com/auth/realms/grommunio
   oidc_audiences = gromox-mapi gromox-imap
   oidc_userid_claim = preferred_username
   oidc_userid_claim_fallback =

Every daemon accepts every audience listed in ``oidc_audiences``.

The bridge maps its allowed Outlook resource URLs to ``gromox_mapi`` and expects
``gromox-mapi`` in the signed access token. The Outlook client above registers
only the Windows broker redirect. Register additional redirects explicitly in
both Keycloak and the bridge only for clients that need them. Do not use
wildcards. Configure the named ``hiddenform`` Keycloak callback adjustment and
Windows authority trust described in ``gromox-oidc(7gx)`` and ``oidc-interop.rst``.
Keycloak provisioning alone does not replace those client and proxy settings.

Thunderbird IMAP and EWS
------------------------

The optional ``gromox-thunderbird`` public client permits both custom scopes.
The example in ``tools/thunderbird_oauth_provider`` requests
``openid profile email gromox_imap gromox_mapi offline_access``, the same list
as the provider generated by ``gromox-http``, so its access token carries both
fixed audiences. ``gromox_mapi`` covers the HTTP mail service, including
EWS. It is not a Microsoft Graph scope. Remove the unused custom scope from
both the provider and the client's optional scopes for a single protocol
installation. The example uses S256 PKCE, the embedded authentication window
and the exact ``https://localhost`` redirect. A system browser flow needs
Thunderbird's supported HTTP loopback redirect settings on both sides.

Use the realm's actual authorization and token endpoints in the provider.
Thunderbird talks directly to Keycloak, without the Outlook bridge. Register
the IMAP, EWS and authenticated Autodiscover hostnames in the provider's
``hostnames`` list. Its ``issuerIdentifier`` is the exact Keycloak realm issuer.
Do not use Microsoft's default client ID, tenant endpoints or EWS scope string
for this custom provider.

Install the provider before creating an account. For built-in EWS, select
manual Microsoft Exchange configuration and enter the HTTPS service URL
``https://mail.example.com/EWS/Exchange.asmx``. Select EWS, use the full canonical
mailbox address as the username, and choose OAuth2. An existing account's
explicit Microsoft OAuth overrides must not supersede the registered provider.
For IMAP, use the TLS mail hostname and OAuth2 instead. The Gromox HTTP daemon
must use ``http_auth_outlook = mixed`` or ``oidc`` for EWS Bearer authentication.
The switch applies to EWS regardless of the client's user agent.

Built-in EWS sends mail using EWS and does not need a separate SMTP submission
account. IMAP still requires a submission server with its own authentication
support. Gromox's delivery SMTP daemon does not provide SMTP AUTH. The provider
manifest configures authentication for Thunderbird's built-in protocols. It
does not install a third-party Exchange implementation or add calendar and
address book functionality. Validate account creation, folder synchronization,
sending and token refresh with the client being deployed. Provider registration
and token validation alone are not a complete EWS interoperability test.

Recovery and subsequent changes
-------------------------------

To examine a collision without modifying it, use the same ``object_id`` helper
and ``kc get``. Review and migrate a pre-existing client separately. Do not add
the ownership description just to bypass the check. Re-running the recipe with
``WITH_THUNDERBIRD=false`` or ``WITH_EAS=false`` leaves previously provisioned
objects in place. Disabling a feature is an explicit administrative change.

``created-paths.txt`` contains only objects created by that run. Removing a
new client and then its new scope removes its dedicated mappers as well. For
updates, ``updated-paths.tsv`` maps each exact endpoint to its ``*.before.json``
snapshot. Restore it with ``kc update ENDPOINT -f SNAPSHOT``. Mapper snapshots are separate because
updating a client scope representation does not restore its protocol mappers.
Never delete a scope still used by another client or revoke all sessions of a
user merely to clean up an authentication test.

References
----------

* `Keycloak Admin CLI <https://www.keycloak.org/docs/latest/server_admin/#admin-cli>`_
* `Keycloak Admin REST API <https://www.keycloak.org/docs-api/latest/rest-api/index.html>`_
* `Thunderbird custom OAuth for administrators <https://support.mozilla.org/en-US/kb/custom-oauth-administrators>`_
* `Thunderbird OAuth provider lookup <https://searchfox.org/comm-central/source/mailnews/base/src/OAuth2Providers.sys.mjs>`_
* `Thunderbird OAuth provider manifest schema <https://searchfox.org/comm-central/source/mail/components/extensions/schemas/oauth_provider.json>`_
* `Thunderbird and Exchange <https://support.mozilla.org/en-US/kb/thunderbird-and-exchange>`_

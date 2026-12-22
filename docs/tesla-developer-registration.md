# Tesla developer registration and key handshake

This document describes gates; it does not claim that a Tesla developer
application exists or is approved.

## Account and application

1. Sign in at Tesla Developer using a Tesla account with a verified email and
   multi-factor authentication. The account owner must provide or confirm the
   business identity and app purpose in Tesla's app-access request.
2. Submit the application/access request with the product name, public domain,
   intended API use, callback URL, and only the scopes required by the product.
   Tesla approval is a provider gate; approval creates access to the app's
   client ID and client secret.
3. In the approved app settings, set the allowed origin and callback to values
   that match the actual deployment. If the registration domain is
   `tesla.cai-techniek.nl`, keep that exact host consistent through Tesla's
   settings, the hosted key URL, the registration call, and the readback.
4. Keep client secrets, partner tokens, user tokens, and the private key in
   approved secret storage. Never put them in Git, a Pages artifact, DNS, a
   chat message, a public issue, or a log.

## Public key handshake

1. Generate a P-256 / `prime256v1` / `secp256r1` EC key pair locally in the
   approved secret location. Publish only the PEM-encoded public key at
   `https://tesla.cai-techniek.nl/.well-known/appspecific/com.tesla.3p.public-key.pem`.
2. Confirm by unauthenticated HTTPS GET that the URL returns the exact PEM
   bytes, HTTP 200 without a redirect, and no HTML or proxy page.
3. Obtain a Tesla **partner authentication token** through the approved
   application credentials. Tesla documents the `client_credentials` grant;
   the requested token audience is a Fleet API regional base URL. Do not paste
   credentials or tokens into chat or shell history.
4. Call Tesla's partner registration endpoint `POST /api/1/partner_accounts`
   using the partner token and the app domain. Tesla requires the domain to
   match the root domain represented by the app's `allowed_origins`. Tesla says
   each application must complete registration in each region of operation.
   The public endpoint page does not clearly document whether the current
   `domain` parameter belongs in the query string or a JSON body; public
   community examples conflict. Verify the current request schema in Tesla's
   developer portal or official API schema before making this POST.
5. Read the result through the authenticated
   `GET /api/1/partner_accounts/public_key?domain=tesla.cai-techniek.nl`
   endpoint and compare the returned public key with the exact deployed PEM.
6. Only after matching readback, record the Tesla registration evidence and
   proceed to separately authorized vehicle pairing or functional tests.

## Acceptance evidence and current holds

| Gate | Required evidence | Current state |
|---|---|---|
| Developer account | Signed-in account, verified email and MFA | UNKNOWN |
| App access | Tesla approval and app identity | UNKNOWN |
| App origin/callback | Readback of approved app settings | UNKNOWN |
| Key pair | Private key in approved local secret storage; public-key fingerprint | HOLD until the storage location is chosen and checked |
| Public host | Exact HTTPS GET, body hash, headers and no redirect | Not yet run |
| DNS | `tesla` CNAME readback and propagated resolver answer | Not yet changed |
| Tesla registration | Partner-token POST result, with credential redaction | Not run |
| Tesla readback | Authenticated key endpoint returns the same public key | Not run |
| Vehicle command | Separately authorized test vehicle and user-in-the-loop pairing | Out of scope until key registration passes |

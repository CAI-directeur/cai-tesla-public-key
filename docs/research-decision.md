# Tesla key hosting research and decision

Research snapshot: 2026-12-23, Europe/Amsterdam.

## Decision

Use a minimal public static host and an isolated `tesla.cai-techniek.nl`
subdomain. GitHub Pages is the first test candidate because GitHub Free permits
Pages from public repositories and standard Actions runners in public
repositories are free. The local test project contains only a synthetic P-256
public PEM. No GitHub repository, Pages site, Tesla application, DNS record, or
Tesla API registration has been created or changed by this research.

GitHub Pages is **not yet approved as the long-term production host**. GitHub's
usage rules say Pages must not be used as free web hosting for an online
business or SaaS. A one-file Tesla key-discovery endpoint is not a product UI or
transaction surface, but the official text does not explicitly exempt this
kind of supporting endpoint. Keep this policy interpretation open before
relying on it in production. Cloudflare Pages is a feasible fallback for a
subdomain: its docs describe a CNAME setup without changing the domain's
nameservers, but the Cloudflare account and deployment permissions are
unverified. Its custom-domain association must be configured before adding the
CNAME.

## Verified technical requirements

- Tesla requires a PEM-encoded EC public key on the application's domain at
  `/.well-known/appspecific/com.tesla.3p.public-key.pem`.
- The curve is secp256r1 / prime256v1. The private key must remain secret and
  must not be hosted.
- The host/domain used for registration must match the root domain in the
  Tesla application's `allowed_origins`. Tesla gives a subdomain example.
- Tesla's partner registration is `POST /api/1/partner_accounts` with a
  partner authentication token. The authenticated public-key endpoint is
  `GET /api/1/partner_accounts/public_key?domain={domain}` and returns a key
  readback to compare with the hosted PEM.
- Tesla's onboarding page requires a Tesla account with verified email and
  MFA, an app-access request, and the required app/use-case/legal business
  details. Approval provides app credentials. The partner-token flow uses
  `client_credentials` and a regional Fleet API audience.
- Tesla's public docs state that registration is required for each application
  and each region of operation. The exact current request encoding for the
  registration domain was not found on the readable official endpoint page;
  public examples conflict. Do not guess or issue a register POST before that
  contract is checked in the current official portal/API schema.

## Hosting and DNS implications

- GitHub Free Pages requires a public repo. GitHub Actions standard hosted
  runners are free for public repositories.
- The Pages upload action currently defaults `include-hidden-files` to false;
  the workflow must set it to true to include `.well-known`. The pinned action
  source confirms that the hidden-file exclusion is removed only when this
  option is true. `.nojekyll` is included to avoid Jekyll processing.
- GitHub recommends verifying the domain at account-level before binding a
  repository. Verification uses a GitHub-generated TXT challenge and protects
  immediate subdomains. Keep that TXT record in DNS.
- For a custom GitHub Pages subdomain, the DNS CNAME should point to the owner
  `CAI-directeur.github.io` host, without a repository path. The repo must also
  have the matching custom domain in its Pages settings. A domain must be
  associated in Cloudflare Pages before pointing a CNAME to it.
- Squarespace-managed DNS supports adding one CNAME by entering the subdomain
  label and target. Its current screen warns Google Workspace is managing the
  domain and that changes may affect functionality.
- The current Squarespace DNS screen showed existing apex/`www`, Google
  Workspace and email records and no `tesla` record. The root and existing
  records are not in scope for this change. A DNS-panel readback does not
  prove public DNS propagation.

## Validation already run locally

- Five Python tests pass: valid P-256 key; wrong curve rejected; private-key
  payload rejected; extra payload rejected; wrong CNAME rejected.
- Direct validator pass: exactly one valid public P-256 key, `.nojekyll`, no
  private payload.
- Loopback exact-path test: HTTP 200, no redirect, exact byte match; SHA-256
  `1166726de8f67c3ff8f48d43a01d030f30a8c93a489b062f2430916a5093d17d`.
- Loopback root returned 404. The test server was stopped after the check.
- No real Tesla key, private key, client secret, token, or live Tesla request
  was used.

## Open gates before external writes

1. Decide and verify GitHub Pages policy suitability for the eventual business
   use; use Cloudflare Pages if this remains questionable and an authorized
   Cloudflare account is available.
2. Ensure GitHub domain verification is available for the authenticated
   `CAI-directeur` owner; retain its TXT proof.
3. Deploy and read back the default GitHub Pages URL before touching DNS.
4. Then, only after the default-URL host test, add the GitHub challenge TXT and
   the `tesla` CNAME, associate the custom domain, enforce HTTPS, and verify
   the exact custom URL through public DNS and HTTP readback.
5. Before Tesla registration, establish the approved private-key storage and
   confirm the app's approved origin/callback and current register request
   schema. Registration and key readback remain independent Tesla-provider
   gates.

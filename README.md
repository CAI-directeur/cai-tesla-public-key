# CAI Tesla public-key endpoint

Status: **local implementation and synthetic-key checks only**. The PEM in
`site/` is a disposable test fixture. It is not a Tesla application key and
must not be registered with Tesla or used for vehicle commands.

This small static site is intended to expose exactly one public object at:

`https://tesla.cai-techniek.nl/.well-known/appspecific/com.tesla.3p.public-key.pem`

The private key must stay outside this repository, every build artifact, and
all public hosting. The public-key file is intentionally the only application
payload. The workflow pins GitHub-owned actions to commit SHAs and enables
hidden-file upload explicitly, because `.well-known` is a hidden directory.

## First validation sequence

1. Run `python -m unittest discover -s tests -v` and
   `python scripts/validate_public_key.py --root site`.
2. Deploy to the default GitHub Pages URL and verify the exact file is served
   byte-for-byte, with a successful HTTPS response and no redirect or HTML.
3. Verify `cai-techniek.nl` in the GitHub account Pages settings. Add and retain
   the GitHub-generated account-level TXT challenge before creating a CNAME;
   this protects its immediate subdomains from Pages takeovers.
4. Configure the GitHub Pages custom domain and add only the Squarespace DNS
   CNAME for `tesla` → `CAI-directeur.github.io`. Preserve the existing apex,
   `www`, Google Workspace, and mail records.
5. Verify the exact custom-domain URL publicly, record headers, bytes, SHA-256,
   DNS answer, and GitHub deployment ID.
6. Replace the disposable PEM with a real application public key only after
   its private counterpart has a separately approved local secret-storage
   location. Then repeat public readback before Tesla registration.

## Tesla registration boundary

The synthetic key is not to be sent to Tesla. Tesla's app-access request,
client credentials, partner-token flow, allowed origins, `POST
/api/1/partner_accounts`, and authenticated public-key readback are separate
gates. See `docs/tesla-developer-registration.md`. A successful Pages
deployment proves hosting only, not Tesla account approval, domain ownership,
registration, authorization, or command functionality.

## GitHub Pages plan

GitHub Pages is free for public repositories under GitHub Free. This repository
must therefore be public; the only committed payload is a public test PEM,
which contains no secret. GitHub's usage rules restrict use as a free host for
commercial websites and SaaS. This project serves a single protocol key file,
not a product UI or transaction flow, but this is still a documented policy
gate to review before treating the endpoint as a long-term production host.

No Squarespace DNS or Tesla app setting is changed by local tests.

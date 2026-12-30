# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub's **Report a vulnerability** button on the repository's **Security** tab, not in a public issue. You should get a reply within a week.

## Running it safely

- **Your ntfy topic is a password.** Anyone who knows it can read your alerts and send you fake ones. Use a long random name, keep it in the `NTFY_TOPIC` secret, and never commit it. For more protection, use a self-hosted ntfy server or ntfy access tokens.
- **Scope tokens tightly.** The scheduler's GitHub token should be fine-grained, limited to this repository, with Actions read and write only, and should expire. The Cloudflare token needs Radar Read only. Use a Bluesky app password, never your main password.
- **Treat alerts as leads, not facts.** Sources include unverified social posts and criminal leak-site claims. Early warnings are labelled as such. Confirm before acting.
- **No sensitive data in.** This tool reads public sources only. Don't add internal or classified feeds to it.

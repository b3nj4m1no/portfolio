# Security Policy

## Supported versions

This is a personal static website. Only the latest commit on `main`, which is what runs in production at [www.rnatthew.tech](https://www.rnatthew.tech), receives fixes. There are no releases or older branches to maintain.

## Reporting a vulnerability

Please report security issues privately, not in a public issue or pull request.

The preferred way is GitHub's private reporting: open the [Security tab](https://github.com/b3nj4m1no/portfolio/security) and click **Report a vulnerability**. If you can't use GitHub, send it through the [contact page](https://www.rnatthew.tech/contact/) and say that it is a security report, without putting the details in the first message. I'll reply with a better channel.

A useful report includes:

- the affected URL, file or setting
- the steps to reproduce it
- what you expected and what happened instead
- the impact, if you have a view on it

I'm one person doing this in my spare time. I'll try to acknowledge a report within a week and to tell you whether I can reproduce it and whether I consider it a vulnerability. I can't promise a fixed timeline, but I'll keep you updated on the status. Please give me a reasonable amount of time to fix the problem before disclosing it publicly. Once it's fixed, I'm happy to credit you, unless you'd rather stay anonymous.

## Scope

In scope:

- the site at `www.rnatthew.tech` and the redirect from `rnatthew.tech`
- the CMS at `/admin/` and its login flow, including the OAuth callback at `/api/callback`
- the configuration in this repository: `vercel.json`, `config/`, `layouts/`, `static/admin/` and the GitHub Actions workflows
- secrets or credentials exposed in the repository or its history

Out of scope: problems in third-party services and code that the site only uses. Please report those to the right place:

- the [Blowfish](https://github.com/nunocoracao/blowfish) theme, to its maintainers (if the problem is in one of my overrides in `layouts/`, it is in scope)
- [Decap CMS](https://github.com/decaporg/decap-cms), to its maintainers
- the Buy Me a Coffee widget, to Buy Me a Coffee
- the contact form backend, to Formspree
- the hosting platform, to Vercel
- GitHub itself, to GitHub

Not useful as reports:

- automated scanner output with no demonstrated impact
- missing headers or best-practice suggestions without a concrete attack
- denial-of-service or volume-based testing

## Testing guidelines

Test only against your own accounts and data. Please don't try to access other people's data, use social engineering against me or anyone else, or run tests that degrade the site for other visitors. If you stick to this and report in good faith, I won't take action against you.

# Security Policy

## Supported versions

This is a personal static website. Only the latest commit on `main`, which is what runs in production at [www.rnatthew.tech](https://www.rnatthew.tech), receives fixes. There are no releases or older branches to maintain.

## Reporting a vulnerability

Please report security issues privately, not in a public issue.

Use GitHub's private reporting: go to the [Security tab](https://github.com/b3nj4m1no/portfolio/security) and click **Report a vulnerability**. If that doesn't work for you, use the form on the [contact page](https://www.rnatthew.tech/contact/) and mention that it is a security report.

A useful report includes:

- the affected URL or file
- the steps to reproduce it
- what you expected to happen and what happened instead
- the impact, if you have a view on it

I'm one person doing this in my spare time. I'll try to reply within a week, and I'll tell you if I can't reproduce the issue or if I don't consider it a vulnerability. Once it's fixed, I'm happy to credit you, unless you'd rather stay anonymous.

## Scope

In scope: the site itself and the configuration in this repository (`vercel.json`, `config/`, `layouts/`, the GitHub Actions workflows).

Out of scope: issues in third-party services and code that the site only uses. Please report those to the right place:

- the [Blowfish](https://github.com/nunocoracao/blowfish) theme, to its maintainers
- the Buy Me a Coffee widget, to Buy Me a Coffee
- the contact form backend, to Formspree
- the hosting platform, to Vercel

Automated scanner output with no demonstrated impact, and denial-of-service or volume-based testing, are not useful reports.

Please don't test against other people's data or use social engineering against me or anyone else.

# Matthew Gasparetti — Portfolio

Source code for [rnatthew.tech](https://www.rnatthew.tech/), a personal site built with Hugo and the Blowfish theme.

## Requirements

- Hugo Extended `0.146.0`
- Git

Blowfish is included as a Git submodule, pinned to `v2.98.0`.

## Local development

Clone the repository with its submodules:

```sh
git clone --recurse-submodules https://github.com/b3nj4m1no/portfolio.git
cd portfolio
hugo server --buildDrafts
```

Open [http://localhost:1313](http://localhost:1313). For an existing checkout, initialize the theme with:

```sh
git submodule update --init --recursive
```

## Build and deployment

Build the production site locally with:

```sh
hugo --minify
```

Hugo writes the generated site to `public/`. The project is deployed on Vercel; `vercel.json` pins the Hugo version and configures the canonical `www` domain redirect and response headers.

## Project structure

| Path | Purpose |
| --- | --- |
| `content/` | Site pages and blog posts |
| `config/_default/` | Hugo and Blowfish configuration |
| `assets/` | Custom CSS and image assets |
| `layouts/` | Hugo template overrides |
| `themes/blowfish/` | Blowfish theme submodule |
| `.github/workflows/ci.yml` | Build, link-check, and Lighthouse workflow |

The site publishes its sitemap at `/sitemap.xml`, its crawler rules at `/robots.txt`, and RSS feeds at `/index.xml` and `/blog/index.xml`.

## Checks

GitHub Actions runs on pushes and pull requests. It builds the site with `hugo --minify`, checks links in the generated HTML, and runs Lighthouse CI. Lighthouse reports are uploaded as workflow artifacts.

## License

This repository has limited-use terms; see [LICENSE](LICENSE) before using or reusing its code or content. Hugo and Blowfish are distributed under their own licenses.

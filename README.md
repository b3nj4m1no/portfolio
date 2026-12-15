# rnatthew.tech

Source for my personal site and blog, [rnatthew.tech](https://www.rnatthew.tech). It's a static site built with [Hugo](https://gohugo.io/) and the [Blowfish](https://github.com/nunocoracao/blowfish) theme, hosted on Vercel.

![Screenshot of the home page](assets/screenshot.png)

## Running it locally

You need Git and Hugo Extended 0.146.0. That's the version Vercel and CI use, so a newer or older one may build differently.

```sh
git clone --recurse-submodules https://github.com/b3nj4m1no/portfolio.git
cd portfolio
hugo server --buildDrafts
```

The site is then at http://localhost:1313. If you cloned without `--recurse-submodules`, the `themes/` folder will be empty. Fix it with:

```sh
git submodule update --init --recursive
```

To produce the production build: `hugo --minify`. The output goes to `public/`.

## How it's put together

- `content/` holds the pages and blog posts.
- `config/_default/` holds the Hugo and Blowfish settings.
- `layouts/` and `assets/` hold my template overrides and custom CSS. I try to keep the overrides few, since each one has to be checked when the theme is updated.
- `themes/blowfish` is a Git submodule pinned to v2.98.0.
- `vercel.json` pins the Hugo version, redirects the bare domain to `www` and sets the security headers.

## Deployment and checks

Vercel builds and publishes every push to `main`. The GitHub Actions workflow in `.github/workflows/ci.yml` builds the site, checks the links in the generated HTML and runs Lighthouse CI. The Lighthouse reports are saved as workflow artifacts.

## License

See [LICENSE](LICENSE). The terms for this repository are limited, so check them before reusing any code or content. Hugo and Blowfish keep their own licenses.

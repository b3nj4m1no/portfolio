# rnatthew.tech

Source for my personal site and blog, [rnatthew.tech](https://www.rnatthew.tech). It's a static site built with [Hugo](https://gohugo.io/) and the [Blowfish](https://github.com/nunocoracao/blowfish) theme, hosted on Vercel.

![Screenshot of the home page](assets/screenshot.png)

## Running it locally

You need Git and Hugo Extended 0.154.5. That's the version Vercel and CI use, so a newer or older one may build differently.

```sh
git clone --recurse-submodules https://github.com/b3nj4m1no/portfolio.git
cd portfolio
hugo server --buildDrafts
```

The site is then at http://localhost:1313. If you cloned without `--recurse-submodules`, the `themes/` folder will be empty. Fix it with:

```sh
git submodule update --init --recursive
```

To produce the production build: `hugo --cleanDestinationDir --minify`. The output goes to `public/`; cleaning the destination removes pages for content deleted since the previous local build.

## How it's put together

- `content/` holds the pages and blog posts.
- `config/_default/` holds the Hugo and Blowfish settings.
- `layouts/` and `assets/` hold my template overrides and custom CSS. I try to keep the overrides few, since each one has to be checked when the theme is updated.
- `themes/blowfish` is a Git submodule pinned to v2.98.0.
- `vercel.json` pins the Hugo version, redirects the bare domain to `www` and sets the security headers.

## Deployment and checks

Vercel builds and publishes every push to `main`. The GitHub Actions workflow in `.github/workflows/ci.yml` builds the site, checks the links in the generated HTML and runs Lighthouse CI. The Lighthouse reports are saved as workflow artifacts.

## CMS

The admin panel is available at `/admin/`. The **Blog directory** collection edits the Hugo section bundle at `content/blog/_index.md`; it uses `_index` as its nested collection index file and cannot delete or create section files. Unpublish the section with its draft checkbox so the Hugo branch-bundle path stays intact. **Blog posts** is a separate nested Explorer-style collection for Markdown page bundles under `content/blog`; category folders are represented by paths in the post tree, while individual posts remain `index.md` page bundles. Saving a post opens a pull request; publishing it squashes the changes into one commit on `main`. New posts default to `draft: true` and stay off the public site until you clear that field.

To enable login, create a GitHub OAuth App with homepage `https://www.rnatthew.tech` and callback `https://www.rnatthew.tech/api/callback`. Add `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` to the Vercel project environment variables; `SITE_ORIGIN` is optional and defaults to `https://www.rnatthew.tech`. Login is only expected to work on the production host, not preview deployments.

The OAuth token uses the `public_repo` scope, which can write to all public repositories the account can access. Decap also checks that the signed-in user can write to this repository. For a smaller exposure, consider a dedicated GitHub account or organization for the site.

For local CMS testing, copy `config.local.example.yml` to `static/admin/config.local.yml` and set its `backend.branch` to the branch you are testing. On localhost, the admin uses this ignored local config; the published site continues to use `static/admin/config.yml` and its `main` branch. After changing CMS configuration, rebuild `public/` and reload `/admin/` so the open CMS page does not keep its old configuration. Build the site with `hugo --cleanDestinationDir --minify`, then serve the generated `public/` directory with `python3 -m http.server 1313 --directory public` and run `MODE=git npx decap-server` in separate terminals. Open `http://localhost:1313/admin/`. Do not run `hugo server` against the same checkout while the Git proxy is active: the proxy checks out workflow branches in that worktree, so a concurrent build can render a mixture of branches. After CMS changes are published, stop the proxy and rebuild the site. The proxy's default filesystem mode does not support the editorial workflow; Git mode does, but commits every repository change, so keep unrelated changes out of the checkout. To unpublish while keeping a page or post editable, check its draft field and publish that workflow change; use Delete only to remove a post file.

## License

See [LICENSE](LICENSE). The terms for this repository are limited, so check them before reusing any code or content. Hugo and Blowfish keep their own licenses.

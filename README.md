# rnatthew.tech

Source for my personal site and blog, [rnatthew.tech](https://www.rnatthew.tech). It's a static site built with [Hugo](https://gohugo.io/) and the [Blowfish](https://github.com/nunocoracao/blowfish) theme, hosted on Vercel. Posts are edited through [Decap CMS](https://decapcms.org/).

![Screenshot of the home page](docs/screenshot.png)

## Running it locally

You need Git and Hugo Extended 0.154.5. That's the version Vercel and CI use, so a different one may build differently.

```sh
git clone --recurse-submodules https://github.com/b3nj4m1no/portfolio.git
cd portfolio
hugo server --buildDrafts
```

The site is then at http://localhost:1313. If you cloned without `--recurse-submodules`, the `themes/` folder will be empty. Fix it with:

```sh
git submodule update --init --recursive
```

The production build is `hugo --cleanDestinationDir --minify`. It writes to `public/` and removes pages left over from content you've since deleted.

## How it's put together

- `content/` holds the pages and blog posts.
- `config/_default/` holds the Hugo and Blowfish settings.
- `layouts/` and `assets/` hold my template overrides and custom CSS. I keep the overrides few, since each one has to be checked when the theme is updated.
- `static/admin/` holds the CMS configuration.
- `themes/blowfish` is a Git submodule pinned to v2.98.0.
- `vercel.json` pins the Hugo version, redirects the bare domain to `www` and sets the security headers.

## Deployment and checks

Vercel builds and publishes every push to `main`. The workflow in `.github/workflows/ci.yml` builds the site, checks the links in the generated HTML and runs Lighthouse CI. The Lighthouse reports are saved as workflow artifacts.

## Writing with the CMS

The admin panel is at `/admin/`. It has two collections:

- **Blog posts** is a tree view of the page bundles under `content/blog`. Folders are categories, and each post is an `index.md`.
- **Blog directory** edits `content/blog/_index.md`, the section page. It can't create or delete files. To hide the section, tick its draft checkbox rather than deleting it, so the Hugo bundle structure stays intact.

The editorial workflow is on. Saving a post opens a pull request, and publishing squashes it into one commit on `main`. New posts start with `draft: true` and stay off the site until you clear that field. To take a post down but keep it editable, set it back to draft and publish that change. Use Delete only to remove the post file itself.

### Setting up login

1. Create a GitHub OAuth App with homepage `https://www.rnatthew.tech` and callback `https://www.rnatthew.tech/api/callback`.
2. Add `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` to the Vercel environment variables. `SITE_ORIGIN` is optional and defaults to `https://www.rnatthew.tech`.

Login only works on the production host, not on preview deployments.

The OAuth token uses the `public_repo` scope, which can write to every public repository the account has access to. Decap also checks that the signed-in user can write to this one, but for a smaller exposure consider a dedicated GitHub account or organization for the site.

### Testing the CMS locally

On localhost the admin reads `static/admin/config.local.yml`, which is git-ignored, instead of the production `static/admin/config.yml`.

1. Copy `config.local.example.yml` to `static/admin/config.local.yml` and set `backend.branch` to the branch you're testing.
2. Build with `hugo --cleanDestinationDir --minify`.
3. In one terminal, serve the result: `python3 -m http.server 1313 --directory public`.
4. In another, start the Git proxy: `MODE=git npx decap-server`.
5. Open http://localhost:1313/admin/.

A few things to know:

- Don't run `hugo server` on the same checkout while the proxy is active. The proxy checks out workflow branches in that worktree, so a concurrent build can mix branches.
- The proxy's default filesystem mode doesn't support the editorial workflow. Git mode does, but it commits every change in the repository, so keep unrelated edits out of the checkout.
- After changing the CMS configuration, rebuild `public/` and reload `/admin/`, or the open page keeps the old configuration.
- When you're done, stop the proxy and rebuild the site.

## License

See [LICENSE](LICENSE). The terms for this repository are limited, so check them before reusing any code or content. Hugo and Blowfish keep their own licenses.

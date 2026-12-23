# apppass — Documentation site

This folder contains the source of the `apppass` documentation site. It is a **VitePress** project; every page is plain Markdown so the content can also be browsed directly on GitHub.

## Local preview

From this directory:

```bash
npm install
npm run docs:dev
```

VitePress starts on `http://localhost:5173/apppass/` with hot reload.

## Build a static site

```bash
npm run docs:build
```

Output is written to `.vitepress/dist/`. Serve with any static host (GitHub Pages, Netlify, Cloudflare Pages, nginx...).

```bash
npm run docs:preview
```

## Theme

The color palette in `.vitepress/theme/custom.css` is derived directly from Binary Coffee (`assets/binarycoffee.png`): `#31AD7E` (signature emerald jade), `#000000` (obsidian ink), `#0A120F` (deep vault slate), `#6EE7B7` (mint highlight), paired with crisp 2x PNG captures of both the interactive TUI and all 35 CLI commands.

## Contributing

Every Markdown file links back to GitHub via an "Edit this page on GitHub" link (see `editLink` in `config.ts`). PRs welcome.

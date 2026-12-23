import { defineConfig } from 'vitepress';

export default defineConfig({
  title: 'apppass',
  description:
    'OS-native CLI & interactive TUI password, 2FA, and SSH key manager built in safe Rust.',
  lang: 'en-US',
  cleanUrls: true,
  lastUpdated: true,
  base: '/apppass/',

  head: [
    ['link', { rel: 'icon', type: 'image/png', href: '/apppass/binarycoffee.png' }],
    ['meta', { name: 'theme-color', content: '#31AD7E' }],
    ['meta', { property: 'og:title', content: 'apppass — Binary Coffee' }],
    [
      'meta',
      {
        property: 'og:description',
        content:
          'Generate, encrypt, audit, and inject credentials from your OS keyring — by CLI or interactive TUI.',
      },
    ],
    ['meta', { property: 'og:type', content: 'website' }],
  ],

  themeConfig: {
    logo: '/binarycoffee.png',
    siteTitle: 'apppass',

    nav: [
      { text: 'Why apppass', link: '/why-apppass' },
      { text: 'Guide', link: '/quick-start' },
      { text: 'CLI Commands', link: '/commands/' },
      { text: 'Interactive TUI', link: '/tui/' },
      { text: 'Packaging', link: '/packaging/' },
      {
        text: 'v2.1.0',
        items: [
          { text: 'Releases', link: 'https://github.com/stescobedo92/apppass/releases' },
          { text: 'Changelog', link: 'https://github.com/stescobedo92/apppass/blob/main/CHANGELOG.md' },
          { text: 'Crates.io', link: 'https://crates.io/crates/apppass' },
          { text: 'Security Policy', link: 'https://github.com/stescobedo92/apppass/blob/main/SECURITY.md' },
        ],
      },
    ],

    sidebar: {
      '/': [
        {
          text: 'Getting Started',
          items: [
            { text: 'Introduction', link: '/' },
            { text: 'Why Use apppass?', link: '/why-apppass' },
            { text: 'Installation', link: '/install' },
            { text: 'Quick Start', link: '/quick-start' },
            { text: 'Security & Architecture', link: '/architecture' },
          ],
        },
        {
          text: 'CLI Command Reference',
          collapsed: false,
          items: [
            { text: 'Overview (All 35 Commands)', link: '/commands/' },
            { text: 'Vault Entries (CRUD)', link: '/commands/vault-entries' },
            { text: 'Trash, Restore & History', link: '/commands/trash-and-history' },
            { text: 'Generator, 2FA, QR & Login', link: '/commands/generator-and-login' },
            { text: 'Master Password, Lock & Audit', link: '/commands/security-and-lock' },
            { text: 'Multi-Vault, Config & Doctor', link: '/commands/vaults-and-config' },
            { text: 'Export, Import, Sync & Backup', link: '/commands/backup-sync-transfer' },
            { text: 'Run, Git, SSH Agent & Shell', link: '/commands/developer-workflows' },
          ],
        },
        {
          text: 'Interactive TUI Guide',
          collapsed: false,
          items: [
            { text: 'TUI Overview & Keymap', link: '/tui/' },
            { text: 'Unlock, Menu, List & Create', link: '/tui/navigation-and-entries' },
            { text: 'Details, Secrets, 2FA, QR & SSH', link: '/tui/secrets-2fa-and-ssh' },
            { text: 'Audit, Sync, Vaults & Security Hub', link: '/tui/audit-sync-and-security' },
          ],
        },
        {
          text: 'Distribution',
          collapsed: false,
          items: [{ text: 'Packaging & Verification', link: '/packaging/' }],
        },
      ],
    },

    socialLinks: [{ icon: 'github', link: 'https://github.com/stescobedo92/apppass' }],

    search: {
      provider: 'local',
    },

    editLink: {
      pattern: 'https://github.com/stescobedo92/apppass/edit/main/docs/:path',
      text: 'Edit this page on GitHub',
    },

    footer: {
      message: 'Released under the GPL-3.0-only License.',
      copyright: 'Copyright © 2026 Sergio Triana Escobedo · Binary Coffee',
    },

    outline: {
      level: [2, 3],
      label: 'On this page',
    },
  },
});

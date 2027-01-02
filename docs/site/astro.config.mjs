import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
  site: 'https://pete-builds.github.io',
  base: '/mcp-unifi',
  integrations: [
    starlight({
      title: 'mcp-unifi',
      description: 'Self-hosted UniFi MCP server. Multi-site config, dry-run previews, JSONL audit log. Network + Protect + Access.',
      social: [
        { icon: 'github', label: 'GitHub', href: 'https://github.com/pete-builds/mcp-unifi' }
      ],
      sidebar: [
        { label: 'Getting Started', link: '/getting-started/' },
        {
          label: 'Install',
          items: [
            { label: 'Docker', link: '/install/docker/' },
            { label: 'Claude Desktop (.dxt)', link: '/install/dxt/' },
            { label: 'Helm', link: '/install/helm/' },
            { label: 'uvx / pipx', link: '/install/uvx/' },
          ],
        },
        {
          label: 'Guides',
          items: [
            { label: 'Multi-Site Setup', link: '/guides/multi-site/' },
            { label: 'Access Setup', link: '/guides/access-setup/' },
            { label: 'Dry-Run & Audit Log', link: '/guides/dry-run-audit/' },
            { label: 'Backup and Restore', link: '/guides/backup-restore/' },
            { label: 'Authentication', link: '/guides/auth/' },
            { label: 'Security Model', link: '/guides/security/' },
            { label: 'UniFi Network 11', link: '/guides/network-11/' },
            { label: 'Upgrade and Roll Back', link: '/guides/migration/' },
            { label: 'Troubleshooting', link: '/guides/troubleshooting/' },
          ],
        },
        {
          label: 'Recipes',
          items: [
            { label: 'Claude Desktop', link: '/recipes/claude-desktop/' },
            { label: 'Claude Code', link: '/recipes/claude-code/' },
            { label: 'Codex', link: '/recipes/codex/' },
            { label: 'Cursor', link: '/recipes/cursor/' },
            { label: 'Cline', link: '/recipes/cline/' },
            { label: 'Any MCP Client', link: '/recipes/generic/' },
          ],
        },
        {
          label: 'Reference',
          items: [
            { label: 'Compatibility', link: '/reference/compatibility/' },
            { label: 'Settings Coverage', link: '/reference/coverage/' },
            { label: 'Network Tools', link: '/reference/network/' },
            { label: 'Protect Tools', link: '/reference/protect/' },
            { label: 'Access Tools', link: '/reference/access/' },
            { label: 'Configuration', link: '/reference/configuration/' },
            { label: 'Tool Manifest (auto)', link: '/tools/' },
          ],
        },
        { label: 'Changelog', link: '/changelog/' },
      ],
      editLink: {
        baseUrl: 'https://github.com/pete-builds/mcp-unifi/edit/main/docs/site/',
      },
    }),
  ],
});

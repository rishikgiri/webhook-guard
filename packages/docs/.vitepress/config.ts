import { defineConfig } from "vitepress";

const repo = "https://github.com/rishikgiri/webhook-guard";

export default defineConfig({
  title: "Webhook Guard",
  description: "Secure and reliable webhook infrastructure for Node.js",
  cleanUrls: true,
  sitemap: { hostname: "https://webhook-guard.rishikeshkumar7301.workers.dev" },
  lastUpdated: true,

  themeConfig: {
    nav: [
      { text: "Home", link: "/" },
      { text: "Guide", link: "/guide/introduction" },
      { text: "API", link: "/api/reference" },
      { text: "Examples", link: "/examples/express" },
      { text: "GitHub", link: repo }
    ],

    sidebar: {
      "/guide/": [
        {
          text: "Getting Started",
          items: [
            { text: "Introduction", link: "/guide/introduction" },
            { text: "Installation", link: "/guide/installation" },
            { text: "Quick Start", link: "/guide/quick-start" }
          ]
        },
        {
          text: "Security",
          items: [
            { text: "Signature Verification", link: "/guide/signatures" },
            { text: "Replay Protection", link: "/guide/replay-protection" },
            { text: "Rotation & Formats", link: "/guide/rotation-and-formats" }
          ]
        }
      ],
      "/api/": [
        {
          text: "API Reference",
          items: [{ text: "Reference", link: "/api/reference" }]
        }
      ],
      "/examples/": [
        {
          text: "Examples",
          items: [{ text: "Express", link: "/examples/express" }]
        }
      ]
    },

    search: { provider: "local" },

    socialLinks: [{ icon: "github", link: repo }],

    footer: {
      message: "Released under the MIT License.",
      copyright: "Copyright © 2026 Webhook Guard"
    }
  }
});

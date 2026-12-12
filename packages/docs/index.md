---
layout: home
hero:
  name: Webhook Guard
  text: Secure Webhook Infrastructure for Node.js
  tagline: Verify signatures with the exact raw bytes, in constant time, with zero runtime dependencies.
  actions:
    - theme: brand
      text: Get Started
      link: /guide/introduction
    - theme: alt
      text: View GitHub
      link: https://github.com/rishikgiri/webhook-guard

features:
  - title: Secure Verification
    details: HMAC-SHA256 verification over raw request bytes with constant-time comparison.
  - title: Zero Dependencies
    details: Built only on node:crypto. Nothing extra in your supply chain.
  - title: TypeScript First
    details: Fully typed API, shipped as ESM and CommonJS.
  - title: Replay Protection
    details: Verify signed timestamps within a configurable tolerance window.
  - title: Secret Rotation
    details: Accept several secrets during a rotation, in constant time.
  - title: Open Source
    details: MIT licensed. Build and improve webhook infrastructure together.
---

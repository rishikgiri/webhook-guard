# Introduction

Webhook Guard is a Node.js toolkit for securely verifying
and processing incoming webhook events.

## Why Webhook Guard?

Webhook integrations can fail because of:

- Invalid or forged signatures
- Duplicate events
- Temporary server failures
- Unreliable retry handling

Webhook Guard aims to make these workflows easier and safer.

## Current status

Webhook Guard is under active development. Version `0.1.0` ships:

| Feature                                 | Status    |
| --------------------------------------- | --------- |
| Generic HMAC-SHA256 (hex) verification  | Available |
| Timestamp-aware verification (replay)   | Planned   |
| Provider adapters (Stripe, GitHub, ...) | Planned   |
| Idempotency                             | Planned   |
| Retry policies                          | Planned   |

Check the GitHub repository for the latest progress.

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

| Feature                                      | Status    |
| -------------------------------------------- | --------- |
| HMAC-SHA256 body verification                | Available |
| Timestamp-aware verification (replay window) | Available |
| Secret rotation                              | Available |
| Hex / base64 signatures, required prefix     | Available |
| Provider adapters                            | Planned   |
| Idempotency                                  | Planned   |
| Retry policies                               | Planned   |

Check the GitHub repository for the latest progress.

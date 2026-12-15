# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- CLN on-chain transactions report confirmations when the transaction block
  height and the CLN-observed tip reconcile (`tip - height + 1`; height zero
  reports zero). Wallet net, direction, fee and time remain not reported
  because `listtransactions` does not expose them.
- Password authentication as a first-class sign-in method (Argon2id hash in the
  journal, `auth set-password` host command, `POST /api/v1/auth/password`, and
  the session's `auth_method`). `api.auth_methods` selects the enabled methods,
  including password-only deployments.
- `api.allow_insecure_http` for an explicit plain HTTP LAN origin behind the
  same-host UI proxy; cookies drop the `__Host-` prefix and `Secure` in that
  mode, and passkey login is rejected because WebAuthn requires a secure
  context.
- Docker installation with persistent state and optional Caddy HTTPS, plus a
  copyable single-service systemd unit for hosts without Docker.

### Fixed

- CLN channels with an unknown peer now appear with `peer_pubkey: null`
  instead of causing the channel list to be marked incomplete.

## [1.0.0]

### Added

- First release of the Lightning Driver backend for managing LND (gRPC and REST),
  Core Lightning (REST) and Bitcoin Core (RPC) nodes from one configuration.
- `lightning-client`: shared node and operation models, monetary types, settings
  and validation, including local BOLT11 invoice decoding.
- `lightning-driver-api`: HTTP API and host enrollment/recovery commands, passkey and Nostr
  authentication, persistent sessions, node reads and policy-checked mutations
  backed by a SQLite operation journal.
- Disposable synthetic nodes for development and tests, systemd installation
  scripts and an operations runbook.

[1.0.0]: https://github.com/jfrader/lightning-driver/releases/tag/v1.0.0

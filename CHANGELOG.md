# Changelog

## [0.9.3](https://github.com/workos/authkit-session/compare/v0.9.2...v0.9.3) (2026-12-04)


### Bug Fixes

* accept any JWT algorithm the JWKS can verify ([#80](https://github.com/workos/authkit-session/issues/80)) ([e5b1772](https://github.com/workos/authkit-session/commit/e5b1772ec27f6b2c7f7780c467433656c1399911))

## [0.9.2](https://github.com/workos/authkit-session/compare/v0.9.1...v0.9.2) (2026-11-30)


### Bug Fixes

* enforce explicit JWT algorithm allowlist ([#79](https://github.com/workos/authkit-session/issues/79)) ([c4d69e7](https://github.com/workos/authkit-session/commit/c4d69e7fec62e18ff3f4014e6914123895fdbb42))
* point missing-config errors to npx workos@latest install ([#66](https://github.com/workos/authkit-session/issues/66)) ([236a00d](https://github.com/workos/authkit-session/commit/236a00d7a92395aa077c3decb437a3edbd8188ff))

## [0.9.1](https://github.com/workos/authkit-session/compare/v0.9.0...v0.9.1) (2026-11-05)


### Bug Fixes

* **session:** Reject non-user access tokens in session cookies ([#70](https://github.com/workos/authkit-session/issues/70)) ([e484381](https://github.com/workos/authkit-session/commit/e4843816a7f60dc0db509fdf4ee78fedeb93152d))

## [0.9.0](https://github.com/workos/authkit-session/compare/v0.8.0...v0.9.0) (2026-11-04)


### Features

* Add optional issuer config for access token validation ([#54](https://github.com/workos/authkit-session/issues/54)) ([489b6fe](https://github.com/workos/authkit-session/commit/489b6fea8409bfedaf848151ff2c244c4611f3a7))


### Bug Fixes

* seal sessions from @workos-inc/node 12 and revive user timestamps ([#69](https://github.com/workos/authkit-session/issues/69)) ([6710708](https://github.com/workos/authkit-session/commit/6710708d412aabb2df778ca573e1c0757aafdf19))

## [0.8.0](https://github.com/workos/authkit-session/compare/v0.7.1...v0.8.0) (2026-10-19)


### Features

* support keyless PKCE public clients ([#59](https://github.com/workos/authkit-session/issues/59)) ([9d45629](https://github.com/workos/authkit-session/commit/9d45629a7bd09d4a452bbd49ef29c00fe910a745))


### Bug Fixes

* include missing optionalKeys when building config from env ([#51](https://github.com/workos/authkit-session/issues/51)) ([51382bf](https://github.com/workos/authkit-session/commit/51382bfcef82f4a09954c0b2260cea38e12192b1))
* keep normalized return paths same-origin ([#57](https://github.com/workos/authkit-session/issues/57)) ([831221e](https://github.com/workos/authkit-session/commit/831221e41f7484dea86bbd2fd4913ceff2e6b379))
* trigger release PR checks with SDK App token ([#60](https://github.com/workos/authkit-session/issues/60)) ([8ead812](https://github.com/workos/authkit-session/commit/8ead8120cfcf602dde2b5c44c195b78e220a1846))

## [0.7.1](https://github.com/workos/authkit-session/compare/v0.7.0...v0.7.1) (2026-06-26)


### Bug Fixes

* **factory:** add clearPendingVerifierByName to createAuthService proxy ([#45](https://github.com/workos/authkit-session/issues/45)) ([e4ae754](https://github.com/workos/authkit-session/commit/e4ae7548e4ce3277e1531ece7cbd62dfbbf593dc))

## [0.7.0](https://github.com/workos/authkit-session/compare/v0.6.0...v0.7.0) (2026-06-25)


### Features

* support maxAge authorization param (@workos-inc/node &gt;= 10.6) ([#49](https://github.com/workos/authkit-session/issues/49)) ([34ca118](https://github.com/workos/authkit-session/commit/34ca118cf94457b8dd7ca44e48be39073d78e246))


### Bug Fixes

* Improve PKCE cookie missing error message ([#46](https://github.com/workos/authkit-session/issues/46)) ([bc27d2b](https://github.com/workos/authkit-session/commit/bc27d2b423fd1fb893254e494d9f08449f5fe56b))

## [0.6.0](https://github.com/workos/authkit-session/compare/v0.5.4...v0.6.0) (2026-06-15)


### Features

* bound pending PKCE verifier cookies with eviction ([#42](https://github.com/workos/authkit-session/issues/42)) ([c49e54d](https://github.com/workos/authkit-session/commit/c49e54dc59b31458b652723243bb113c7646e78f))

## [0.5.4](https://github.com/workos/authkit-session/compare/v0.5.3...v0.5.4) (2026-06-11)


### Bug Fixes

* allow @workos-inc/node v10 as peer dependency ([#40](https://github.com/workos/authkit-session/issues/40)) ([d210434](https://github.com/workos/authkit-session/commit/d2104347cadcb02e75e28b8842730f03fbade4aa))

## [0.5.3](https://github.com/workos/authkit-session/compare/v0.5.2...v0.5.3) (2026-06-04)


### Bug Fixes

* rename workflow to release.yml to match npm trusted publisher ([42efdca](https://github.com/workos/authkit-session/commit/42efdcae418340cff15d24da18f7d8f39d5a44db))
* retry token refresh once on rate limit ([#39](https://github.com/workos/authkit-session/issues/39)) ([edcfb2a](https://github.com/workos/authkit-session/commit/edcfb2a091f28628cda54949727c1f613cf15be2))

## [0.5.2](https://github.com/workos/authkit-session/compare/v0.5.1...v0.5.2) (2026-05-18)


### Bug Fixes

* deduplicate concurrent server-side token refresh calls ([#33](https://github.com/workos/authkit-session/issues/33)) ([00550ad](https://github.com/workos/authkit-session/commit/00550adfc2827ed0a2467cf842d598853b036455))
* don't format CHANGELOG.md ([#35](https://github.com/workos/authkit-session/issues/35)) ([ab8082f](https://github.com/workos/authkit-session/commit/ab8082f9939fe0fdc9c6cf0d75c4ccd2c52adea2))
* drop GitHub App token from release-please workflow ([#36](https://github.com/workos/authkit-session/issues/36)) ([8b967a5](https://github.com/workos/authkit-session/commit/8b967a5ed1166c9649d18943c2ad5ecbce5a31dc))
* move @workos-inc/node to peerDependencies ([#32](https://github.com/workos/authkit-session/issues/32)) ([7675c4b](https://github.com/workos/authkit-session/commit/7675c4b193126c3a5a4f6d68cde878a45afbdc39))

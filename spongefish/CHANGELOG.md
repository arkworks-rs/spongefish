# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.9.1](https://github.com/arkworks-rs/spongefish/compare/v0.9.0...v0.9.1) - 2026-12-04

### Fixed

- *(digest)* count squeezed bytes in u64 so 32-bit and 64-bit parties agree ([#328](https://github.com/arkworks-rs/spongefish/pull/328))

## [0.9.0](https://github.com/arkworks-rs/spongefish/compare/v0.8.0...v0.9.0) - 2026-11-09

### Added

- *(spongefish)* evaluate verifier output for candidate prover messages ([#306](https://github.com/arkworks-rs/spongefish/pull/306))
- make digest an optional default-enabled dependency ([#284](https://github.com/arkworks-rs/spongefish/pull/284))

### Fixed

- [**breaking**] use shared NARG readers in parser callbacks
- *(derive)* add Default bounds for skipped generic fields ([#289](https://github.com/arkworks-rs/spongefish/pull/289))

### Other

- *(pow)* [**breaking**] separate puzzle strategy from transcript execution
- *(pow)* [**breaking**] remove BLAKE3 and Keccak backends
- fix instantiations links on current nightly ([#281](https://github.com/arkworks-rs/spongefish/pull/281))

## [0.8.0](https://github.com/arkworks-rs/spongefish/compare/v0.7.4...v0.8.0) - 2026-09-30

### Added

- *(codecs)* add Encoding and FromNarg for String ([#269](https://github.com/arkworks-rs/spongefish/pull/269))
- *(transcript)* make prover_only infallible and add Witness combinators ([#262](https://github.com/arkworks-rs/spongefish/pull/262))
- *(pow)* proof-of-work-protected verifier messages ([#190](https://github.com/arkworks-rs/spongefish/pull/190))
- *(transcript)* add prover-only computations ([#250](https://github.com/arkworks-rs/spongefish/pull/250))

### Fixed

- *(spongefish-pow)* Blake3 sequential solve test ([#218](https://github.com/arkworks-rs/spongefish/pull/218))
- update ascon to 0.5 ([#206](https://github.com/arkworks-rs/spongefish/pull/206))

### Other

- [**breaking**] gate ProverState::from and VerifierState::from_parts behind yolocrypto ([#271](https://github.com/arkworks-rs/spongefish/pull/271))
- rewrite the NARG reader and verifier documentation ([#273](https://github.com/arkworks-rs/spongefish/pull/273))
- *(readme)* use sumcheck as the quickstart example ([#268](https://github.com/arkworks-rs/spongefish/pull/268))
- [**breaking**] skip absorbing the last prover message ([#274](https://github.com/arkworks-rs/spongefish/pull/274))
- rewrite the codec and crate-level documentation ([#272](https://github.com/arkworks-rs/spongefish/pull/272))
- *(argument)* check that Argument implementations have no size at compile time ([#270](https://github.com/arkworks-rs/spongefish/pull/270))
- *(narg)* require FromNarg to reject non-canonical encodings ([#275](https://github.com/arkworks-rs/spongefish/pull/275))
- use the imperative mood in rustdoc ([#267](https://github.com/arkworks-rs/spongefish/pull/267))
- refactor!(codecs): rename Decoding to FromUniform and NargDeserialize to FromNarg ([#263](https://github.com/arkworks-rs/spongefish/pull/263))
- rename the README grinding example to GrindingArgumentExample ([#259](https://github.com/arkworks-rs/spongefish/pull/259))
- *(codecs)* parameterise Encoding, Decoding, and Codec by the sponge Unit ([#253](https://github.com/arkworks-rs/spongefish/pull/253))
- improve circuit relation builder from the sigma-proofs api ([#251](https://github.com/arkworks-rs/spongefish/pull/251))
- Align spongefish with new Internet Draft ([#217](https://github.com/arkworks-rs/spongefish/pull/217))
- *(deps)* [**breaking**] update rand and cryptography dependencies ([#197](https://github.com/arkworks-rs/spongefish/pull/197))

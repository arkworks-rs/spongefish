# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.9.1](https://github.com/arkworks-rs/spongefish/compare/spongefish-derive-v0.9.0...spongefish-derive-v0.9.1) - 2026-12-31

### Fixed

- *(derive)* qualify core names and trait calls in codec expansions

## [0.9.0](https://github.com/arkworks-rs/spongefish/compare/spongefish-derive-v0.8.0...spongefish-derive-v0.9.0) - 2026-11-09

### Added

- make digest an optional default-enabled dependency ([#284](https://github.com/arkworks-rs/spongefish/pull/284))

### Fixed

- [**breaking**] use shared NARG readers in parser callbacks
- *(derive)* add Default bounds for skipped generic fields ([#289](https://github.com/arkworks-rs/spongefish/pull/289))

### Other

- *(pow)* [**breaking**] separate puzzle strategy from transcript execution
- *(pow)* [**breaking**] remove BLAKE3 and Keccak backends

## [0.8.0](https://github.com/arkworks-rs/spongefish/compare/spongefish-derive-v0.7.4...spongefish-derive-v0.8.0) - 2026-09-30

### Fixed

- *(deps)* update rust crate syn to v3 ([#214](https://github.com/arkworks-rs/spongefish/pull/214))

### Other

- *(readme)* use sumcheck as the quickstart example ([#268](https://github.com/arkworks-rs/spongefish/pull/268))
- use the imperative mood in rustdoc ([#267](https://github.com/arkworks-rs/spongefish/pull/267))
- refactor!(codecs): rename Decoding to FromUniform and NargDeserialize to FromNarg ([#263](https://github.com/arkworks-rs/spongefish/pull/263))
- rename the README grinding example to GrindingArgumentExample ([#259](https://github.com/arkworks-rs/spongefish/pull/259))
- improve circuit relation builder from the sigma-proofs api ([#251](https://github.com/arkworks-rs/spongefish/pull/251))
- Align spongefish with new Internet Draft ([#217](https://github.com/arkworks-rs/spongefish/pull/217))

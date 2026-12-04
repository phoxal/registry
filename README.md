# Historical Phoxal registry

This repository preserves the sparse Cargo index, package archives, checksums, and publication provenance for earlier Phoxal releases.
The private Robot V1 reference application still uses these artifacts.
The index and its downloads remain available for reproducing pinned builds.
The registry is closed to new submissions.

## Reproduce an existing build

Use the dependency versions and lockfile committed by the consuming project.
Add the historical index to your Cargo configuration if the project does not already declare it.

~~~toml
[registries.phoxal]
index = "sparse+https://phoxal.github.io/registry/"
~~~

The [registry configuration](config.json) defines the download URL.
Package archives live in [crates/](crates/) and publication records in [provenance/](provenance/).
Keep existing paths and checksums intact so pinned consumers remain reproducible.

For current engineering workflows, see [Phoxal Studio](https://github.com/phoxal/studio).
For current Rust authoring contracts, see the [Phoxal SDK](https://github.com/phoxal/phoxal).

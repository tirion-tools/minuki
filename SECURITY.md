# Security Policy

## Reporting a Vulnerability or Detection Bypass

If you find a security bug in `libminuki`, `minuki-cli`, or the GitHub Action—or a real-world obfuscation bypass or parser crash—please report it privately:

- **GitHub Private Vulnerability Reporting:** use the **Security → Advisories → Report a vulnerability** button on [tirion-tools/minuki](https://github.com/tirion-tools/minuki/security/advisories).
- **Email:** [graphein@tirion.tools](mailto:graphein@tirion.tools) (machine-readable contact metadata is published at [tirion.tools/.well-known/security.txt](https://tirion.tools/.well-known/security.txt)).

Please send synthetic or defanged examples (using RFC 2606 `.example` domains) rather than live malware URLs or binaries.

## Supported Versions

Security and detection fixes are released on the latest `0.2.x` tag. Older tags are not backported.

## Verification

- Release binaries ship with `.sha256` checksums and GitHub SLSA build provenance attestations (`gh attestation verify <binary> -R tirion-tools/minuki`).
- `libminuki` compiles with `#![forbid(unsafe_code)]` in all Rust code, strictly bounded `tree-sitter` parsing, and zero runtime network calls.
- Public detection and hardening entries are tracked at [tirion.tools/minuki/advisories](https://tirion.tools/minuki/advisories).

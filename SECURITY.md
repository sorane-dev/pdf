# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or pull requests.

1. Use GitHub Private Vulnerability Reporting (Security Advisories) on [`sorane-dev/pdf`](https://github.com/sorane-dev/pdf/security/advisories/new).
2. Include minimal reproduction PDF bytes, expected vs actual behavior, and impact assessment (e.g., parser DoS, Shadow Attack bypass, CDR bypass, or Strict-CSP SVG violation).

## Security Invariants

- **Memory safety**: `#![forbid(unsafe_code)]` and `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`.
- **Strict-CSP SVG rendering**: Rendered `<svg>` output contains zero scripts, zero external resource references, and zero inline `style="..."` attributes.
- **Bounded parsing & decompression**: Input size, stream decompression, object count, Form XObject recursion depth, operator count, and image dimensions are strictly bounded to resist PDF bombs.
- **Shadow Attack detection**: Post-signature incremental bytes are classified (`PostUpdateKind::LtvOnly` vs `ContentModified`) to distinguish legitimate PAdES-LT/LTA updates from content-tampering Shadow Attacks.
- **Sans-IO cryptography**: Zero network I/O; PAdES verification and signing delegate PKI/CMS/RFC 3161 operations to [`sorane-trust`](https://github.com/sorane-dev/trust).

# Security policy

TEVA runs with administrator access and can perform Windows repairs. It is unsigned, experimental and not a production support product. No current release is broadly Windows-qualified. Use a recoverable backup and respect organization policy. Diagnostics is the default; explicitly authorize any active repair.

Report suspected privilege, source-trust, secret-disclosure, or unsafe-repair defects privately to the maintainer through GitHub private vulnerability reporting if enabled, or another agreed private channel. Do not post exploit details, raw reports, recovery keys, account data, full script-block logs or signed installer payloads in public issues. No guaranteed response or support SLA is offered.

For ordinary troubleshooting, the recommended shareable artifact is the Desktop `TEVA-Report-*.txt`. Review and redact it before optionally uploading it to your favorite AI assistant and asking how to fix remaining confirmed issues. Do not upload private TEVA-State, raw logs, credentials, recovery keys or vulnerability details. Check the provider and organizational privacy requirements; verify recommendations before executing commands. If the export is unavailable, paste only reviewed terminal output. TEVA does not transmit reports. See [SUPPORT.md](SUPPORT.md) and the [README prompt](README.md#reports-and-optional-ai-assisted-troubleshooting).

See docs/SECURITY.md for the actual trust model. A matching SHA-256 manifest proves consistency, not publisher authenticity. No automatic release signing, full-system rollback, or security certification is claimed.

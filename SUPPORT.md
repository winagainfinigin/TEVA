# Support and troubleshooting

This is a personal experimental project, without a guaranteed support or repair service. Start with Diagnostics. After a completed run, the recommended next step is to upload the reviewed `TEVA-Report-*.txt` file from your Desktop to your favorite AI assistant. The terminal prints the exact path. The AI can help explain the report and tell you what to do to fix remaining confirmed issues, including issues TEVA cannot automatically repair.

1. Review the Desktop TXT file and redact sensitive details in a copy before uploading it. If it is unavailable or you opted out, use reviewed terminal output or selected text from the private `SUMMARY.txt` instead.
2. Attach the reviewed TXT report in your preferred AI chat (or paste its contents if file upload is unavailable) and describe the actual symptoms and previous attempts.
3. Ask the AI for a prioritized repair plan: confirmed versus historical/inconclusive findings, exact next steps, read-only checks where evidence is missing, risks, prerequisites and verification. See the [copy-ready prompt in README](README.md#reports-and-optional-ai-assisted-troubleshooting).
4. Verify advice with authoritative documentation before executing commands. Do not repeat equivalent failed attempts or fix healthy components. After authorized changes, upload a fresh reviewed report to compare outcomes.

An inaccessible probe or historical warning is not necessarily a Windows fault. AI assistance is optional, and TEVA does not automatically send anything to an AI service. Never share private state, raw logs, credentials or recovery keys.

Use the issue template for a sanitized reproduction including version, Windows build/architecture, mode, symptoms, stop reason and the specific observation. Never attach a full TEVA-State archive publicly. Review even the summary for identifiers before sharing. See docs/RECOVERY.md for pending journal and rollback guidance. Do not erase repair history or retry a failed operation merely to obtain new logs.

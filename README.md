PHANTOM KEMET

An Evidence-Driven Reconnaissance & Security Discovery Framework

PHANTOM KEMET is a Bash-based reconnaissance and security discovery tool designed to help security researchers collect, organize, analyze, and correlate information about authorized web targets.

Rather than relying on isolated scanning results, KEMET follows a multi-stage workflow that transforms raw reconnaissance data into structured security evidence.

Key Features

- Asset Discovery: Domain and subdomain enumeration.
- Web Reconnaissance: HTTP probing, technology fingerprinting, and service discovery.
- Endpoint Discovery: URL, JavaScript, API, and parameter collection.
- Information Exposure Detection: Discovery of potentially exposed files, sensitive information, and misconfigurations.
- Security Intelligence: Integration of multiple discovery and analysis techniques.
- Evidence Correlation: Connecting findings across different reconnaissance stages.
- Reporting: Structured output to support further security investigation.
- State Management: Progress tracking and scan resumption.

Architecture

KEMET uses a multi-stage pipeline (P0–P11), where individual stages contribute information to a shared reconnaissance workflow.

The project aims to evolve beyond traditional sequential scanning through:

- Evidence-aware decision making.
- Shared target health monitoring.
- Response trust analysis.
- Adaptive request management.
- Intelligent retry and recovery scheduling.
- Cross-stage evidence correlation.

These capabilities are part of the ongoing architectural evolution and should not all be considered implemented in the current release.

Safety & Operating Principles

PHANTOM KEMET follows a Detection-Only approach.

- Sequential request execution.
- Conservative request rate management.
- Per-host defensive response handling.
- Circuit breaker and cooldown mechanisms.
- Retry-After handling.
- Caching and request deduplication.
- No exploitation or destructive operations.
- No WAF or security-control bypass mechanisms.

Technology

- Bash
- Linux
- cURL
- Common reconnaissance and security utilities
- Structured state and evidence management

Project Status

Current baseline: KEMET V8.9

The project is under active development, with ongoing work focused on improving architectural consistency, evidence correlation, target health management, and request decision-making.

Intended Use

Designed for authorized security research, bug bounty reconnaissance, and web application security assessments.

Only use KEMET against systems you own or have explicit permission to assess.

---

PHANTOM KEMET Labs

Discover intelligently. Correlate evidence. Think before requesting.

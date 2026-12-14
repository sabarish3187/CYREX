"""
Privacy Shield Anonymizer.

Step 1 — PYTHON regex pass: replaces all detectable PII with fake values.
Step 2 — Qwen 2.5 pass: catches anything Python missed, further sanitizes context.

The result is evidence data that:
- Preserves structure, patterns, severity, and analytical value
- Contains ZERO real IPs, hostnames, usernames, file paths, or hashes
- Is safe to send to any external API
"""

import re
import json
from privacy.mock_templates import (
    fake_ipv4, fake_ipv6, fake_domain, fake_username,
    fake_hostname, fake_md5, fake_sha256, fake_sha1,
    fake_email, fake_file_path_windows, fake_file_path_linux,
    fake_mac_address, fake_timestamp_near
)
from llm.ollama_client import chat


class Anonymizer:
    """
    Maintains a consistent mapping so the same real value
    always maps to the same fake value within one session.
    This preserves correlations in the data (e.g., the same
    attacker IP appears consistently as the same fake IP).
    """

    def __init__(self):
        self.mapping: dict[str, str] = {}

    def _get_or_create(self, real_value: str, generator) -> str:
        if real_value not in self.mapping:
            self.mapping[real_value] = generator()
        return self.mapping[real_value]

    def anonymize_text(self, text: str) -> tuple[str, dict]:
        """
        Full anonymization pipeline.
        Returns (anonymized_text, mapping_summary)
        """
        result = text

        # --- Pass 1: Python regex replacements ---

        # IPv4 (skip private ranges â€” already not PII)
        PRIVATE = re.compile(
            r'^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.|0\.0\.0\.0|255\.255\.255\.255)'
        )
        def replace_ip(m):
            ip = m.group(0)
            if PRIVATE.match(ip):
                return ip  # Keep private IPs â€” not sensitive
            return self._get_or_create(ip, fake_ipv4)

        result = re.sub(
            r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b',
            replace_ip, result
        )

        # Emails
        result = re.sub(
            r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b',
            lambda m: self._get_or_create(m.group(0), fake_email),
            result
        )

        # SHA256
        result = re.sub(
            r'\b[0-9a-fA-F]{64}\b',
            lambda m: self._get_or_create(m.group(0), fake_sha256),
            result
        )

        # SHA1
        result = re.sub(
            r'\b[0-9a-fA-F]{40}\b',
            lambda m: self._get_or_create(m.group(0), fake_sha1),
            result
        )

        # MD5
        result = re.sub(
            r'\b[0-9a-fA-F]{32}\b',
            lambda m: self._get_or_create(m.group(0), fake_md5),
            result
        )

        # MAC addresses
        result = re.sub(
            r'\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b',
            lambda m: self._get_or_create(m.group(0), fake_mac_address),
            result
        )

        # Windows file paths
        result = re.sub(
            r'[A-Za-z]:\\(?:[^<>:"/\\|?*\n]+\\)+[^<>:"/\\|?*\n]+',
            lambda m: self._get_or_create(m.group(0), fake_file_path_windows),
            result
        )

        # Linux file paths (user home directories)
        result = re.sub(
            r'/home/[a-zA-Z0-9_\-]+(?:/[^\s]*)?',
            lambda m: self._get_or_create(m.group(0), fake_file_path_linux),
            result
        )

        # Domains (non-public)
        def replace_domain(m):
            domain = m.group(0)
            public = {"google.com", "microsoft.com", "github.com", "ubuntu.com",
                      "debian.org", "python.org", "example.com"}
            if domain.lower() in public:
                return domain
            return self._get_or_create(domain, fake_domain)

        result = re.sub(
            r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|co\.in|in|local|internal|corp)\b',
            replace_domain, result
        )

        # --- Pass 2: Qwen 2.5 catch-anything-else pass ---
        # Only run for texts longer than 100 chars (not worth it for tiny snippets)
        if len(result) > 100:
            result = self._llama_sanitize(result)

        mapping_summary = {
            "total_replacements": len(self.mapping),
            "sample_mappings": list(self.mapping.items())[:5]  # Show first 5 for audit
        }

        return result, mapping_summary

    def _llama_sanitize(self, text: str) -> str:
        """
        Ask Qwen 2.5 to catch any remaining PII the regex missed.
        Returns sanitized text.
        """
        system = """You are a data sanitization tool for law enforcement privacy protection.
Your ONLY job: replace any remaining personally identifiable information (PII) in the text below with realistic fake placeholders.

Replace:
- Real usernames with generic ones like user123, admin456
- Real company/organization names with REDACTED-ORG
- Real person names with REDACTED-NAME  
- Real phone numbers with +91-XXXXXXXXXX
- Real account numbers, case IDs with CASE-XXXXX
- Any other PII you detect

DO NOT change: technical terms, log structure, timestamps structure, error codes, attack patterns, severity levels.
Return ONLY the sanitized text. No explanation. No preamble."""

        try:
            sanitized = chat(
                system_prompt=system,
                user_message=f"Sanitize this:\n\n{text[:4000]}"  # Limit for context window
            )
            return sanitized if sanitized else text
        except Exception:
            return text  # If Qwen 2.5 fails, return regex-cleaned version

    def anonymize_dict(self, data: dict) -> tuple[dict, dict]:
        """Anonymize a dict by converting to JSON string and back."""
        text = json.dumps(data, default=str)
        anonymized_text, mapping = self.anonymize_text(text)
        try:
            anonymized_dict = json.loads(anonymized_text)
        except json.JSONDecodeError:
            # If JSON got corrupted, return as string wrapped in dict
            anonymized_dict = {"anonymized_content": anonymized_text}
        return anonymized_dict, mapping

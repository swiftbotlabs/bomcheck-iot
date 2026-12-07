"""Verification taxonomy (Track 2 list + NTIA/CISA elements) and finding record."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

# class id -> (BOM kind, title, default severity, verification level)
TAXONOMY = {
    # SBOM
    "SBOM-MISSING-COMPONENT":   ("SBOM", "Installed component missing from SBOM", "high", "automated"),
    "SBOM-PHANTOM-COMPONENT":   ("SBOM", "Declared component not present in firmware", "medium", "automated"),
    "SBOM-VERSION-MISMATCH":    ("SBOM", "Declared version differs from installed version", "high", "automated"),
    "SBOM-VERSION-INCOMPLETE":  ("SBOM", "Declared version omits the package revision", "low", "automated"),
    "SBOM-UNDECLARED-DEPENDENCY": ("SBOM", "Bundled or linked dependency not declared", "medium", "needs-review"),
    "SBOM-NO-DEPENDENCY-GRAPH": ("SBOM", "SBOM has no dependency relationships", "medium", "automated"),
    "SBOM-BINARY-VERSION-CONFLICT": ("SBOM", "Version found in binary differs from declared version", "high", "needs-review"),
    "SBOM-UNOWNED-FILE":        ("SBOM", "Executable not owned by any declared/installed package", "medium", "needs-review"),
    "SBOM-INTEGRITY":           ("SBOM", "File content differs from package checksum / publisher package", "high", "automated"),
    "SBOM-DEVICE-DB-CONFLICT":  ("SBOM", "Device package database contradicts the bytes (stale, edited or stripped)", "high", "automated"),
    "SBOM-VULNERABLE-COMPONENT": ("SBOM", "Component version has known vulnerabilities", "high", "automated"),
    "SBOM-LICENSE-MISSING":     ("SBOM", "Component has no licence", "medium", "automated"),
    "SBOM-LICENSE-NONSPDX":     ("SBOM", "Licence is a free-text name or deprecated SPDX id", "low", "automated"),
    "SBOM-LICENSE-MISMATCH":    ("SBOM", "Declared licence differs from package metadata", "medium", "needs-review"),
    "SBOM-NO-IDENTIFIER":       ("SBOM", "No CPE/PURL: component invisible to vulnerability scanners", "medium", "automated"),
    "SBOM-INTEGRITY-UNVERIFIABLE": ("SBOM", "Packaged files cannot be integrity-checked (package DB stores no digests)", "low", "unverifiable"),
    "SBOM-PROVENANCE-UNVERIFIABLE": ("SBOM", "Provenance claim cannot be verified (no hash/supplier/subject)", "medium", "unverifiable"),
    "SBOM-NTIA-MINIMUM":        ("SBOM", "NTIA minimum element missing", "medium", "automated"),
    "SBOM-SCHEMA":              ("SBOM", "Document does not validate against its CycloneDX schema", "high", "automated"),
    # CBOM
    "CBOM-DEPRECATED-PRIMITIVE": ("CBOM", "Deprecated cryptographic primitive in use", "medium", "needs-review"),
    "CBOM-WEAK-KEY":            ("CBOM", "Key size below current minimum", "high", "automated"),
    "CBOM-CERT-EXPIRED":        ("CBOM", "Expired certificate", "medium", "automated"),
    "CBOM-CERT-SELF-SIGNED":    ("CBOM", "Self-signed non-CA certificate", "medium", "needs-review"),
    "CBOM-CERT-WEAK-SIGNATURE": ("CBOM", "Certificate signed with MD5/SHA-1", "medium", "automated"),
    "CBOM-HARDCODED-PRIVATE-KEY": ("CBOM", "Private key embedded in firmware", "high", "automated"),
    "CBOM-UNDECLARED-ASSET":    ("CBOM", "Cryptographic asset found but not declared", "medium", "automated"),
    "CBOM-PHANTOM-ASSET":       ("CBOM", "Declared cryptographic asset not found", "low", "needs-review"),
    "CBOM-ASSET-MISMATCH":      ("CBOM", "Declared crypto parameters differ from evidence", "high", "automated"),
    "CBOM-QUANTUM-VULNERABLE":  ("CBOM", "Quantum-vulnerable public-key algorithm (PQC migration)", "info", "automated"),
    "XBOM-CRYPTO-LIB-UNDECLARED": ("XBOM", "Crypto implementation in CBOM evidence missing from SBOM", "high", "automated"),
    "XBOM-CRYPTO-LIB-VERSION":  ("XBOM", "CBOM provider version differs from SBOM component version", "medium", "automated"),
    # AI-BOM
    "AIBOM-OPAQUE-BLOB":        ("AIBOM", "Unowned high-entropy file of unknown format (possible encrypted model)", "low", "unverifiable"),
    "AIBOM-UNDECLARED-MODEL":   ("AIBOM", "AI model file not declared in AI-BOM", "high", "automated"),
    "AIBOM-PHANTOM-MODEL":      ("AIBOM", "Declared AI model not present", "medium", "automated"),
    "AIBOM-MODEL-HASH-MISMATCH": ("AIBOM", "Model file hash differs from AI-BOM", "high", "automated"),
    "AIBOM-MISSING-METADATA":   ("AIBOM", "Model card / metadata fields missing", "medium", "automated"),
    "AIBOM-RUNTIME-INCONSISTENT": ("AIBOM", "Model/runtime dependency inconsistent with SBOM", "high", "automated"),
    "AIBOM-UNDECLARED-RUNTIME": ("AIBOM", "AI runtime library present but not declared", "medium", "automated"),
}


@dataclass
class Finding:
    cls: str
    subject: str
    detail: str
    evidence: list = field(default_factory=list)
    severity: str = ""
    verification: str = ""
    kind: str = ""

    def __post_init__(self):
        k, _t, sev, ver = TAXONOMY[self.cls]
        self.kind = self.kind or k
        self.severity = self.severity or sev
        self.verification = self.verification or ver

    def key(self):
        return (self.cls, self.subject)

    def to_dict(self):
        return asdict(self)

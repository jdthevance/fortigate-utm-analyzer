"""The typed Finding: the contract between engines, reports, the web API and the Go port.

Every engine (the legacy utm.py audit domains, policy analysis, the FortiWeb
audit and, later, other vendors) produces findings in this one shape.
Reports, the JSON API, run history, waivers and the Python-to-Go parity tests
all consume it.

Fields
------
rule_id       stable rule identifier ("SVC-ALL", "REL-SHADOW"). Legacy audit
              domains that have no rule IDs yet get ``LEGACY.<DOMAIN>``; the
              rule catalogue (build plan step 2) replaces those.
severity      CRITICAL, HIGH, MEDIUM, LOW or INFO.
title         one-line statement of the problem.
vendor        "fortigate", "fortiweb", ...
domain        audit area as shown in reports ("Firewall Policies").
vdom          VDOM or virtual system; "global" for device-wide settings;
              "" when the engine cannot tell.
object        identifier of the policy, profile or setting the finding is
              about ("12", "corp-av", "system global"); "" for findings
              about the VDOM or device as a whole.
object_type   what kind of object that is, in the vendor's terms
              ("firewall policy", "antivirus profile", "settings").
evidence      configuration values that support the finding (no secrets).
controls      framework references, e.g. ["CIS-FGT-7.4:2.1.3"] (step 5).
fingerprint   stable identity of *this problem on this object*: the same
              input gives the same fingerprint on every run, so runs can be
              compared and waivers matched. For rules with real IDs it ignores
              wording; ``LEGACY.*`` findings include the title until they get
              rule IDs, so rewording such a finding changes its fingerprint.

Serialised with :meth:`Finding.to_dict`; ``SCHEMA_VERSION`` changes when a
field is added, renamed or removed.

Go mapping: ``internal/findings`` with ``type Finding struct``.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List

SCHEMA_VERSION = 1

CRITICAL, HIGH, MEDIUM, LOW, INFO = "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"
SEVERITIES = (CRITICAL, HIGH, MEDIUM, LOW, INFO)
SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    vendor: str = "fortigate"
    domain: str = ""
    vdom: str = ""
    object: str = ""
    object_type: str = ""
    description: str = ""
    impact: str = ""
    recommendation: str = ""
    cli: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)
    controls: List[str] = field(default_factory=list)
    policies: List[str] = field(default_factory=list)
    fingerprint: str = ""

    def __post_init__(self):
        if self.severity not in SEVERITY_ORDER:
            raise ValueError("unknown severity {!r} in {}".format(self.severity, self.rule_id))
        if not self.fingerprint:
            legacy = self.rule_id.startswith("LEGACY.")
            self.fingerprint = make_fingerprint(
                self.vendor, self.rule_id, self.vdom, self.object_type, self.object,
                self.title if (legacy or not self.object) else "")

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        return cls(**data)


def make_fingerprint(*parts: str) -> str:
    """Hash of the identifying parts, normalised for case and whitespace."""
    norm = "\0".join(" ".join(str(p).split()).lower() for p in parts)
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:20]


def disambiguate(findings: List[Finding]) -> List[Finding]:
    """Make fingerprints unique, in emission order.

    Some legacy audit domains report the same problem on several objects
    without naming the object (the TXT report shows it in a heading). Until
    those domains attach ``object``, repeats get ``#2``, ``#3``... appended
    to their fingerprint input and ``evidence["object_unknown"] = True``.
    Such fingerprints are stable for the same input but can shift when the
    configuration changes, so waivers should not rely on them yet.
    """
    seen: Dict[str, int] = {}
    for f in findings:
        count = seen.get(f.fingerprint, 0) + 1
        seen[f.fingerprint] = count
        if count > 1:
            f.evidence["object_unknown"] = True
            f.fingerprint = make_fingerprint(f.fingerprint, "#{}".format(count))
    return findings


def sort_findings(findings: Iterable[Finding]) -> List[Finding]:
    """Deterministic order: severity, then vendor, VDOM, rule, object, fingerprint."""
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.vendor, f.vdom,
                                           f.rule_id, f.object, f.fingerprint))


_FIXED_FIELDS = ("rule_id", "severity", "vendor", "domain", "fingerprint")


def document(findings: Iterable[Finding], metadata: Dict[str, Any], redact=None) -> Dict[str, Any]:
    """The JSON document for a run: schema version, metadata and sorted findings.

    ``redact`` (a ``str -> str`` function) is applied to every configuration-
    derived string value; keys and the fixed fields above are never changed.
    """
    items = sort_findings(disambiguate(list(findings)))
    counts = {s: 0 for s in SEVERITIES}
    for f in items:
        counts[f.severity] += 1
    out = []
    for f in items:
        d = f.to_dict()
        if redact is not None:
            d = {k: (v if k in _FIXED_FIELDS else _redact_values(v, redact)) for k, v in d.items()}
        out.append(d)
    if redact is not None:
        metadata = _redact_values(metadata, redact)
    return {"schema": "fortigate-utm-analyzer/findings", "schema_version": SCHEMA_VERSION,
            "metadata": metadata, "counts": counts, "findings": out}


def _redact_values(value: Any, redact) -> Any:
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {k: _redact_values(v, redact) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_values(v, redact) for v in value]
    return value


# ─────────────────────────────────────────────────────────────────────────────
# Converters from the current engines
# ─────────────────────────────────────────────────────────────────────────────

_VDOM_PREFIX = re.compile(r"^\[VDOM [^\]]*\]\s*")
# Same rule the HTML report uses to find an object named in a legacy title.
_TITLE_OBJECT = re.compile(r"(?:Policy\s+#?(\d+)|'([^']+)')")


def _slug(text: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "-", text.upper()).strip("-") or "GENERAL"


def from_legacy(domain: str, item: Any, vendor: str = "fortigate", details=None) -> Finding:
    """Convert a utm.py finding (``"SEV: title"`` string, optionally with ``.details``).

    ``details`` overrides the item's own details (utm.py passes the object
    recorded beside the finding).
    """
    text = str(item)
    severity, sep, title = text.partition(": ")
    if not sep or severity not in SEVERITY_ORDER:
        raise ValueError("finding lacks a supported severity in {}: {!r}".format(domain, text[:80]))
    details = dict(details if details is not None else (getattr(item, "details", {}) or {}))
    title = _VDOM_PREFIX.sub("", title.strip())
    evidence = details.pop("evidence", {})
    if not isinstance(evidence, dict):
        evidence = {"text": evidence}
    for key in ("validation",):
        if key in details:
            evidence[key] = details.pop(key)
    policies = evidence.get("policies", []) if isinstance(evidence.get("policies"), list) else []
    obj = str(details.pop("object", "") or "")
    if not obj:
        named = _TITLE_OBJECT.search(title)
        obj = (named.group(1) or named.group(2)) if named else ""
    return Finding(
        rule_id=details.pop("rule_id", "") or "LEGACY." + _slug(domain),
        severity=severity, title=title, vendor=vendor, domain=domain,
        vdom=str(details.pop("vdom", "")), object=obj,
        object_type=str(details.pop("object_type", "") or ""),
        description=details.pop("description", ""), impact=details.pop("impact", ""),
        recommendation=details.pop("recommendation", ""), cli=details.pop("cli", ""),
        evidence=evidence, policies=list(policies))


def from_engine(f: Any, domain: str, vendor: str = "fortigate") -> Finding:
    """Convert a policyaudit / fwbaudit finding (``policyaudit.model.Finding``)."""
    evidence = dict(f.evidence or {})
    if getattr(f, "validation", ""):
        evidence["validation"] = f.validation
    if f.policies:
        obj, obj_type = f.policies[0], "firewall policy"
    else:
        obj, obj_type = (f.objects[0] if f.objects else ""), ""
    return Finding(
        rule_id=f.rule_id, severity=f.severity, title=f.title, vendor=vendor, domain=domain,
        vdom=f.vdom, object=obj, object_type=obj_type, description=f.detail, recommendation=f.recommendation,
        cli=f.cli, evidence=evidence, policies=list(f.policies),
        fingerprint=make_fingerprint(vendor, f.rule_id, f.vdom, ",".join(f.policies),
                                     ",".join(f.objects), "" if (f.policies or f.objects) else f.title))

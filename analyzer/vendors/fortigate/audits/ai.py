"""LLM / AI application audit (FortiOS 8.0) and its text report.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

from pathlib import Path
from typing import Any, Dict, List, Tuple
from ..core import C, H, I, M  # noqa: F401

# ═════════════════════════════════════════════════════════════════════════════
# MODULE: LLM / AI APPLICATION AUDIT (FortiOS 8.0)
# ChatGPT, Gemini, Claude, AI data exfiltration controls
# ═════════════════════════════════════════════════════════════════════════════

# Known AI/LLM application signatures by category
AI_APPS = {
    "chatgpt":       ("OpenAI ChatGPT",     H, "generative AI with potential data exfiltration risk"),
    "openai":        ("OpenAI API",         H, "direct API access enables large-scale data upload"),
    "gemini":        ("Google Gemini",      H, "Google AI — potential data residency issues"),
    "bard":          ("Google Bard",        M, "Google AI assistant"),
    "claude":        ("Anthropic Claude",   H, "AI assistant — sensitive data in prompts"),
    "copilot":       ("Microsoft Copilot",  H, "M365 Copilot — may access internal M365 data"),
    "github-copilot":("GitHub Copilot",     H, "code AI — source code exfiltration risk"),
    "midjourney":    ("Midjourney",         M, "image AI — verify acceptable use policy"),
    "stability-ai":  ("Stability AI",       M, "image generation — prompt data sent externally"),
    "huggingface":   ("HuggingFace",        M, "ML model hosting — model/data upload possible"),
    "perplexity":    ("Perplexity AI",      M, "AI search — query data sent externally"),
    "character-ai":  ("Character.AI",       I, "consumer AI chatbot"),
    "grammarly":     ("Grammarly AI",       M, "text AI — document content sent to cloud"),
    "jasper":        ("Jasper AI",          M, "marketing AI — content exfiltration possible"),
    "cohere":        ("Cohere AI",          H, "enterprise LLM API"),
    "anthropic":     ("Anthropic API",      H, "direct API access to Claude models"),
    "replicate":     ("Replicate AI",       M, "AI model API platform"),
    "together-ai":   ("Together AI",        M, "LLM inference API"),
    "mistral":       ("Mistral AI",         H, "open-weight LLM with API access"),
    "deepseek":      ("DeepSeek AI",        C, "Chinese AI — data sovereignty risk for most enterprises"),
    "ernie":         ("Baidu Ernie",        C, "Chinese AI — data sovereignty concern"),
    "qwen":          ("Alibaba Qwen",       C, "Chinese AI — data sovereignty concern"),
    "kimi":          ("Moonshot Kimi",      C, "Chinese AI — data sovereignty concern"),
}


def parse_app_control_for_ai(app_profiles: List[Dict], text: str) -> Dict[str, Any]:
    """
    Check if app control profiles have AI application controls.
    Returns dict of {profile_name: {app_name: action}}.
    """
    results = {}

    for prof in app_profiles:
        name = nv(prof.get("name", prof.get("_id","")))
        # The actual per-app settings are deep in sub-entries
        # We can detect by scanning config text for known AI app names
        profile_controls = {}
        for ai_key in AI_APPS:
            if ai_key in text.lower():
                profile_controls[ai_key] = "referenced"
        results[name] = profile_controls

    return results


def llm_ai_audit(
    llm_profiles: List[Dict],
    app_profiles: List[Dict],
    policies: List[Dict],
    wf_profiles: List[Dict],
    cfg_text: str,
) -> List[str]:
    """
    Comprehensive AI/LLM security audit.
    Checks: LLM profiles, app control for AI apps, web filter for AI sites,
    DLP coverage on AI-touching policies, data exfiltration controls.
    """
    findings = []

    # 1. LLM profile coverage
    if not llm_profiles:
        findings.append(f(M,
            "AI/LLM Audit: no LLM profiles configured (FortiOS 8.0 feature) — "
            "AI traffic through this FortiGate has no dedicated inspection. "
            "CLI: config llm profile → edit MyLLMProfile → set dlp-check enable "
            "→ set pii-check enable → set prompt-injection-check enable"))
    else:
        policies_with_llm = [p for p in policies if nv(p.get("llm-profile",""))]
        accept_policies = [p for p in policies if nv(p.get("action","")) == "accept"]
        if not policies_with_llm:
            findings.append(f(M,
                "AI/LLM Audit: LLM profiles are defined but none are attached to any "
                "firewall policy — AI traffic inspection is configured but not enforced."))
        else:
            pct = 100 * len(policies_with_llm) // len(accept_policies) if accept_policies else 0
            findings.append(f(I,
                f"AI/LLM Audit: {len(policies_with_llm)}/{len(accept_policies)} accept "
                f"policies ({pct}%) have LLM profiles attached."))

        # Check each LLM profile quality
        for prof in llm_profiles:
            name    = nv(prof.get("name", prof.get("_id","")))
            dlp     = nv(prof.get("dlp-check",""))
            pii     = nv(prof.get("pii-check",""))
            prompt  = nv(prof.get("prompt-injection-check",""))
            jailbrk = nv(prof.get("jailbreak-check",""))
            log_v   = nv(prof.get("log",""))

            if dlp != "enable":
                findings.append(f(H,
                    f"LLM Profile '{name}': dlp-check disabled — sensitive corporate data "
                    "in AI prompts (source code, customer PII, financial data) exits the network "
                    "without inspection. Enable: set dlp-check enable"))
            if pii != "enable":
                findings.append(f(H,
                    f"LLM Profile '{name}': pii-check disabled — PII (names, SSNs, emails, "
                    "credit cards) may be submitted to external AI services in violation of "
                    "GDPR/HIPAA/PCI-DSS. Enable: set pii-check enable"))
            if prompt != "enable":
                findings.append(f(M,
                    f"LLM Profile '{name}': prompt-injection-check disabled — adversarial "
                    "prompts could manipulate AI systems connected through this policy."))
            if jailbrk != "enable":
                findings.append(f(M,
                    f"LLM Profile '{name}': jailbreak-check disabled — attempts to bypass "
                    "AI safety controls not detected."))
            if log_v != "enable":
                findings.append(f(M,
                    f"LLM Profile '{name}': logging disabled — AI traffic events not recorded "
                    "for forensics or compliance audits."))

    # 2. Check App Control profiles for AI application controls
    cfg_lower = cfg_text.lower()
    detected_ai_apps = []
    for ai_key, (ai_name, severity, detail) in AI_APPS.items():
        if ai_key in cfg_lower:
            detected_ai_apps.append((ai_key, ai_name, severity, detail))

    # 3. Check web filter for AI site categories
    ai_domains = ["openai.com","chat.openai.com","api.openai.com",
                  "gemini.google.com","bard.google.com",
                  "claude.ai","api.anthropic.com",
                  "copilot.microsoft.com","github.com/copilot",
                  "deepseek.com","chat.deepseek.com"]

    wf_has_ai_control = False
    for wf in wf_profiles:
        name = nv(wf.get("name", wf.get("_id","")))
        # Check if any AI domains appear in web filter URL filters (heuristic)
        for domain in ai_domains:
            if domain in cfg_lower:
                wf_has_ai_control = True
                break

    # 4. Check DLP on policies that likely carry AI traffic
    policies_with_dlp = [p for p in policies if nv(p.get("dlp-profile","")) or nv(p.get("dlp-sensor",""))]
    accept_policies = [p for p in policies if nv(p.get("action","")) == "accept"]
    dlp_pct = 100 * len(policies_with_dlp) // len(accept_policies) if accept_policies else 0

    if dlp_pct < 50:
        findings.append(f(M,
            f"AI/LLM Audit: only {dlp_pct}% of accept policies have DLP profiles — "
            "without DLP, users can freely paste source code, customer data, and "
            "internal documents into AI services like ChatGPT."))

    # 5. Chinese AI sovereignty risk
    china_ai = ["deepseek","ernie","qwen","kimi","baidu","alibaba-ai"]
    china_detected = [ai for ai in china_ai if ai in cfg_lower]
    if china_detected:
        findings.append(f(C,
            f"AI/LLM Audit: Chinese AI services detected in config ({', '.join(china_detected)}) — "
            "data sent to Chinese AI services is subject to Chinese data law (PIPL) and "
            "national security requirements. Block or explicitly approve through legal/compliance. "
            "Add to web filter URL block list immediately for most enterprise environments."))

    # 6. No AI governance at all
    has_any_ai_control = bool(llm_profiles or detected_ai_apps or wf_has_ai_control or policies_with_dlp)
    if not has_any_ai_control:
        findings.append(f(M,
            "AI/LLM Audit: NO AI governance controls detected — no LLM profiles, no app "
            "control entries for AI tools, no web filter rules for AI sites, no DLP coverage. "
            "Users can freely access and submit corporate data to any AI service. "
            "Recommended actions:\n"
            "  1. Create LLM profile: config llm profile\n"
            "  2. Block unapproved AI in web filter URL filter\n"
            "  3. Add DLP profiles to internet-bound policies\n"
            "  4. Use app control to detect/restrict AI API usage"))

    # 7. Generate visibility summary
    if detected_ai_apps:
        findings.append(f(I,
            f"AI/LLM Audit: {len(detected_ai_apps)} AI service references found in config — "
            f"services: {', '.join(n for _,n,_,_ in detected_ai_apps[:5])}. "
            "Verify each has appropriate controls."))

    return findings


def generate_ai_audit_report(
    llm_profiles: List[Dict],
    app_profiles: List[Dict],
    policies:     List[Dict],
    wf_profiles:  List[Dict],
    cfg_text:     str,
    out_path:     Path,
) -> List[str]:
    findings = llm_ai_audit(llm_profiles, app_profiles, policies, wf_profiles, cfg_text)
    W = 80
    lines = []
    lines.append("=" * W)
    lines.append(" AI / LLM APPLICATION SECURITY AUDIT (FortiOS 8.0) ".center(W, "="))
    lines.append("=" * W)
    lines.append("")
    lines.append("  This module audits controls over AI/LLM traffic including:")
    lines.append("  ChatGPT, Google Gemini, Claude, Copilot, DeepSeek, and AI APIs.")
    lines.append("  Covers: LLM profiles, DLP coverage, App Control, Web Filter, Data Sovereignty.")
    lines.append("")

    # Summary table
    accept_policies = [p for p in policies if nv(p.get("action","")) == "accept"]
    pol_with_llm  = sum(1 for p in policies if nv(p.get("llm-profile","")))
    pol_with_dlp  = sum(1 for p in policies if nv(p.get("dlp-profile","")) or nv(p.get("dlp-sensor","")))
    pol_with_casb = sum(1 for p in policies if nv(p.get("casb-profile","")))

    rows = [
        ("LLM profiles configured",     str(len(llm_profiles))),
        ("Policies with LLM profile",   f"{pol_with_llm}/{len(accept_policies)}"),
        ("Policies with DLP profile",   f"{pol_with_dlp}/{len(accept_policies)}"),
        ("Policies with CASB profile",  f"{pol_with_casb}/{len(accept_policies)}"),
        ("App control profiles",        str(len(app_profiles))),
        ("Web filter profiles",         str(len(wf_profiles))),
    ]
    lines.append(ascii_table(rows, "AI Security Controls Summary"))
    lines.append("")

    # AI app risk table
    lines.append("─" * W)
    lines.append("  KNOWN AI SERVICES RISK REFERENCE")
    lines.append("─" * W)
    lines.append(f"  {'AI Service':<22} {'Severity':<12} {'Risk'}")
    lines.append(f"  {'─'*22} {'─'*12} {'─'*38}")
    for ai_key, (ai_name, sev, detail) in sorted(AI_APPS.items(), key=lambda x: ["CRITICAL","HIGH","MEDIUM","INFO"].index(x[1][1])):
        icon = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","INFO":"🔵"}.get(sev,"  ")
        lines.append(f"  {icon} {ai_name:<22} {sev:<12} {detail[:40]}")
    lines.append("")

    lines.append("─" * W)
    lines.append("  FINDINGS")
    lines.append("─" * W)
    if findings:
        for fn in findings:
            sev  = fn.split(":")[0]
            body = ":".join(fn.split(":")[1:]).strip()
            icon = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","INFO":"🔵"}.get(sev,"  ")
            lines.append(f"\n  {icon} [{sev}]")
            # Wrap long lines
            for part in body.split("\n"):
                lines.append(f"  {part}")
    else:
        lines.append("  ✅ AI governance controls are in place.")
    lines.append("")

    lines.append("─" * W)
    lines.append("  RECOMMENDED AI GOVERNANCE FRAMEWORK")
    lines.append("─" * W)
    lines.append("")
    lines.append("  1. IDENTIFY: Enable App Control with AI app signatures to see what AI")
    lines.append("     tools your users are already using (monitor mode first).")
    lines.append("")
    lines.append("  2. CLASSIFY: Tier AI services:")
    lines.append("     - Approved corporate tools (M365 Copilot, approved ChatGPT Enterprise)")
    lines.append("     - Conditionally permitted (with DLP + logging)")
    lines.append("     - Blocked (Chinese AI, consumer tools, unapproved APIs)")
    lines.append("")
    lines.append("  3. CONTROL:")
    lines.append("     config llm profile")
    lines.append("         edit Corporate-AI-Policy")
    lines.append("             set dlp-check enable")
    lines.append("             set pii-check enable")
    lines.append("             set prompt-injection-check enable")
    lines.append("             set jailbreak-check enable")
    lines.append("             set log enable")
    lines.append("         next")
    lines.append("     end")
    lines.append("")
    lines.append("  4. BLOCK sovereignty-risk AI via web filter URL filter:")
    lines.append("     deepseek.com, ernie.baidu.com, qwen.ai, kimi.moonshot.cn")
    lines.append("")

    out_path.write_text("\n".join(lines), encoding="utf-8")
    return findings


# Used inside functions only; imported last so modules can refer to each other.
from ..core import f, nv  # noqa: E402,F401
from ..reports.text import ascii_table  # noqa: E402,F401

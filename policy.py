from typing import List, Dict, Any

def _wrap(name: str, checks: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "framework": name,
        "passed": all(c.get("passed", False) for c in checks),
        "checks": checks
    }

def simulate_policies_v2(
    password: str,
    username: str | None,
    pwned: bool,
    zxcvbn_score: int,
    pattern_flags: List[Dict],
    passkeys_registered: bool,
    mfa_enabled: bool
) -> List[Dict[str, Any]]:
    """
    Simulatore consultivo (non normativo) aggiornato a NIST SP 800-63-4 e PCI DSS 4.0.1 in modo pragmatico.
    I 'checks' includono 'evidence' e 'remediation' per explainability.
    """
    length = len(password or "")

    # NIST SP 800-63-4 (pragmatic mapping)
    nist = [
        {
            "requirement_id": "nist-pswd-1",
            "description": "Minimum length ≥ 8 characters",
            "passed": length >= 8,
            "evidence": {"length": length},
            "remediation": "Increase password length (prefer passphrases ≥12)."
        },
        {
            "requirement_id": "nist-breach-1",
            "description": "Credential not found in known compromises",
            "passed": not pwned,
            "evidence": {"pwned": bool(pwned)},
            "remediation": "Replace compromised password and avoid reuse."
        },
        {
            "requirement_id": "nist-comp-1",
            "description": "No arbitrary composition rules enforced",
            "passed": True,
            "evidence": {},
            "remediation": "Use length and breach checks rather than forced symbols."
        },
        {
            "requirement_id": "nist-mfa-1",
            "description": "MFA available / enabled for sensitive actions",
            "passed": bool(mfa_enabled or passkeys_registered),
            "evidence": {"mfa_enabled": mfa_enabled, "passkeys": passkeys_registered},
            "remediation": "Enable MFA or passkeys for step-up verification."
        },
        {
            "requirement_id": "nist-phish-1",
            "description": "Phishing-resistant methods preferred (e.g., passkeys)",
            "passed": bool(passkeys_registered),
            "evidence": {"passkeys": passkeys_registered},
            "remediation": "Register passkeys (FIDO2/WebAuthn) for critical flows."
        },
        {
            "requirement_id": "nist-strength-1",
            "description": "Not trivially guessable (strength/entropy acceptable)",
            "passed": zxcvbn_score >= 3 and len(pattern_flags) == 0,
            "evidence": {"zxcvbn_score": zxcvbn_score, "flags": [f.get("code") for f in pattern_flags]},
            "remediation": "Avoid sequences/keyboard walks; use longer passphrases."
        },
    ]

    # PCI DSS 4.0.1 (pragmatic mapping)
    pci = [
        {
            "requirement_id": "pci-length-1",
            "description": "Recommended user password length ≥ 12",
            "passed": length >= 12,
            "evidence": {"length": length},
            "remediation": "Aim for 12+ characters (passphrases)."
        },
        {
            "requirement_id": "pci-compromised-1",
            "description": "Block known compromised credentials",
            "passed": not pwned,
            "evidence": {"pwned": bool(pwned)},
            "remediation": "Enforce breach checks before accepting password."
        },
        {
            "requirement_id": "pci-mfa-1",
            "description": "Strong authentication available for access to CHD/critical systems",
            "passed": bool(mfa_enabled or passkeys_registered),
            "evidence": {"mfa_enabled": mfa_enabled, "passkeys": passkeys_registered},
            "remediation": "Require MFA or passkeys for cardholder data access."
        },
    ]

    return [_wrap("NIST_SP_800_63_4", nist), _wrap("PCI_DSS_4_0_1", pci)]

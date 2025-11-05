from typing import List, Dict, Any

def simulate_policies(password: str, username: str|None, pwned: bool, zxcvbn_score: int, pattern_flags: List[Dict]) -> List[Dict[str, Any]]:
    """
    Semplificato: obiettivo è offrire un "policy simulator" didattico/consultivo.
    In produzione, collega policy aziendali reali/versionate.
    """
    length = len(password)

    nist_checks = [
        {"id":"min_length_8", "desc":"Lunghezza minima 8", "pass": length >= 8},
        {"id":"no_comp_rules", "desc":"Niente regole artificiali (es. maiuscola obbligatoria)", "pass": True},
        {"id":"blocklist_pwned", "desc":"Non presente in dataset compromessi", "pass": not pwned},
        {"id":"dictionary_weak", "desc":"Evitare parole/voci ovvie", "pass": zxcvbn_score >= 3},
        {"id":"unicode_ok", "desc":"Ammessi caratteri Unicode", "pass": True},
    ]

    iso_checks = [
        {"id":"length_10+", "desc":"Password ragionevolmente lunga (≥10)", "pass": length >= 10},
        {"id":"strength_variety", "desc":"Varietà e non-ovvietà", "pass": zxcvbn_score >= 3 and len(pattern_flags) == 0},
        {"id":"compromise_prevented", "desc":"Blocco credenziali compromesse", "pass": not pwned},
    ]

    pci_checks = [
        {"id":"length_12+", "desc":"Lunghezza consigliata 12+ per account utenti", "pass": length >= 12},
        {"id":"no_common_pw", "desc":"Evitare password comuni/riusate", "pass": zxcvbn_score >= 3 and not pwned},
        {"id":"mfa_encouraged", "desc":"MFA disponibile per accessi", "pass": True},
    ]

    def wrap(name, checks):
        return {"framework": name,
                "passed": all(c["pass"] for c in checks),
                "checks": [{"requirement_id": c["id"], "description": c["desc"], "passed": c["pass"]} for c in checks]}

    return [wrap("NIST_SP_800_63B", nist_checks),
            wrap("ISO_27001", iso_checks),
            wrap("PCI_DSS", pci_checks)]

"""Label pasted text with local rules. Runs in memory, and returns label names and counts only."""
import re, unicodedata

# label -> (plain name, level, who should act)
LABELS = {
    "access_key": ("Access key or password", "critical", "Engineering"),
    "payment_card": ("Payment card number", "high", "Privacy team"),
    "government_id": ("Government ID number", "high", "Privacy team"),
    "customer_contacts": ("Customer contact list", "high", "Privacy team"),
    "employee_pay": ("Employee pay data", "high", "HR and privacy team"),
    "unreleased_work": ("Unreleased work", "high", "Product lead"),
    "company_financials": ("Company financial figures", "high", "Finance lead"),
    "contact_details": ("One or two contact details", "medium", "Privacy team"),
    "source_code": ("Source code", "medium", "Engineering"),
    "internal_document": ("Document marked internal", "medium", "Security team"),
}
ORDER = {"none": 0, "medium": 1, "high": 2, "critical": 3}

# Repeats are capped so that hostile input can't make matching slow.
KEYS = [re.compile(p) for p in (
    r"\bA(?:KIA|SIA)[0-9A-Z]{16}\b", r"\bsk-[A-Za-z0-9_-]{16,200}", r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,200}\b", r"\bgh[pousr]_[A-Za-z0-9]{20,255}", r"\bgithub_pat_\w{20,255}",
    r"\bglpat-[A-Za-z0-9_-]{20,100}\b", r"\bhf_[A-Za-z0-9]{20,100}\b", r"\bnpm_[A-Za-z0-9]{20,100}\b", r"\bpypi-[A-Za-z0-9_-]{20,200}\b", r"\bSG\.[A-Za-z0-9_-]{16,100}\.[A-Za-z0-9_-]{16,100}\b",
    r"\btvly-[A-Za-z0-9_-]{12,100}", r"\bAIza[\w-]{35}", r"\bxox[abprs]-[\w-]{10,200}", r"\bllk_[\w-]{20,100}",
    r"\beyJ[\w-]{10,2000}\.eyJ[\w-]{10,2000}\.[\w-]{10,2000}", r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY",
    r"\b[a-z][a-z0-9+]{2,20}://[^\s:/@]{1,80}:[^\s:/@]{3,120}@",
    r"(?i)(?<![a-z])(?:password|passwd|pwd|secret|token|api[_-]?key|secret_access_key|client_secret)[\"']?[ \t]{0,5}[:=][ \t]{0,5}[\"']?[^\s\"',;]{6,200}")]
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}")
PHONE = re.compile(r"(?<![\w.])\+?\d[\d ()-]{8,14}\d(?![\w.])")
CARD = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
GOV = re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b|(?i:\baadhaar\b)\D{0,20}\d{4}[ -]?\d{4}[ -]?\d{4}\b|(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
MONEY = re.compile(r"(?i)(?:INR|USD|EUR|GBP|Rs\.?|[$€£₹])\s?\d[\d,.]{0,20}|\b\d[\d,.]{0,20}\s?(?:lakh|crore|million|billion)\b")
PAY = re.compile(r"(?i)\b(?:salary|salaries|payroll|ctc|appraisal|bonus)\b")
FINANCE = re.compile(r"(?i)\b(?:revenue|profit|margin|forecast|turnover)\b")
INTERNAL = re.compile(r"(?i)\b(?:internal only|confidential|do not share|not for distribution)\b")
CODE = [re.compile(p) for p in (
    r"(?m)^[ \t]{0,40}(?:def|class)\s{1,5}\w{1,80}[^\n]{0,200}:", r"(?m)^[ \t]{0,40}(?:import|from)[ \t]{1,5}\w", r"\bfunction\s{1,5}\w{1,80}\s{0,5}\(",
    r"(?m)^[ \t]{0,40}(?:const|let|var)[ \t]{1,5}\w{1,80}[ \t]{0,5}=", r"(?m)^[ \t]{0,40}return\b", r"=>", r"(?m);[ \t]{0,20}$",
    r"(?i)\bselect\b.{1,200}\bfrom\b.{1,200}\bwhere\b")]


def clean(text):
    """Undo tricks such as full-width letters and invisible characters."""
    return "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf")


def _luhn(s):
    d = [int(c) for c in s if c.isdigit()][::-1]
    return 13 <= len(d) <= 19 and len(set(d)) > 1 and sum(n if i % 2 == 0 else sum(divmod(n * 2, 10)) for i, n in enumerate(d)) % 10 == 0


def label(text, code_words=()):
    """Return [{"id", "count"}]. Matched values are never returned."""
    text, out = clean(text), []

    def add(name, n):
        if n:
            out.append({"id": name, "count": n})

    add("access_key", len({m.group(0) for p in KEYS for m in p.finditer(text)}))
    add("payment_card", len({m for m in CARD.findall(text) if _luhn(m)}))
    add("government_id", len(set(GOV.findall(text))))
    people = set(EMAIL.findall(text)) | {p for p in PHONE.findall(text) if not _luhn(p)}
    add("customer_contacts" if len(people) >= 3 else "contact_details", len(people))
    money = len(set(MONEY.findall(text)))
    if PAY.search(text):
        add("employee_pay", money)
    elif FINANCE.search(text):
        add("company_financials", money)
    low = " ".join(text.lower().split())
    add("unreleased_work", sum(" ".join(w.lower().split()) in low for w in code_words))
    add("source_code", int(sum(bool(p.search(text)) for p in CODE) >= 2))
    add("internal_document", int(bool(INTERNAL.search(text))))
    return out


def level(labels, rules):
    return max((rules[l["id"]]["level"] for l in labels), key=ORDER.get, default="none")


def top(labels, rules):
    return max(labels, key=lambda l: ORDER[rules[l["id"]]["level"]])["id"]

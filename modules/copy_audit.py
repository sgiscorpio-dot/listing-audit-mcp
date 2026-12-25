"""AI e-commerce listing copy auditor.

Detects:
1. Keyword stuffing, redundant repetition, and AI-generated filler/clichés.
2. Red-flagged exaggerated, unsubstantiated, medical, regulatory, greenwashing, and IP/policy claims.
3. Marketplace-specific length, bullet, and tag rules.

Returns exact violation locations, risk explanations, drop-in compliant replacements,
and a cleaned rewritten draft of the title, bullets, and tags.
"""

from __future__ import annotations

import logging
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger("listing_audit.copy_audit")

DISCLAIMER = (
    "Disclaimer: Automated copy compliance audit based on FTC/FDA guidelines and marketplace "
    "policies; not legal advice."
)

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SEVERITY_PENALTY = {"CRITICAL": 22, "HIGH": 15, "MEDIUM": 7, "LOW": 3}

STOP_WORDS = {
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "can", "do", "for",
    "from", "has", "have", "in", "into", "is", "it", "its", "of", "on", "or",
    "our", "so", "that", "the", "their", "this", "to", "up", "was", "we", "will",
    "with", "you", "your",
}

MARKETPLACE_ALIASES = {
    "general": "general",
    "default": "general",
    "amazon": "amazon",
    "amzn": "amazon",
    "amazon_us": "amazon",
    "etsy": "etsy",
    "shopify": "shopify",
    "tiktok": "tiktok_shop",
    "tiktok_shop": "tiktok_shop",
    "tiktokshop": "tiktok_shop",
    "walmart": "walmart",
    "ebay": "ebay",
}

MARKETPLACE_PROFILES: dict[str, dict[str, Any]] = {
    "general": {
        "label": "General E-Commerce",
        "title_max_length": 150,
        "title_min_length": 35,
        "front_window": 50,
        "max_bullets": 8,
        "bullet_max_length": 300,
        "max_tags": 15,
        "recommended_min_tags": 5,
        "max_tag_length": 30,
        "strict_promo_in_copy": False,
    },
    "amazon": {
        "label": "Amazon",
        "title_max_length": 200,
        "title_min_length": 50,
        "front_window": 80,
        "max_bullets": 5,
        "bullet_max_length": 250,
        "max_tags": 20,
        "recommended_min_tags": 5,
        "max_tag_length": 40,
        "strict_promo_in_copy": True,
    },
    "etsy": {
        "label": "Etsy",
        "title_max_length": 140,
        "title_min_length": 40,
        "front_window": 40,
        "max_bullets": 10,
        "bullet_max_length": 300,
        "max_tags": 13,
        "recommended_min_tags": 13,
        "max_tag_length": 20,
        "strict_promo_in_copy": False,
    },
    "shopify": {
        "label": "Shopify",
        "title_max_length": 120,
        "title_min_length": 30,
        "front_window": 60,
        "max_bullets": 8,
        "bullet_max_length": 300,
        "max_tags": 20,
        "recommended_min_tags": 5,
        "max_tag_length": 35,
        "strict_promo_in_copy": False,
    },
    "tiktok_shop": {
        "label": "TikTok Shop",
        "title_max_length": 120,
        "title_min_length": 35,
        "front_window": 50,
        "max_bullets": 6,
        "bullet_max_length": 250,
        "max_tags": 15,
        "recommended_min_tags": 5,
        "max_tag_length": 30,
        "strict_promo_in_copy": True,
    },
    "walmart": {
        "label": "Walmart Marketplace",
        "title_max_length": 100,
        "title_min_length": 35,
        "front_window": 50,
        "max_bullets": 8,
        "bullet_max_length": 250,
        "max_tags": 15,
        "recommended_min_tags": 5,
        "max_tag_length": 30,
        "strict_promo_in_copy": True,
    },
    "ebay": {
        "label": "eBay",
        "title_max_length": 80,
        "title_min_length": 30,
        "front_window": 45,
        "max_bullets": 8,
        "bullet_max_length": 300,
        "max_tags": 15,
        "recommended_min_tags": 5,
        "max_tag_length": 30,
        "strict_promo_in_copy": False,
    },
}

# Recognized third-party certification / substantiation signals for environmental claims
ECO_CERTIFICATION_PATTERNS: list[tuple[str, str]] = [
    ("FSC", r"\bfsc(?:[\s-]+certified)?\b"),
    ("GOTS", r"\bgots(?:[\s-]+certified)?\b"),
    ("OEKO-TEX", r"\boeko[\s-]*tex\b"),
    ("USDA Organic", r"\busda\s+organic\s+(?:cert(?:ified)?|#|no\.?)"),
    ("BPI Compostable", r"\bbpi(?:[\s-]+certified)?\b"),
    ("ASTM D6400", r"\bastm\s*d6400\b"),
    ("EN 13432", r"\ben\s*13432\b"),
    ("GRS", r"\bgrs(?:[\s-]+certified)?\b|global\s+recycled\s+standard"),
    ("Fair Trade", r"\bfair\s*trade\s+certified\b"),
    ("Cradle to Cradle", r"\bcradle\s+to\s+cradle\b"),
    ("EPA Safer Choice", r"\bepa\s+safer\s+choice\b"),
    ("EWG Verified", r"\bewg\s+verified\b"),
    ("ISO 14001", r"\biso\s*14001\b"),
    ("UL GREENGUARD", r"\bgreenguard\b"),
    ("CertiPUR-US", r"\bcertipur[\s-]*us\b"),
    ("ENERGY STAR", r"\benergy\s+star\b"),
    ("Recycled Content %", r"\b\d{1,3}%\s+(?:post-consumer\s+)?recycled\b"),
    ("Explicit Certificate Ref", r"\bcert(?:ification|ified)?\s*(?:no\.?|#|id|by\s+[a-z]{2,})\b"),
]

# Explicit FDA / EPA substantiation references (e.g., 510(k) number or EPA Reg. No.)
FDA_SUBSTANTIATION_RE = re.compile(r"\b(?:510\(k\)|k\d{6}|pma\s*#?\w+|nda\s*#?\w+)\b", re.IGNORECASE)
EPA_SUBSTANTIATION_RE = re.compile(r"\bepa\s+reg(?:istration)?\.?\s*(?:no\.?|#)\s*\d+", re.IGNORECASE)


@dataclass(frozen=True)
class ClaimRule:
    pattern: str
    category: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    flag_color: str  # RED | AMBER
    risk_explanation: str
    suggested_replacement: str
    auto_replace: str | None = None
    requires_eco_cert_check: bool = False
    requires_fda_ref_check: bool = False
    requires_epa_ref_check: bool = False
    strict_promo_only: bool = False


# ---------------------------------------------------------------------------
# Pillar 2: Red-Flag Exaggerated, Unsubstantiated, Medical & Prohibited Claims
# ---------------------------------------------------------------------------
RED_FLAG_RULES: list[ClaimRule] = [
    # --- Medical / Disease / Therapeutic Claims (FDA / FTC) ---
    ClaimRule(
        pattern=(
            r"\b(?:cures?|heals?|treats?|prevents?|eliminates?|reverses?)\s+"
            r"(?:for\s+|your\s+|chronic\s+|severe\s+)?"
            r"(?:cancer|anxiety|depression|insomnia|arthritis|eczema|acne|diabetes|migraines?|"
            r"allergies|hair\s+loss|infections?|disease|pain|inflammation|asthma|adhd|"
            r"hypertension|blood\s+pressure|flu|covid|viruses?|stress)\b"
        ),
        category="medical_claim",
        severity="CRITICAL",
        flag_color="RED",
        risk_explanation=(
            "Claiming a consumer product cures, treats, heals, or prevents a medical condition "
            "violates FDA/FTC rules and triggers immediate marketplace takedowns."
        ),
        suggested_replacement="supports daily comfort and personal care routines",
        auto_replace="supports daily comfort",
    ),
    ClaimRule(
        pattern=(
            r"\b(?:cancer|anxiety|depression|insomnia|arthritis|eczema|acne|diabetes|migraine|"
            r"allergy|pain|inflammation|stress)\s+cures?\b"
        ),
        category="medical_claim",
        severity="CRITICAL",
        flag_color="RED",
        risk_explanation=(
            "Tagging or marketing a product as a medical 'cure' violates FDA/FTC truth-in-advertising "
            "rules and marketplace prohibited-claims policies."
        ),
        suggested_replacement="calming wellness routine / daily comfort support",
        auto_replace="daily comfort support",
    ),
    ClaimRule(
        pattern=(
            r"\b(?<!uv\s)(?<!resin\s)(?<!paint\s)(?<!glue\s)(?<!concrete\s)"
            r"cures\b(?:\s+(?:your|all|any|chronic|severe))?(?:\s+(?!and\b|or\b|with\b|for\b|in\b)[a-z][a-z-]+)?"
        ),
        category="medical_claim",
        severity="CRITICAL",
        flag_color="RED",
        risk_explanation=(
            "Disease or symptom cure claims ('cures ...') violate FDA/FTC truth-in-advertising rules "
            "and frequently trigger immediate marketplace takedowns."
        ),
        suggested_replacement="supports everyday comfort / designed for daily wellness routines",
        auto_replace="supports everyday comfort",
    ),
    ClaimRule(
        pattern=r"\b(?:anti[\s-]?inflammatory|relieves?\s+anxiety|eliminates?\s+pain|instant\s+pain\s+relief)\b",
        category="medical_claim",
        severity="HIGH",
        flag_color="RED",
        risk_explanation=(
            "Therapeutic relief claims require clinical substantiation and are restricted on major marketplaces."
        ),
        suggested_replacement="soothing for everyday relaxation and comfort",
        auto_replace="soothing for everyday comfort",
    ),
    ClaimRule(
        pattern=r"\b(?:kills?\s+99(?:\.9)?%\s+of\s+(?:germs|bacteria|viruses)|disinfects?|antiviral|antibacterial|antimicrobial)\b",
        category="pesticide_antimicrobial_claim",
        severity="HIGH",
        flag_color="RED",
        risk_explanation=(
            "Antimicrobial or germ-killing claims are regulated as pesticide claims under EPA/FIFRA "
            "and blocked by marketplaces without an EPA Registration Number."
        ),
        suggested_replacement="easy-to-clean, hygienic surface",
        auto_replace="easy-to-clean",
        requires_epa_ref_check=True,
    ),
    ClaimRule(
        pattern=r"\b(?:melts?\s+fat|burns?\s+fat\s+fast|rapid\s+weight\s+loss|boosts?\s+immunity|miracle\s+(?:cure|formula|results?|product))\b",
        category="health_exaggeration",
        severity="CRITICAL",
        flag_color="RED",
        risk_explanation=(
            "Unsubstantiated weight-loss, immunity, or 'miracle' claims are flagged by FTC/FDA "
            "and marketplace ad/listing filters."
        ),
        suggested_replacement="formulated to complement a balanced daily routine",
        auto_replace="designed for your daily routine",
    ),
    # --- Unauthorized Regulatory / Certification Claims ---
    ClaimRule(
        pattern=r"\bfda[\s-]*(?:approved|certified|cleared|registered)\b",
        category="regulatory_claim",
        severity="CRITICAL",
        flag_color="RED",
        risk_explanation=(
            "Using 'FDA approved/certified/cleared' without citing a valid FDA approval/510(k) "
            "clearance violates FDA labeling rules and marketplace policies."
        ),
        suggested_replacement="made with food-grade / BPA-free materials (or cite verified 510(k) #)",
        auto_replace="made with tested quality materials",
        requires_fda_ref_check=True,
    ),
    ClaimRule(
        pattern=r"\bepa[\s-]*(?:approved|registered|certified)\b",
        category="regulatory_claim",
        severity="HIGH",
        flag_color="RED",
        risk_explanation=(
            "Claiming EPA approval or registration without an explicit EPA Reg. No. is prohibited."
        ),
        suggested_replacement="Cite your verified EPA Reg. No. or describe the physical material instead.",
        auto_replace="independently tested",
        requires_epa_ref_check=True,
    ),
    ClaimRule(
        pattern=r"\b(?:clinically\s+proven|scientifically\s+proven|doctor\s+recommended|dermatologist\s+approved)\b",
        category="unsubstantiated_endorsement",
        severity="HIGH",
        flag_color="RED",
        risk_explanation=(
            "Claims of clinical proof or medical endorsement require documented, competent scientific "
            "studies under FTC rules."
        ),
        suggested_replacement="thoughtfully formulated for gentle daily use",
        auto_replace="designed for gentle daily use",
    ),
    # --- Absolute Guarantees & Unverifiable Superlatives ---
    ClaimRule(
        pattern=r"\b(?:100%\s+guaranteed|guaranteed\s+results?|guaranteed\s+to\s+work|works?\s+100%|100%\s+effective)\b",
        category="exaggerated_guarantee",
        severity="HIGH",
        flag_color="RED",
        risk_explanation=(
            "Absolute outcome guarantees ('100% guaranteed', 'guaranteed results') are deceptive "
            "unless backed by explicit, unconditional warranty terms and are banned in many marketplace titles."
        ),
        suggested_replacement="backed by responsive customer support (specify exact return window in policy)",
        auto_replace="backed by our customer support",
    ),
    ClaimRule(
        pattern=r"\b(?:zero\s+risk|risk[\s-]*free|never\s+breaks?|indestructible|lasts?\s+forever)\b",
        category="exaggerated_claim",
        severity="HIGH",
        flag_color="RED",
        risk_explanation=(
            "Absolute durability or risk-free absolutes invite consumer disputes and policy flags."
        ),
        suggested_replacement="built for durable everyday use",
        auto_replace="built for durable everyday use",
    ),
    ClaimRule(
        pattern=r"\b(?:#1\s+best|world'?s\s+best|best\s+on\s+the\s+market|number\s+one\s+best)\b",
        category="unverifiable_superlative",
        severity="HIGH",
        flag_color="RED",
        risk_explanation=(
            "Unverifiable '#1' or 'world's best' superlatives violate FTC substantiation standards "
            "and Amazon/TikTok Shop copy rules."
        ),
        suggested_replacement="customer-favorite / thoughtfully engineered",
        auto_replace="customer-favorite",
    ),
    # --- Uncertified Environmental / Greenwashing Claims (FTC Green Guides) ---
    ClaimRule(
        pattern=r"\b(?:eco[\s-]*friendly|environmentally\s+friendly|earth[\s-]*friendly|planet[\s-]*friendly)\b",
        category="uncertified_eco_claim",
        severity="HIGH",
        flag_color="RED",
        risk_explanation=(
            "Broad environmental claims like 'eco-friendly' without a named certification (e.g., FSC, "
            "GOTS, OEKO-TEX) or specific material qualification violate FTC Green Guides."
        ),
        suggested_replacement=(
            "Cite a verified certification (e.g., 'FSC-certified wood') or state a specific attribute "
            "(e.g., 'reusable design made with recyclable kraft packaging')."
        ),
        auto_replace="reusable, recyclable-material",
        requires_eco_cert_check=True,
    ),
    ClaimRule(
        pattern=r"\b(?:100%\s+biodegradable|biodegradable|compostable|carbon[\s-]*neutral|zero[\s-]*waste|100%\s+sustainable)\b",
        category="uncertified_eco_claim",
        severity="HIGH",
        flag_color="RED",
        risk_explanation=(
            "Specific end-of-life or carbon claims ('biodegradable', 'compostable', 'carbon neutral') "
            "require third-party certification (e.g., BPI, ASTM D6400) or clear disposal qualification."
        ),
        suggested_replacement=(
            "State the exact verified material/standard (e.g., 'BPI-certified compostable per ASTM D6400' "
            "or 'made from uncoated kraft paper')."
        ),
        auto_replace="made with recyclable materials",
        requires_eco_cert_check=True,
    ),
    ClaimRule(
        pattern=r"\b(?:chemical[\s-]*free|100%\s+non[\s-]*toxic|100%\s+organic|all[\s-]*natural)\b",
        category="uncertified_eco_claim",
        severity="HIGH",
        flag_color="RED",
        risk_explanation=(
            "Unqualified 'chemical-free', '100% organic', or 'non-toxic' claims require certification "
            "or ingredient specificity to avoid FTC/marketplace compliance flags."
        ),
        suggested_replacement=(
            "Name the exact material/formulation (e.g., 'fragrance-free, BPA-free silicone' or "
            "'GOTS-certified organic cotton')."
        ),
        auto_replace="BPA-free, gently formulated",
        requires_eco_cert_check=True,
    ),
    # --- Counterfeit / IP / Policy-Restricted Claims ---
    ClaimRule(
        pattern=r"\b(?:replica|knockoff|counterfeit|inspired\s+by|exact\s+dupe)\b",
        category="ip_policy_risk",
        severity="CRITICAL",
        flag_color="RED",
        risk_explanation=(
            "Imitation or counterfeit terms ('replica', 'knockoff', 'inspired by', 'dupe') trigger "
            "automated IP infringement takedowns across all major marketplaces."
        ),
        suggested_replacement="Remove brand/imitation reference and describe the original style/material.",
        auto_replace="classic-style",
    ),
    # --- Strict Marketplace Promotional Language (Amazon / Walmart / TikTok Shop) ---
    ClaimRule(
        pattern=r"\b(?:free\s+shipping|best\s+seller|hot\s+deal|limited\s+time\s+offer|on\s+sale\s+now|money[\s-]*back\s+guarantee)\b",
        category="marketplace_promo_prohibited",
        severity="HIGH",
        flag_color="RED",
        risk_explanation=(
            "Promotional or fulfillment claims ('free shipping', 'best seller', 'limited time offer') "
            "are prohibited inside product titles and bullet points on this marketplace."
        ),
        suggested_replacement="Remove promotional text from product copy; configure pricing/shipping in Seller Central.",
        auto_replace="",
        strict_promo_only=True,
    ),
]


# ---------------------------------------------------------------------------
# Pillar 1: AI-Generated Clichés & Invalid Filler Phrases
# ---------------------------------------------------------------------------
FILLER_RULES: list[ClaimRule] = [
    ClaimRule(
        pattern=r"\belevate\s+your\b",
        category="ai_filler",
        severity="MEDIUM",
        flag_color="AMBER",
        risk_explanation="Overused AI cliché ('elevate your') adds zero concrete product value or search intent.",
        suggested_replacement="Upgrade / replace with a concrete benefit (e.g., 'upgrade your daily ...' or lead with product spec).",
        auto_replace="upgrade your",
    ),
    ClaimRule(
        pattern=r"\bgame[\s-]*changer\b",
        category="ai_filler",
        severity="MEDIUM",
        flag_color="AMBER",
        risk_explanation="AI hype cliché ('game-changer') sounds generic and fails to explain what the product actually does.",
        suggested_replacement="State the measurable time, space, or comfort benefit instead.",
        auto_replace="practical upgrade",
    ),
    ClaimRule(
        pattern=r"\b(?:unlock\s+the\s+power\s+of|unleash\s+your|revolutionize\s+your|redefine\s+your|transform\s+your\s+life)\b",
        category="ai_filler",
        severity="MEDIUM",
        flag_color="AMBER",
        risk_explanation="Generic AI promotional fluff wastes character budget and lowers buyer trust.",
        suggested_replacement="Replace with a direct functional description (material, dimensions, or use case).",
        auto_replace="simplify your",
    ),
    ClaimRule(
        pattern=r"\b(?:seamlessly\s+blends?|effortlessly\s+combines?|perfect\s+blend\s+of\s+style\s+and\s+functionality)\b",
        category="ai_filler",
        severity="MEDIUM",
        flag_color="AMBER",
        risk_explanation="Classic LLM boilerplate phrase that buyers skim past without learning specs.",
        suggested_replacement="Describe the actual finish, material, and function concisely.",
        auto_replace="combines durable construction with",
    ),
    ClaimRule(
        pattern=r"\b(?:meticulously\s+crafted|designed\s+to\s+perfection|crafted\s+with\s+utmost\s+care)\b",
        category="ai_filler",
        severity="MEDIUM",
        flag_color="AMBER",
        risk_explanation="Vague AI craftsmanship filler—replace with concrete fabrication details.",
        suggested_replacement="Specify real construction details (e.g., 'double-stitched seams' or 'CNC-machined aluminum').",
        auto_replace="carefully constructed",
    ),
    ClaimRule(
        pattern=r"\b(?:look\s+no\s+further|say\s+goodbye\s+to|take\s+your\s+[a-z0-9\s-]{2,25}\s+to\s+the\s+next\s+level)\b",
        category="ai_filler",
        severity="MEDIUM",
        flag_color="AMBER",
        risk_explanation="Salesy AI filler wastes prime bullet/title space without conveying searchable attributes.",
        suggested_replacement="Cut the intro fluff and state the concrete problem solved.",
        auto_replace="",
    ),
    ClaimRule(
        pattern=r"\b(?:the\s+ultimate|must[\s-]*have)\b",
        category="ai_filler",
        severity="LOW",
        flag_color="AMBER",
        risk_explanation="Empty filler phrase ('the ultimate' / 'must-have') rarely matches buyer search queries.",
        suggested_replacement="Replace with target audience or occasion (e.g., 'everyday travel' or 'beginner-friendly').",
        auto_replace="everyday",
    ),
    ClaimRule(
        pattern=r"\b(?:high[\s-]*quality|top[\s-]*quality|best[\s-]*quality|premium[\s-]*quality)\b",
        category="vague_filler",
        severity="LOW",
        flag_color="AMBER",
        risk_explanation=(
            "Vague quality filler ('high quality', 'premium quality') without material specs wastes space "
            "and lacks buyer proof."
        ),
        suggested_replacement="Specify the exact material/grade (e.g., '304 stainless steel', '300 GSM organic cotton').",
        auto_replace="durable",
    ),
    ClaimRule(
        pattern=r"\b(?:amazing\s+product|awesome\s+product|very\s+good|super\s+great|nice\s+gift)\b",
        category="vague_filler",
        severity="LOW",
        flag_color="AMBER",
        risk_explanation="Low-intent filler phrase adds no searchable keywords or product clarity.",
        suggested_replacement="Replace with specific occasion, recipient, or feature (e.g., 'housewarming gift for cooks').",
        auto_replace="thoughtful gift",
    ),
]


def get_audit_rules_summary() -> dict[str, Any]:
    """Return a JSON-serializable overview of supported marketplaces and audit rules."""
    return {
        "supported_marketplaces": list(MARKETPLACE_PROFILES.keys()),
        "marketplace_profiles": MARKETPLACE_PROFILES,
        "red_flag_categories": sorted({r.category for r in RED_FLAG_RULES}),
        "filler_categories": sorted({r.category for r in FILLER_RULES}),
        "recognized_eco_certifications": [name for name, _ in ECO_CERTIFICATION_PATTERNS],
    }


def _tokenize_words(text: str) -> list[str]:
    """Extract lowercase alphanumeric words from text."""
    return re.findall(r"[a-z0-9]+(?:'[a-z0-9]+)?", text.lower())


def _normalize_stem(word: str) -> str:
    """Lightweight plural normalization for near-duplicate tag/word checks."""
    w = word.lower().strip()
    if len(w) > 4 and w.endswith("ies"):
        return w[:-3] + "y"
    if len(w) > 3 and w.endswith("es") and not w.endswith(("ses", "oes")):
        return w[:-1]
    if len(w) > 3 and w.endswith("s") and not w.endswith("ss"):
        return w[:-1]
    return w


def _build_context_snippet(text: str, start: int, end: int, radius: int = 28) -> str:
    """Return a concise context snippet highlighting the matched span in brackets."""
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    prefix = "..." if left > 0 else ""
    suffix = "..." if right < len(text) else ""
    return f"{prefix}{text[left:start]}[{text[start:end]}]{text[end:right]}{suffix}"


def _clean_whitespace(text: str) -> str:
    """Tidy up extra spaces and punctuation left behind by phrase removals."""
    cleaned = re.sub(r"\s{2,}", " ", text)
    cleaned = re.sub(r"\s+([,.;:!?])", r"\1", cleaned)
    cleaned = re.sub(r"^[\s,.;:\-–—]+", "", cleaned)
    cleaned = re.sub(r"([,.;:]){2,}", r"\1", cleaned)
    return cleaned.strip()


def _apply_replacement_preserving_case(original: str, start: int, end: int, replacement: str) -> str:
    """Replace original[start:end] with replacement while respecting leading capitalization."""
    matched = original[start:end]
    rep = replacement
    if rep and rep[0].islower() and (start == 0 or (matched and matched[0].isupper())):
        rep = rep[0].upper() + rep[1:]
    updated = original[:start] + rep + original[end:]
    return _clean_whitespace(updated)


def _detect_eco_certifications(full_text: str) -> list[str]:
    """Return all recognized third-party environmental certification labels present in the listing."""
    found: list[str] = []
    for label, pattern in ECO_CERTIFICATION_PATTERNS:
        if re.search(pattern, full_text, flags=re.IGNORECASE):
            found.append(label)
    return found


def _scan_rules_on_field(
    *,
    text: str,
    location: str,
    field: str,
    index: int | None,
    rules: list[ClaimRule],
    eco_certs: list[str],
    has_fda_ref: bool,
    has_epa_ref: bool,
    strict_promo: bool,
    substantiated_claims: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Scan a single text field against a list of ClaimRules, deduplicating overlapping spans."""
    if not text:
        return []

    raw_hits: list[tuple[int, int, int, ClaimRule, re.Match[str]]] = []
    for rule in rules:
        if rule.strict_promo_only and not strict_promo:
            continue
        for m in re.finditer(rule.pattern, text, flags=re.IGNORECASE):
            if rule.requires_eco_cert_check and eco_certs:
                substantiated_claims.append({
                    "location": location,
                    "matched_text": m.group(0),
                    "certifications_found": eco_certs,
                    "note": "Environmental claim paired with recognized certification/qualification.",
                })
                continue
            if rule.requires_fda_ref_check and has_fda_ref:
                substantiated_claims.append({
                    "location": location,
                    "matched_text": m.group(0),
                    "certifications_found": ["FDA reference detected"],
                    "note": "FDA claim paired with explicit FDA reference number.",
                })
                continue
            if rule.requires_epa_ref_check and has_epa_ref:
                substantiated_claims.append({
                    "location": location,
                    "matched_text": m.group(0),
                    "certifications_found": ["EPA Reg. No. detected"],
                    "note": "Antimicrobial/EPA claim paired with explicit EPA registration number.",
                })
                continue
            raw_hits.append((
                SEVERITY_ORDER[rule.severity],
                -(m.end() - m.start()),
                m.start(),
                rule,
                m,
            ))

    # Keep highest-severity, longest non-overlapping matches
    raw_hits.sort(key=lambda item: (item[0], item[1], item[2]))
    accepted_spans: list[tuple[int, int]] = []
    findings: list[dict[str, Any]] = []

    for _, _, _, rule, m in raw_hits:
        start, end = m.start(), m.end()
        if any(not (end <= s or start >= e) for s, e in accepted_spans):
            continue
        accepted_spans.append((start, end))
        rewritten = (
            _apply_replacement_preserving_case(text, start, end, rule.auto_replace)
            if rule.auto_replace is not None
            else None
        )
        findings.append({
            "flag_color": rule.flag_color,
            "severity": rule.severity,
            "category": rule.category,
            "location": location,
            "field": field,
            "index": index,
            "char_span": [start, end],
            "matched_text": m.group(0),
            "context_snippet": _build_context_snippet(text, start, end),
            "risk_explanation": rule.risk_explanation,
            "suggested_replacement": rule.suggested_replacement,
            "rewritten_text": rewritten,
            "_auto_replace": rule.auto_replace,
        })

    findings.sort(key=lambda f: (f["char_span"][0], SEVERITY_ORDER[f["severity"]]))
    return findings


def _apply_all_field_rewrites(text: str, findings: list[dict[str, Any]]) -> str:
    """Apply all non-overlapping auto replacements for a single text field from right to left."""
    edits: list[tuple[int, int, str]] = []
    for f in findings:
        span = f.get("char_span")
        auto_rep = f.get("_auto_replace")
        if span and auto_rep is not None:
            edits.append((span[0], span[1], auto_rep))

    if not edits:
        return text

    # Sort descending by start index and guard against overlaps
    edits.sort(key=lambda e: e[0], reverse=True)
    updated = text
    last_start = len(updated) + 1
    for start, end, rep in edits:
        if end > last_start:
            continue
        updated = _apply_replacement_preserving_case(updated, start, end, rep)
        last_start = start

    # Remove consecutive duplicate words produced by edits or original copy
    updated = re.sub(r"\b([a-zA-Z0-9]+)\s+\1\b", r"\1", updated, flags=re.IGNORECASE)
    return _clean_whitespace(updated)


def _normalize_list_input(value: list[str] | str | None) -> list[str]:
    """Normalize bullets/tags input to a list of strings."""
    if value is None:
        return []
    if isinstance(value, str):
        return [line.strip(" -•*\t") for line in value.splitlines() if line.strip()]
    return [str(item) for item in value]


def audit_listing_copy(
    title: str,
    bullets: list[str],
    tags: list[str],
    marketplace: str = "general",
) -> dict[str, Any]:
    """Audit AI-generated e-commerce listing copy for stuffing, filler, and risky claims.

    Args:
        title: Product listing title.
        bullets: Product feature bullet points.
        tags: Listing tags or backend search terms.
        marketplace: Target marketplace ('general', 'amazon', 'etsy', 'shopify',
            'tiktok_shop', 'walmart', 'ebay'). Defaults to 'general'.

    Returns:
        Structured audit report containing compliance score, red-flag claims,
        stuffing/filler issues, exact violation locations, risk explanations,
        compliant replacement suggestions, and a rewritten copy draft.
    """
    raw_mp = (marketplace or "general").strip().lower()
    normalized_mp = MARKETPLACE_ALIASES.get(raw_mp, "general")
    mp_warnings: list[str] = []
    if raw_mp and raw_mp not in MARKETPLACE_ALIASES:
        mp_warnings.append(
            f"Unrecognized marketplace '{marketplace}'; defaulted to 'general' profile. "
            f"Supported: {', '.join(MARKETPLACE_PROFILES.keys())}."
        )
    profile = MARKETPLACE_PROFILES[normalized_mp]

    clean_title = (title or "").strip()
    raw_bullets = _normalize_list_input(bullets)
    clean_bullets = [b.strip() for b in raw_bullets]
    raw_tags = _normalize_list_input(tags)
    clean_tags = [t.strip() for t in raw_tags]

    # Full-listing context for certification/substantiation checks
    full_listing_text = "\n".join([clean_title, *clean_bullets, " ".join(clean_tags)])
    eco_certs = _detect_eco_certifications(full_listing_text)
    has_fda_ref = bool(FDA_SUBSTANTIATION_RE.search(full_listing_text))
    has_epa_ref = bool(EPA_SUBSTANTIATION_RE.search(full_listing_text))
    strict_promo = bool(profile["strict_promo_in_copy"])

    red_flags: list[dict[str, Any]] = []
    stuffing_and_filler: list[dict[str, Any]] = []
    marketplace_issues: list[dict[str, Any]] = []
    substantiated_claims: list[dict[str, Any]] = []
    recommendations: list[str] = []

    # Track per-field findings for rewrite synthesis
    field_findings: dict[str, list[dict[str, Any]]] = {"title": []}

    # ------------------------------------------------------------------
    # 1. Scan RED_FLAG_RULES + FILLER_RULES across title, bullets, tags
    # ------------------------------------------------------------------
    all_fields: list[tuple[str, str, int | None, str]] = [
        ("title", "title", None, clean_title),
    ]
    for idx, b in enumerate(clean_bullets):
        all_fields.append((f"bullets[{idx}]", "bullets", idx, b))
    for idx, t in enumerate(clean_tags):
        all_fields.append((f"tags[{idx}]", "tags", idx, t))

    for loc, field, idx, text in all_fields:
        if not text:
            continue
        rf = _scan_rules_on_field(
            text=text,
            location=loc,
            field=field,
            index=idx,
            rules=RED_FLAG_RULES,
            eco_certs=eco_certs,
            has_fda_ref=has_fda_ref,
            has_epa_ref=has_epa_ref,
            strict_promo=strict_promo,
            substantiated_claims=substantiated_claims,
        )
        fl = _scan_rules_on_field(
            text=text,
            location=loc,
            field=field,
            index=idx,
            rules=FILLER_RULES,
            eco_certs=eco_certs,
            has_fda_ref=has_fda_ref,
            has_epa_ref=has_epa_ref,
            strict_promo=strict_promo,
            substantiated_claims=substantiated_claims,
        )
        # Drop any filler hit that overlaps a red-flag hit on the same span
        rf_spans = [tuple(item["char_span"]) for item in rf]
        fl_filtered = [
            item
            for item in fl
            if not any(
                not (item["char_span"][1] <= s or item["char_span"][0] >= e)
                for s, e in rf_spans
            )
        ]
        red_flags.extend(rf)
        stuffing_and_filler.extend(fl_filtered)
        field_findings[loc] = rf + fl_filtered

    # ------------------------------------------------------------------
    # 2. Keyword Stuffing, Repetition & Formatting Audit
    # ------------------------------------------------------------------
    # 2a. Consecutive duplicate words (e.g., "soft soft") across title & bullets
    for loc, field, idx, text in all_fields:
        if not text:
            continue
        for m in re.finditer(r"\b([a-z0-9]{2,})\s+\1\b", text, flags=re.IGNORECASE):
            finding = {
                "flag_color": "AMBER",
                "severity": "MEDIUM",
                "category": "keyword_stuffing",
                "location": loc,
                "field": field,
                "index": idx,
                "char_span": [m.start(), m.end()],
                "matched_text": m.group(0),
                "context_snippet": _build_context_snippet(text, m.start(), m.end()),
                "risk_explanation": "Consecutive duplicate word reads like accidental AI copy-paste or spam.",
                "suggested_replacement": m.group(1),
                "rewritten_text": _apply_replacement_preserving_case(text, m.start(), m.end(), m.group(1)),
                "_auto_replace": m.group(1),
            }
            stuffing_and_filler.append(finding)
            field_findings.setdefault(loc, []).append(finding)

    # 2b. Title front-window & title-wide keyword stuffing (generalized from etsy-guard-mcp)
    title_len = len(clean_title)
    front_window = int(profile["front_window"])
    title_max = int(profile["title_max_length"])
    title_min = int(profile["title_min_length"])

    if not clean_title:
        marketplace_issues.append({
            "flag_color": "RED",
            "severity": "HIGH",
            "category": "title_missing",
            "location": "title",
            "field": "title",
            "index": None,
            "char_span": None,
            "matched_text": "",
            "context_snippet": "",
            "risk_explanation": "Title is empty; listings require a descriptive, keyword-focused title.",
            "suggested_replacement": (
                f"Write a {title_min}-{title_max} character title leading with primary product type, "
                "material, and key spec."
            ),
            "rewritten_text": None,
        })
    else:
        if title_len > title_max:
            marketplace_issues.append({
                "flag_color": "AMBER",
                "severity": "HIGH",
                "category": "title_length",
                "location": "title",
                "field": "title",
                "index": None,
                "char_span": [title_max, title_len],
                "matched_text": clean_title[title_max:],
                "context_snippet": _build_context_snippet(clean_title, title_max, title_len),
                "risk_explanation": (
                    f"Title is {title_len} chars, exceeding {profile['label']}'s {title_max}-char limit "
                    "and risking truncation or suppression."
                ),
                "suggested_replacement": (
                    f"Trim {title_len - title_max} characters by removing filler words or repeated terms."
                ),
                "rewritten_text": clean_title[:title_max].rstrip(" ,|-"),
            })
        elif title_len < title_min:
            marketplace_issues.append({
                "flag_color": "BLUE",
                "severity": "LOW",
                "category": "title_length",
                "location": "title",
                "field": "title",
                "index": None,
                "char_span": [0, title_len],
                "matched_text": clean_title,
                "context_snippet": clean_title,
                "risk_explanation": (
                    f"Title is short ({title_len} chars). Expanding with concrete specs (size, material, "
                    "use case) improves search discoverability."
                ),
                "suggested_replacement": f"Expand title to {title_min}-{min(title_max, 120)} characters with specific product attributes.",
                "rewritten_text": None,
            })

        # Front-window word repetition
        first_chunk = clean_title[:front_window]
        front_words = [w for w in _tokenize_words(first_chunk) if w not in STOP_WORDS and len(w) > 2]
        repeated_front = [w for w, c in Counter(front_words).items() if c > 1]
        if repeated_front:
            first_term = repeated_front[0]
            m = re.search(rf"\b{re.escape(first_term)}\b", first_chunk, flags=re.IGNORECASE)
            span = [m.start(), m.end()] if m else [0, len(first_chunk)]
            stuffing_and_filler.append({
                "flag_color": "AMBER",
                "severity": "MEDIUM",
                "category": "keyword_stuffing",
                "location": "title",
                "field": "title",
                "index": None,
                "char_span": span,
                "matched_text": ", ".join(repeated_front),
                "context_snippet": first_chunk,
                "risk_explanation": (
                    f"Repeated keyword(s) in the first {front_window} characters of the title "
                    f"({', '.join(repeated_front)}). Search previews truncate early and penalize repetition."
                ),
                "suggested_replacement": (
                    f"Keep each keyword once in the first {front_window} chars and replace repeats with "
                    "distinct buyer attributes (material, size, or occasion)."
                ),
                "rewritten_text": None,
            })

        # Title-wide keyword stuffing (>= 3 occurrences of any content word)
        title_words = [w for w in _tokenize_words(clean_title) if w not in STOP_WORDS and len(w) > 2]
        stuffed_title_words = [
            (w, c)
            for w, c in Counter(title_words).items()
            if c >= 3
        ]
        for word, count in stuffed_title_words:
            m = re.search(rf"\b{re.escape(word)}\b", clean_title, flags=re.IGNORECASE)
            span = [m.start(), m.end()] if m else None
            stuffing_and_filler.append({
                "flag_color": "AMBER",
                "severity": "HIGH",
                "category": "keyword_stuffing",
                "location": "title",
                "field": "title",
                "index": None,
                "char_span": span,
                "matched_text": word,
                "context_snippet": _build_context_snippet(clean_title, span[0], span[1]) if span else clean_title,
                "risk_explanation": (
                    f"Keyword '{word}' appears {count} times in the title. Repeating the same term 3+ times "
                    "looks like keyword stuffing and hurts click-through rate."
                ),
                "suggested_replacement": (
                    f"Use '{word}' once in the title and swap extra repeats for distinct synonyms or specs."
                ),
                "rewritten_text": None,
            })

        # ALL CAPS shouting check
        alpha_chars = [c for c in clean_title if c.isalpha()]
        if len(alpha_chars) >= 8 and sum(1 for c in alpha_chars if c.isupper()) / len(alpha_chars) > 0.7:
            stuffing_and_filler.append({
                "flag_color": "AMBER",
                "severity": "MEDIUM",
                "category": "formatting",
                "location": "title",
                "field": "title",
                "index": None,
                "char_span": [0, title_len],
                "matched_text": clean_title,
                "context_snippet": clean_title[:80],
                "risk_explanation": "Title is mostly ALL CAPS, violating marketplace style guides and lowering readability.",
                "suggested_replacement": clean_title.title(),
                "rewritten_text": clean_title.title(),
            })

        # Excessive punctuation / emoji spam in title
        punct_match = re.search(r"([!?*]{2,}|[🔥✅💯⭐✨🎉🚀]{2,})", clean_title)
        if punct_match:
            stuffing_and_filler.append({
                "flag_color": "AMBER",
                "severity": "MEDIUM",
                "category": "formatting",
                "location": "title",
                "field": "title",
                "index": None,
                "char_span": [punct_match.start(), punct_match.end()],
                "matched_text": punct_match.group(0),
                "context_snippet": _build_context_snippet(clean_title, punct_match.start(), punct_match.end()),
                "risk_explanation": "Repeated punctuation or emoji spam in titles violates marketplace style policies.",
                "suggested_replacement": "Remove promotional symbols and emojis from the title.",
                "rewritten_text": _apply_replacement_preserving_case(
                    clean_title, punct_match.start(), punct_match.end(), ""
                ),
                "_auto_replace": "",
            })
            field_findings["title"].append(stuffing_and_filler[-1])

    # 2c. Bullets audit: length, count, per-bullet repetition, near-duplicate bullets
    max_bullets = int(profile["max_bullets"])
    bullet_max_len = int(profile["bullet_max_length"])
    non_empty_bullets = [(i, b) for i, b in enumerate(clean_bullets) if b]

    if len(non_empty_bullets) > max_bullets:
        marketplace_issues.append({
            "flag_color": "AMBER",
            "severity": "MEDIUM",
            "category": "bullet_count",
            "location": "bullets",
            "field": "bullets",
            "index": None,
            "char_span": None,
            "matched_text": f"{len(non_empty_bullets)} bullets",
            "context_snippet": f"{len(non_empty_bullets)} bullets provided (max {max_bullets})",
            "risk_explanation": (
                f"{len(non_empty_bullets)} bullets provided, exceeding {profile['label']}'s recommended "
                f"limit of {max_bullets}."
            ),
            "suggested_replacement": f"Consolidate into {max_bullets} focused bullets (1 key benefit + spec per bullet).",
            "rewritten_text": None,
        })

    bullet_token_sets: list[tuple[int, set[str]]] = []
    for idx, b in non_empty_bullets:
        if len(b) > bullet_max_len:
            marketplace_issues.append({
                "flag_color": "BLUE",
                "severity": "LOW",
                "category": "bullet_length",
                "location": f"bullets[{idx}]",
                "field": "bullets",
                "index": idx,
                "char_span": [bullet_max_len, len(b)],
                "matched_text": b[bullet_max_len:bullet_max_len + 40],
                "context_snippet": _build_context_snippet(b, bullet_max_len, min(len(b), bullet_max_len + 25)),
                "risk_explanation": (
                    f"Bullet #{idx + 1} is {len(b)} chars (recommended <= {bullet_max_len} chars for mobile scannability)."
                ),
                "suggested_replacement": f"Trim bullet #{idx + 1} to under {bullet_max_len} characters focusing on one core feature.",
                "rewritten_text": None,
            })

        b_words = [w for w in _tokenize_words(b) if w not in STOP_WORDS and len(w) > 2]
        for word, count in Counter(b_words).items():
            if count >= 4:
                m = re.search(rf"\b{re.escape(word)}\b", b, flags=re.IGNORECASE)
                span = [m.start(), m.end()] if m else None
                stuffing_and_filler.append({
                    "flag_color": "AMBER",
                    "severity": "MEDIUM",
                    "category": "keyword_stuffing",
                    "location": f"bullets[{idx}]",
                    "field": "bullets",
                    "index": idx,
                    "char_span": span,
                    "matched_text": word,
                    "context_snippet": _build_context_snippet(b, span[0], span[1]) if span else b[:60],
                    "risk_explanation": (
                        f"Keyword '{word}' is repeated {count} times inside bullets[{idx}], reading like AI keyword stuffing."
                    ),
                    "suggested_replacement": f"Mention '{word}' 1-2 times in bullets[{idx}] and use natural pronouns or specifics.",
                    "rewritten_text": None,
                })

        token_set = set(b_words)
        if len(token_set) >= 4:
            for prev_idx, prev_set in bullet_token_sets:
                union = len(token_set | prev_set)
                overlap = len(token_set & prev_set) / union if union else 0.0
                if overlap >= 0.75:
                    stuffing_and_filler.append({
                        "flag_color": "AMBER",
                        "severity": "MEDIUM",
                        "category": "duplicate_bullet",
                        "location": f"bullets[{idx}]",
                        "field": "bullets",
                        "index": idx,
                        "char_span": [0, len(b)],
                        "matched_text": b,
                        "context_snippet": b[:80],
                        "risk_explanation": (
                            f"bullets[{idx}] heavily duplicates bullets[{prev_idx}] ({int(overlap * 100)}% word overlap), "
                            "a common AI generation artifact."
                        ),
                        "suggested_replacement": (
                            f"Replace bullets[{idx}] with a distinct product angle (dimensions, care instructions, or compatibility)."
                        ),
                        "rewritten_text": None,
                    })
                    break
            bullet_token_sets.append((idx, token_set))

    # 2d. Cross-listing keyword density stuffing (title + bullets)
    body_text = " ".join([clean_title, *[b for _, b in non_empty_bullets]])
    all_body_words = _tokenize_words(body_text)
    content_words = [w for w in all_body_words if w not in STOP_WORDS and len(w) > 2]
    if len(all_body_words) >= 20:
        total_words = len(all_body_words)
        for word, count in Counter(content_words).items():
            density = count / total_words
            if count >= 5 and density >= 0.08:
                stuffing_and_filler.append({
                    "flag_color": "AMBER",
                    "severity": "MEDIUM",
                    "category": "keyword_stuffing",
                    "location": "listing",
                    "field": "listing",
                    "index": None,
                    "char_span": None,
                    "matched_text": word,
                    "context_snippet": f"'{word}' appears {count} times across {total_words} words ({density * 100:.1f}%)",
                    "risk_explanation": (
                        f"Excessive keyword density: '{word}' accounts for {density * 100:.1f}% of listing copy "
                        f"({count} occurrences). Over-optimization triggers spam filters and reduces readability."
                    ),
                    "suggested_replacement": (
                        f"Reduce '{word}' to 2-3 natural uses and replace extra mentions with related buyer terms."
                    ),
                    "rewritten_text": None,
                })

    # 2e. Tags audit (empty, duplicate, near-duplicate plural, overlong, count, single-word waste)
    empty_tag_indices = [i for i, t in enumerate(clean_tags) if not t]
    valid_tags = [(i, t) for i, t in enumerate(clean_tags) if t]
    tag_count = len(valid_tags)
    max_tags = int(profile["max_tags"])
    min_tags = int(profile["recommended_min_tags"])
    max_tag_len = int(profile["max_tag_length"])

    if empty_tag_indices:
        stuffing_and_filler.append({
            "flag_color": "AMBER",
            "severity": "LOW",
            "category": "tag_redundancy",
            "location": "tags",
            "field": "tags",
            "index": empty_tag_indices[0],
            "char_span": None,
            "matched_text": f"{len(empty_tag_indices)} empty tag(s)",
            "context_snippet": f"Empty slots at indices {empty_tag_indices}",
            "risk_explanation": f"Found {len(empty_tag_indices)} empty tag slot(s).",
            "suggested_replacement": "Remove empty entries or fill them with distinct multi-word search phrases.",
            "rewritten_text": None,
        })

    if tag_count > max_tags:
        marketplace_issues.append({
            "flag_color": "AMBER",
            "severity": "HIGH",
            "category": "tag_count",
            "location": "tags",
            "field": "tags",
            "index": None,
            "char_span": None,
            "matched_text": f"{tag_count} tags",
            "context_snippet": f"{tag_count}/{max_tags} tags",
            "risk_explanation": f"{tag_count} tags provided, exceeding {profile['label']}'s limit of {max_tags}.",
            "suggested_replacement": f"Remove {tag_count - max_tags} weakest or redundant tags.",
            "rewritten_text": None,
        })
    elif tag_count < min_tags and normalized_mp == "etsy":
        marketplace_issues.append({
            "flag_color": "BLUE",
            "severity": "MEDIUM",
            "category": "tag_count",
            "location": "tags",
            "field": "tags",
            "index": None,
            "char_span": None,
            "matched_text": f"{tag_count}/{min_tags} tags",
            "context_snippet": f"Only {tag_count}/{min_tags} tags used",
            "risk_explanation": f"Only {tag_count}/{min_tags} Etsy tag slots used; unused slots waste free search indexing.",
            "suggested_replacement": f"Add {min_tags - tag_count} multi-word buyer search phrases.",
            "rewritten_text": None,
        })

    overlong_tags: list[str] = []
    for idx, t in valid_tags:
        if len(t) > max_tag_len:
            overlong_tags.append(t)
            marketplace_issues.append({
                "flag_color": "AMBER",
                "severity": "HIGH" if normalized_mp == "etsy" else "MEDIUM",
                "category": "tag_length",
                "location": f"tags[{idx}]",
                "field": "tags",
                "index": idx,
                "char_span": [max_tag_len, len(t)],
                "matched_text": t,
                "context_snippet": t,
                "risk_explanation": (
                    f"Tag '{t}' is {len(t)} chars, exceeding {profile['label']}'s {max_tag_len}-char tag limit."
                ),
                "suggested_replacement": f"Shorten '{t}' to <= {max_tag_len} characters (e.g., '{t[:max_tag_len].strip()}').",
                "rewritten_text": t[:max_tag_len].strip(),
            })

    seen_exact: dict[str, int] = {}
    seen_stem: dict[str, tuple[int, str]] = {}
    duplicate_tags: list[str] = []
    near_duplicate_tags: list[str] = []

    for idx, t in valid_tags:
        low = t.lower()
        if low in seen_exact:
            duplicate_tags.append(t)
            stuffing_and_filler.append({
                "flag_color": "AMBER",
                "severity": "MEDIUM",
                "category": "tag_redundancy",
                "location": f"tags[{idx}]",
                "field": "tags",
                "index": idx,
                "char_span": [0, len(t)],
                "matched_text": t,
                "context_snippet": f"tags[{idx}]='{t}' duplicates tags[{seen_exact[low]}]",
                "risk_explanation": f"Exact duplicate tag '{t}' wastes a search slot.",
                "suggested_replacement": "Remove duplicate and replace with a distinct occasion, material, or recipient keyword.",
                "rewritten_text": "",
            })
            continue
        seen_exact[low] = idx

        stem_key = " ".join(_normalize_stem(w) for w in _tokenize_words(low))
        if stem_key and stem_key in seen_stem:
            prev_idx, prev_tag = seen_stem[stem_key]
            near_duplicate_tags.append(t)
            stuffing_and_filler.append({
                "flag_color": "AMBER",
                "severity": "LOW",
                "category": "tag_redundancy",
                "location": f"tags[{idx}]",
                "field": "tags",
                "index": idx,
                "char_span": [0, len(t)],
                "matched_text": t,
                "context_snippet": f"tags[{idx}]='{t}' overlaps singular/plural with tags[{prev_idx}]='{prev_tag}'",
                "risk_explanation": (
                    f"Tag '{t}' is a singular/plural variant of '{prev_tag}'. Search engines stem plurals automatically."
                ),
                "suggested_replacement": f"Replace '{t}' with a distinct synonym or use-case phrase.",
                "rewritten_text": "",
            })
        elif stem_key:
            seen_stem[stem_key] = (idx, t)

    single_word_tags = [t for _, t in valid_tags if " " not in t]
    if valid_tags and len(single_word_tags) > max(3, len(valid_tags) // 2):
        stuffing_and_filler.append({
            "flag_color": "AMBER",
            "severity": "LOW",
            "category": "tag_redundancy",
            "location": "tags",
            "field": "tags",
            "index": None,
            "char_span": None,
            "matched_text": ", ".join(single_word_tags),
            "context_snippet": f"{len(single_word_tags)}/{len(valid_tags)} single-word tags",
            "risk_explanation": (
                f"{len(single_word_tags)}/{len(valid_tags)} tags are broad single words with high competition."
            ),
            "suggested_replacement": "Combine single words into 2-3 word buyer intent phrases (e.g., 'linen travel pouch').",
            "rewritten_text": None,
        })

    # ------------------------------------------------------------------
    # 3. Assign IDs, Compute Score, Build Unified Violations & Rewrites
    # ------------------------------------------------------------------
    red_flags.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["location"]))
    stuffing_and_filler.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["location"]))
    marketplace_issues.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["location"]))

    for i, item in enumerate(red_flags, start=1):
        item["id"] = f"RF-{i:02d}"
    for i, item in enumerate(stuffing_and_filler, start=1):
        item["id"] = f"SF-{i:02d}"
    for i, item in enumerate(marketplace_issues, start=1):
        item["id"] = f"MP-{i:02d}"

    # Build rewritten copy before stripping internal _auto_replace helper keys
    rewritten_title = _apply_all_field_rewrites(clean_title, field_findings.get("title", []))
    if rewritten_title and len([c for c in rewritten_title if c.isalpha()]) >= 8:
        alpha = [c for c in rewritten_title if c.isalpha()]
        if sum(1 for c in alpha if c.isupper()) / len(alpha) > 0.7:
            rewritten_title = rewritten_title.title()
    if len(rewritten_title) > title_max:
        rewritten_title = rewritten_title[:title_max].rstrip(" ,|-")

    rewritten_bullets: list[str] = []
    for idx, b in enumerate(clean_bullets):
        if not b:
            continue
        rewritten_bullets.append(_apply_all_field_rewrites(b, field_findings.get(f"bullets[{idx}]", [])))

    rewritten_tags: list[str] = []
    seen_rewritten_stems: set[str] = set()
    for idx, t in enumerate(clean_tags):
        if not t:
            continue
        cleaned_t = _apply_all_field_rewrites(t, field_findings.get(f"tags[{idx}]", []))
        if not cleaned_t:
            continue
        if len(cleaned_t) > max_tag_len:
            cleaned_t = cleaned_t[:max_tag_len].strip()
        stem = " ".join(_normalize_stem(w) for w in _tokenize_words(cleaned_t))
        if stem and stem in seen_rewritten_stems:
            continue
        if stem:
            seen_rewritten_stems.add(stem)
        rewritten_tags.append(cleaned_t)
    rewritten_tags = rewritten_tags[:max_tags]

    # Strip internal keys
    def _public(item: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in item.items() if not k.startswith("_")}

    red_flags = [_public(x) for x in red_flags]
    stuffing_and_filler = [_public(x) for x in stuffing_and_filler]
    marketplace_issues = [_public(x) for x in marketplace_issues]

    violations = sorted(
        [*red_flags, *stuffing_and_filler, *marketplace_issues],
        key=lambda v: (SEVERITY_ORDER[v["severity"]], 0 if v["flag_color"] == "RED" else 1, v["location"]),
    )

    # Compliance score calculation
    penalty = 0
    for v in violations:
        penalty += SEVERITY_PENALTY.get(v["severity"], 5)
    compliance_score = max(0, min(100, 100 - penalty))

    if compliance_score >= 85 and not red_flags:
        grade = "A"
    elif compliance_score >= 70 and not any(r["severity"] == "CRITICAL" for r in red_flags):
        grade = "B"
    elif compliance_score >= 50:
        grade = "C"
    else:
        grade = "D"

    if any(r["severity"] == "CRITICAL" for r in red_flags):
        risk_level = "CRITICAL"
    elif red_flags or any(v["severity"] == "HIGH" for v in violations):
        risk_level = "HIGH"
    elif violations:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    # Build deduplicated actionable recommendations
    seen_recs: set[str] = set()
    for v in violations:
        rec = f"[{v['location']}] Replace/fix '{v['matched_text']}': {v['suggested_replacement']}"
        if rec not in seen_recs:
            seen_recs.add(rec)
            recommendations.append(rec)

    logger.debug(
        "Copy audit complete: marketplace=%s score=%d red_flags=%d stuffing_filler=%d",
        normalized_mp,
        compliance_score,
        len(red_flags),
        len(stuffing_and_filler),
    )

    return {
        "marketplace": normalized_mp,
        "marketplace_label": profile["label"],
        "compliance_score": compliance_score,
        "grade": grade,
        "risk_level": risk_level,
        "summary": {
            "total_violations": len(violations),
            "red_flag_claims": len(red_flags),
            "stuffing_and_filler_issues": len(stuffing_and_filler),
            "marketplace_rule_issues": len(marketplace_issues),
        },
        "red_flags": red_flags,
        "stuffing_and_filler": stuffing_and_filler,
        "marketplace_checks": {
            "title_length": title_len,
            "title_max_length": title_max,
            "front_window_chars": clean_title[:front_window],
            "bullet_count": len(non_empty_bullets),
            "max_bullets": max_bullets,
            "tag_count": tag_count,
            "max_tags": max_tags,
            "max_tag_length": max_tag_len,
            "overlong_tags": overlong_tags,
            "duplicate_tags": duplicate_tags,
            "near_duplicate_tags": near_duplicate_tags,
            "single_word_tag_count": len(single_word_tags),
            "issues": marketplace_issues,
        },
        "substantiated_claims": substantiated_claims,
        "violations": violations,
        "rewritten_copy": {
            "title": rewritten_title,
            "bullets": rewritten_bullets,
            "tags": rewritten_tags,
        },
        "recommendations": recommendations,
        "warnings": mp_warnings,
        "disclaimer": DISCLAIMER,
    }

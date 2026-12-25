"""Unit tests for Listing Audit MCP copy auditing engine and server.json compliance."""

from __future__ import annotations

import json
from pathlib import Path

from modules.copy_audit import DISCLAIMER, audit_listing_copy
from server import resource_audit_rules

ROOT_DIR = Path(__file__).resolve().parent.parent


class TestCopyAuditEngine:
    def test_clean_compliant_listing_scores_grade_a(self) -> None:
        res = audit_listing_copy(
            title="Hand-Thrown Ceramic Pour-Over Coffee Dripper, Matte White Stoneware, 12 oz",
            bullets=[
                "Crafted from stoneware clay fired at 2,200 F for heat retention during slow brewing.",
                "Fits standard #2 paper cone filters and sits securely on mugs up to 4 inches wide.",
                "Dishwasher and microwave safe glaze resists coffee staining through daily use.",
            ],
            tags=[
                "ceramic coffee dripper",
                "pour over coffee maker",
                "stoneware coffee brewer",
                "minimalist kitchen gift",
                "handmade coffee gear",
            ],
            marketplace="general",
        )
        assert res["compliance_score"] >= 90
        assert res["grade"] == "A"
        assert res["risk_level"] == "LOW"
        assert res["red_flags"] == []
        assert res["stuffing_and_filler"] == []
        assert res["disclaimer"] == DISCLAIMER

    def test_red_flags_exaggerated_medical_fda_and_uncertified_eco(self) -> None:
        res = audit_listing_copy(
            title="FDA Approved Lavender Roll-On Oil That Cures Anxiety 100% Guaranteed Eco-Friendly",
            bullets=[
                "Cures insomnia overnight with zero risk.",
                "100% biodegradable and chemical-free formula.",
            ],
            tags=["lavender oil", "anxiety cure", "eco-friendly oil", "fda approved"],
            marketplace="general",
        )
        assert res["risk_level"] == "CRITICAL"
        assert res["grade"] == "D"
        assert res["summary"]["red_flag_claims"] >= 7

        matched_lower = [f["matched_text"].lower() for f in res["red_flags"]]
        assert any("fda approved" in m for m in matched_lower)
        assert any("100% guaranteed" in m for m in matched_lower)
        assert any("eco-friendly" in m for m in matched_lower)
        assert any("cures anxiety" in m for m in matched_lower)
        assert any("anxiety cure" in m for m in matched_lower)
        assert any("biodegradable" in m for m in matched_lower)

        # Every red flag must include location, risk explanation, and compliant rewrite guidance
        for flag in res["red_flags"]:
            assert flag["flag_color"] == "RED"
            assert flag["location"] in {"title", "bullets[0]", "bullets[1]", "tags[0]", "tags[1]", "tags[2]", "tags[3]"}
            assert flag["char_span"] is not None
            assert len(flag["char_span"]) == 2
            assert flag["risk_explanation"]
            assert flag["suggested_replacement"]

        # Rewritten copy should strip/replace the critical violations cleanly
        rewritten_title = res["rewritten_copy"]["title"].lower()
        assert "fda approved" not in rewritten_title
        assert "100% guaranteed" not in rewritten_title
        assert "% guaranteed" not in rewritten_title
        assert "eco-friendly" not in rewritten_title
        assert "cures" not in res["rewritten_copy"]["bullets"][0].lower()

    def test_eco_friendly_with_valid_certification_not_falsely_flagged(self) -> None:
        res = audit_listing_copy(
            title="FSC-Certified Birch Wood Cutting Board, Eco-Friendly Kitchen Prep Tray",
            bullets=[
                "Made from FSC-certified birch wood finished with food-grade mineral oil.",
                "Reusable 14x10 inch surface with juice groove for slicing bread and vegetables.",
            ],
            tags=[
                "wood cutting board",
                "birch chopping board",
                "kitchen prep tray",
                "fsc wood gift",
                "charcuterie serving board",
            ],
            marketplace="shopify",
        )
        eco_red_flags = [f for f in res["red_flags"] if f["category"] == "uncertified_eco_claim"]
        assert eco_red_flags == []
        assert len(res["substantiated_claims"]) >= 1
        assert "FSC" in res["substantiated_claims"][0]["certifications_found"]
        assert res["grade"] == "A"

    def test_detects_ai_filler_cliches_and_keyword_stuffing(self) -> None:
        res = audit_listing_copy(
            title="Elevate Your Coffee Mug Mug Coffee Mug Gift Mug High Quality!!!",
            bullets=[
                "This game-changer seamlessly blends style and functionality for every coffee mug coffee mug lover.",
                "Meticulously crafted coffee mug for daily coffee mug mornings with coffee mug comfort and coffee mug warmth.",
                "Meticulously crafted coffee mug for daily coffee mug mornings with coffee mug comfort and coffee mug joy.",
            ],
            tags=[
                "coffee mug",
                "coffee mug",
                "coffee mugs",
                "mug",
                "gift",
                "cup",
                "ceramic",
            ],
            marketplace="general",
        )
        categories = {item["category"] for item in res["stuffing_and_filler"]}
        assert "ai_filler" in categories
        assert "vague_filler" in categories
        assert "keyword_stuffing" in categories
        assert "tag_redundancy" in categories
        assert "duplicate_bullet" in categories
        assert "formatting" in categories

        # Rewritten tags should deduplicate exact and plural variants
        rewritten_tags_lower = [t.lower() for t in res["rewritten_copy"]["tags"]]
        assert rewritten_tags_lower.count("coffee mug") == 1
        assert "coffee mugs" not in rewritten_tags_lower

    def test_amazon_and_etsy_marketplace_specific_rules(self) -> None:
        amazon_res = audit_listing_copy(
            title="Stainless Steel Travel Tumbler 20 oz - Best Seller Free Shipping",
            bullets=["Double-wall insulated tumbler keeps drinks cold for 12 hours."],
            tags=["travel tumbler", "insulated cup", "commuter mug", "coffee thermos", "steel cup"],
            marketplace="amazon",
        )
        assert any(f["category"] == "marketplace_promo_prohibited" for f in amazon_res["red_flags"])

        etsy_res = audit_listing_copy(
            title="Linen Tote Bag for Everyday Grocery Shopping and Farmers Market Trips",
            bullets=["Reinforced cotton straps hold up to 25 lbs."],
            tags=["linen tote bag", "this etsy tag is far longer than twenty characters"],
            marketplace="etsy",
        )
        mp_cats = {i["category"] for i in etsy_res["marketplace_checks"]["issues"]}
        assert "tag_length" in mp_cats
        assert "tag_count" in mp_cats

    def test_unknown_marketplace_defaults_to_general_with_warning(self) -> None:
        res = audit_listing_copy(
            title="Solid Walnut Coaster Set of 4 with Cork Backing for Coffee Tables",
            bullets=["Hand-sanded walnut coasters protect wood surfaces from condensation."],
            tags=["walnut coasters", "wood drink coasters", "cork coaster set", "housewarming gift", "coffee table decor"],
            marketplace="mars_bazaar",
        )
        assert res["marketplace"] == "general"
        assert len(res["warnings"]) == 1
        assert "defaulted to 'general'" in res["warnings"][0]


def test_audit_rules_resource_returns_valid_json() -> None:
    parsed = json.loads(resource_audit_rules())
    assert "general" in parsed["supported_marketplaces"]
    assert "amazon" in parsed["supported_marketplaces"]
    assert "etsy" in parsed["supported_marketplaces"]
    assert "FSC" in parsed["recognized_eco_certifications"]


def test_server_json_compliance() -> None:
    server_json_path = ROOT_DIR / "server.json"
    assert server_json_path.exists()
    data = json.loads(server_json_path.read_text(encoding="utf-8"))
    assert data["name"] == "io.github.sgiscorpio-dot/listing-audit-mcp"
    assert isinstance(data["description"], str) and 0 < len(data["description"]) <= 100
    assert data["remotes"][0]["type"] == "streamable-http"
    assert data["remotes"][0]["url"].endswith("/mcp")

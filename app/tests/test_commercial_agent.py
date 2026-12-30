from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import commercial_agent


def test_catalog_exposes_purchasable_enterprise_plan():
    catalog = commercial_agent.get_catalog()
    plans = {plan["id"]: plan for plan in catalog["plans"]}

    assert catalog["product"]["name"] == "K8s AI SRE Enterprise Agent"
    assert "enterprise" in plans
    assert plans["enterprise"]["purchasable"] is True
    assert any(capability["route"] == "#correlation" for capability in catalog["capabilities"])


def test_enterprise_quote_applies_term_discount_and_auto_addons():
    quote = commercial_agent.estimate_quote(
        {
            "company_name": "Acme Bank",
            "buyer_email": "platform@acme.example",
            "plan_id": "enterprise",
            "clusters": 30,
            "seats": 200,
            "term_months": 12,
            "support_level": "dedicated",
            "deployment_model": "ha_enterprise",
            "compliance_frameworks": ["SOC 2", "PCI-DSS"],
        }
    )

    assert quote["quote_id"].startswith("KAI-")
    assert quote["status"] == "purchase_request_ready"
    assert quote["sizing"]["extra_clusters"] == 5
    assert quote["totals"]["discount_pct"] == 12
    assert quote["totals"]["estimated_total_usd"] > quote["totals"]["monthly_before_discount_usd"]
    addon_labels = {item["label"] for item in quote["line_items"]}
    assert "High availability pack" in addon_labels
    assert "Compliance evidence pack" in addon_labels


def test_air_gapped_oem_onboarding_includes_offline_phase():
    quote = commercial_agent.estimate_quote(
        {
            "plan_id": "oem",
            "clusters": 150,
            "deployment_model": "air-gapped",
            "addons": {"marketplace": True},
        }
    )
    plan = commercial_agent.onboarding_plan({"quote": quote})

    assert quote["plan"]["id"] == "oem_msp"
    assert any(item["label"] == "Air-gapped install kit" for item in quote["line_items"])
    assert any(phase["id"] == "offline_bundle" for phase in plan["phases"])
    assert plan["status"] == "ready_for_pilot"


if __name__ == "__main__":
    tests = [
        test_catalog_exposes_purchasable_enterprise_plan,
        test_enterprise_quote_applies_term_discount_and_auto_addons,
        test_air_gapped_oem_onboarding_includes_offline_phase,
    ]
    for test in tests:
        test()
        print(f"PASS {test.__name__}")

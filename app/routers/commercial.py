"""Commercial enterprise agent endpoints."""

from fastapi import APIRouter
from pydantic import BaseModel

import commercial_agent


router = APIRouter(tags=["commercial"])


class CommercialQuoteRequest(BaseModel):
    plan_id: str = "enterprise"
    company_name: str = ""
    buyer_email: str = ""
    clusters: int = 25
    seats: int = 50
    support_level: str = "premium"
    term_months: int = 12
    deployment_model: str = "hub_spoke"
    addons: dict | None = None
    compliance_frameworks: list[str] | None = None
    notes: str | None = None


class CommercialOnboardingRequest(CommercialQuoteRequest):
    quote: dict | None = None


def _model_payload(model):
    if hasattr(model, "model_dump"):
        return model.model_dump(exclude_none=True)
    return model.dict(exclude_none=True)


@router.get("/api/commercial/catalog")
def commercial_catalog():
    return commercial_agent.get_catalog()


@router.get("/api/commercial/readiness")
def commercial_readiness():
    return commercial_agent.readiness_summary()


@router.post("/api/commercial/quote")
def commercial_quote(req: CommercialQuoteRequest):
    return commercial_agent.estimate_quote(_model_payload(req))


@router.post("/api/commercial/onboarding")
def commercial_onboarding(req: CommercialOnboardingRequest):
    return commercial_agent.onboarding_plan(_model_payload(req))

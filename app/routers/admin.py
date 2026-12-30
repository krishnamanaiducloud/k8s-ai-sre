"""Admin/readiness metadata endpoints."""

from fastapi import APIRouter, Request

import feature_flags
import feature_maturity


router = APIRouter(tags=["admin"])


@router.get("/api/features")
def features_visibility():
    return feature_flags.visibility_payload()


@router.get("/api/features/catalog")
def features_catalog():
    return feature_maturity.catalog()


@router.get("/api/features/maturity")
def features_maturity(request: Request):
    return feature_maturity.evaluate(request.app)

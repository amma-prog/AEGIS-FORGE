"""Module I: Adversarial Evidence Testing API."""
from fastapi import APIRouter

from app.schemas import AdversarialRunRequest
from app.services.adversarial_suite import ADVERSARIAL_CASES, run_adversarial_suite

router = APIRouter(prefix="/api/adversarial", tags=["Adversarial Testing"])


@router.get("/cases")
def list_adversarial_cases():
    return {"cases": ADVERSARIAL_CASES}


@router.post("/run")
def execute_adversarial_tests(payload: AdversarialRunRequest):
    return run_adversarial_suite(test_ids=payload.test_ids)

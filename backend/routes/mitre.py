"""MITRE ATT&CK lookup routes backed by retained aegis/intelligence/attack_mapping.py."""

from typing import Any, Dict, List, Optional
from fastapi import APIRouter
from pydantic import BaseModel

from aegis.intelligence.attack_mapping import MITRE_ATTACK_CATALOG, map_attack_to_mitre

router = APIRouter(prefix="/mitre", tags=["MITRE ATT&CK Mapping"])


class MitreMapRequest(BaseModel):
    attack_type: Optional[str] = None
    verdict: Optional[str] = None
    features: Optional[Dict[str, Any]] = None


@router.get("/catalog", summary="MITRE ATT&CK Catalog")
async def get_catalog() -> Dict[str, Any]:
    return {"count": len(MITRE_ATTACK_CATALOG), "techniques": MITRE_ATTACK_CATALOG}


@router.post("/map", summary="Map Attack Type to MITRE ATT&CK")
async def map_attack(payload: MitreMapRequest) -> List[Dict[str, Any]]:
    mappings = map_attack_to_mitre(
        attack_type=payload.attack_type,
        verdict=payload.verdict,
        features=payload.features,
    )
    return [m.model_dump() for m in mappings]

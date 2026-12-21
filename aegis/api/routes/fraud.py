"""FastAPI routes for Fraud Ring Detection, Graph Visualization, and Entity Analytics."""

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Query, status

from aegis.config.logging import get_logger
from aegis.fraud.schemas import (
    FraudAnalyzeRequest,
    FraudBackendStatus,
    FraudDetectionResult,
    FraudRing,
    GraphVisualizationData,
)
from aegis.fraud.service import FraudService

logger = get_logger("api.routes.fraud")
router = APIRouter(prefix="/fraud", tags=["Fraud & Graph Intelligence"])

_FRAUD_SERVICE = FraudService.get_instance()


@router.get("/status", response_model=FraudBackendStatus, summary="Fraud Engine Status")
async def get_fraud_status() -> FraudBackendStatus:
    """Retrieve operational status, active detector backend (GraphSAGE vs Baseline), and graph dimensions."""
    return _FRAUD_SERVICE.get_status()


@router.post("/analyze", response_model=FraudDetectionResult, summary="Analyze Transactions for Fraud")
async def analyze_fraud_transactions(request: FraudAnalyzeRequest) -> FraudDetectionResult:
    """Ingest transaction batch, update entity graph, score account nodes, and discover fraud rings."""
    try:
        result, _ = _FRAUD_SERVICE.analyze_transactions(
            transactions=request.transactions,
            trigger_soar=request.trigger_soar,
        )
        return result
    except Exception as e:
        logger.error(f"Fraud analysis failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Fraud analysis failed: {e}",
        )


@router.get("/rings", response_model=List[FraudRing], summary="List Discovered Fraud Rings")
async def list_fraud_rings() -> List[FraudRing]:
    """Retrieve all currently discovered coordinated fraud rings."""
    return _FRAUD_SERVICE.rings


@router.get("/graph", response_model=GraphVisualizationData, summary="Get Graph Topology for Visualization")
async def get_graph_visualization() -> GraphVisualizationData:
    """Retrieve frontend-friendly graph nodes and edges payload for visualizers."""
    return _FRAUD_SERVICE.get_visualization_data()


@router.get("/accounts/{account_id}", summary="Get Account Graph Profile")
async def get_account_profile(account_id: str) -> Dict[str, Any]:
    """Retrieve graph profile, connected infrastructure, and risk scores for a specific account."""
    profile = _FRAUD_SERVICE.get_account_profile(account_id)
    if profile is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Account '{account_id}' not found in fraud graph.",
        )
    return profile


@router.post("/reset", summary="Reset Fraud Graph and Syndicates")
async def reset_fraud_service() -> Dict[str, Any]:
    """Purge all active entity graph nodes, edges, transaction history, and discovered rings."""
    _FRAUD_SERVICE.reset()
    return {"status": "reset", "message": "Fraud service entity graph and rings purged successfully."}


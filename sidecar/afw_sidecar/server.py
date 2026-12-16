"""FastAPI HTTP server for afw-sidecar (ARCHITECTURE section 12)."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from afw_sidecar.model import Scorer

MAX_TEXTS_PER_REQUEST = 1024


class ScoreRequest(BaseModel):
    """Request body for POST /score."""

    model_config = ConfigDict(extra="forbid")

    texts: list[str] = Field(..., max_length=MAX_TEXTS_PER_REQUEST)


class ScoreResponse(BaseModel):
    """Response body for POST /score."""

    scores: list[float]
    model: str


class HealthResponse(BaseModel):
    """Response body for GET /health."""

    status: str
    model: str


def create_app(scorer: Scorer) -> FastAPI:
    """Create the FastAPI application backed by scorer."""
    app = FastAPI(
        title="afw-sidecar",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        return HealthResponse(status="ok", model=scorer.model_id)

    @app.post("/score", response_model=ScoreResponse)
    def score(req: ScoreRequest) -> ScoreResponse:
        scores = scorer.score(req.texts)
        if len(scores) != len(req.texts):
            raise HTTPException(
                status_code=500,
                detail="scorer returned wrong number of scores",
            )
        return ScoreResponse(scores=scores, model=scorer.model_id)

    return app

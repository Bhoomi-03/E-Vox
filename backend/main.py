import hashlib
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional, List

import socketio
from fastapi import FastAPI, Depends, HTTPException, Request, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy import (
    create_engine,
    Column,
    Integer,
    String,
    Boolean,
    DateTime,
    Text,
    func,
)
from sqlalchemy.orm import declarative_base, sessionmaker, Session
import logging


logger = logging.getLogger(__name__)

DATABASE_URL = "sqlite:///./voting.db"

engine = create_engine(
    DATABASE_URL, connect_args={"check_same_thread": False}
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class Voter(Base):
    __tablename__ = "voters"
    id = Column(Integer, primary_key=True, index=True)
    token = Column(String(64), unique=True, index=True, nullable=False)
    has_voted = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class LedgerBlock(Base):
    __tablename__ = "ledger"
    id = Column(Integer, primary_key=True, index=True)
    token = Column(String(64), nullable=False)
    candidate_id = Column(Integer, nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    block_hash = Column(String(64), nullable=False)
    prev_block_hash = Column(String(64), nullable=True)
    source = Column(String(128), nullable=True)  # e.g. IP address


class SystemState(Base):
    __tablename__ = "system_state"
    id = Column(Integer, primary_key=True, index=True)
    system_paused = Column(Boolean, default=False, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class Candidate(Base):
    __tablename__ = "candidates"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=False)
    party = Column(String(100), nullable=False)
    photo_url = Column(Text, nullable=True)
    symbol_url = Column(Text, nullable=True)


def init_db():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        # Ensure there is a single system state row
        if not db.query(SystemState).first():
            db.add(SystemState(system_paused=False))
        # Seed some sample candidates if table empty
        if db.query(Candidate).count() == 0:
            seed_candidates = [
                Candidate(
                    id=1,
                    name="Asha Verma",
                    party="Harmony Party",
                    photo_url="/static/candidates/asha.png",
                    symbol_url="/static/symbols/harmony.png",
                ),
                Candidate(
                    id=2,
                    name="Ravi Kumar",
                    party="Progress Front",
                    photo_url="/static/candidates/ravi.png",
                    symbol_url="/static/symbols/progress.png",
                ),
                Candidate(
                    id=3,
                    name="Leena Iyer",
                    party="Green Future",
                    photo_url="/static/candidates/leena.png",
                    symbol_url="/static/symbols/green.png",
                ),
                Candidate(
                    id=4,
                    name="Imran Shaikh",
                    party="Unity Alliance",
                    photo_url="/static/candidates/imran.png",
                    symbol_url="/static/symbols/unity.png",
                ),
            ]
            db.add_all(seed_candidates)
        db.commit()
    finally:
        db.close()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def generate_voting_token(aadhaar_number: str) -> str:
    """
    Generate a SHA-256 hash token from the Aadhaar number.
    The original Aadhaar must NOT be stored anywhere.
    """
    return hashlib.sha256(aadhaar_number.encode("utf-8")).hexdigest()


class AadhaarRequest(BaseModel):
    aadhaar_number: str


class VerifyResponse(BaseModel):
    ok: bool
    message: str


class VoteRequest(BaseModel):
    token: str
    candidate_id: int


class VoteResponse(BaseModel):
    ok: bool
    message: str
    block_id: Optional[int] = None
    receipt_hash: Optional[str] = None


class CandidateOut(BaseModel):
    id: int
    name: str
    party: str
    photo_url: Optional[str] = None
    symbol_url: Optional[str] = None

    class Config:
        orm_mode = True


class ResultsOut(BaseModel):
    candidate_id: int
    votes: int


class SystemStateOut(BaseModel):
    system_paused: bool


BASE_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = BASE_DIR.parent / "frontend"


# Socket.IO server (ASGI)
sio = socketio.AsyncServer(
    async_mode="asgi",
    cors_allowed_origins="*",
)

app = FastAPI(title="Secure Accessible Voting System")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Serve frontend assets directly from FastAPI so everything is under one URL
if FRONTEND_DIR.exists():
    app.mount(
        "/frontend",
        StaticFiles(directory=str(FRONTEND_DIR), html=True),
        name="frontend",
    )


@app.get("/", response_class=HTMLResponse)
def root():
    """Single entry point for the whole site."""
    index_path = FRONTEND_DIR / "index.html"
    return FileResponse(index_path)


socket_app = socketio.ASGIApp(sio, app)

@app.on_event("startup")
def startup_event():
    init_db()


def get_client_ip(request: Request) -> str:
    # Best-effort source detection
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def compute_block_hash(
    token: str,
    candidate_id: int,
    timestamp: datetime,
    prev_block_hash: Optional[str],
) -> str:
    payload = f"{token}|{candidate_id}|{timestamp.isoformat()}|{prev_block_hash or ''}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def ensure_system_state(db: Session) -> SystemState:
    state = db.query(SystemState).first()
    if not state:
        state = SystemState(system_paused=False)
        db.add(state)
        db.commit()
        db.refresh(state)
    return state


async def agentic_ai_guard(source: str, db_session_maker=sessionmaker(bind=engine)):
    """
    Background task: check how many votes from this source in last 60s.
    If >5, set system_paused = True and notify via Socket.IO.
    """
    db = db_session_maker()
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=60)
        recent_count = (
            db.query(LedgerBlock)
            .filter(
                LedgerBlock.source == source,
                LedgerBlock.timestamp >= cutoff,
            )
            .count()
        )

        if recent_count > 5:
            state = ensure_system_state(db)
            if not state.system_paused:
                state.system_paused = True
                state.updated_at = datetime.utcnow()
                db.add(state)
                db.commit()
                await sio.emit(
                    "system_paused",
                    {"system_paused": True, "reason": "High voting velocity detected"},
                )
    finally:
        db.close()


@app.post("/admin/verify", response_model=VerifyResponse)
def verify_aadhaar(payload: AadhaarRequest, db: Session = Depends(get_db)):
    """
    Validation desk:
    - Hash Aadhaar -> token
    - Create voter row if not exists
    - Reject if has_voted is already True
    """
    token = generate_voting_token(payload.aadhaar_number)

    voter = db.query(Voter).filter(Voter.token == token).first()
    if voter and voter.has_voted:
        return VerifyResponse(ok=False, message="This voter has already cast a vote.")

    if not voter:
        voter = Voter(token=token, has_voted=False)
        db.add(voter)
        db.commit()

    # At this point the token is registered and can be used at kiosk.
    return VerifyResponse(ok=True, message="Voter verified. Voting kiosk unlocked.")


@app.get("/candidates", response_model=List[CandidateOut])
def list_candidates(db: Session = Depends(get_db)):
    return db.query(Candidate).order_by(Candidate.id).all()


@app.get("/system-state", response_model=SystemStateOut)
def get_system_state(db: Session = Depends(get_db)):
    state = ensure_system_state(db)
    return SystemStateOut(system_paused=state.system_paused)


@app.post("/admin/resume", response_model=SystemStateOut)
async def resume_system(db: Session = Depends(get_db)):
    """
    Simple admin control to resume voting after investigation.
    """
    state = ensure_system_state(db)
    state.system_paused = False
    state.updated_at = datetime.utcnow()
    db.add(state)
    db.commit()

    # Notify listeners that the system has resumed
    await sio.emit(
        "system_resumed",
        {"system_paused": False, "reason": "Admin resume invoked"},
    )

    return SystemStateOut(system_paused=False)


@app.post("/vote", response_model=VoteResponse)
async def cast_vote(
    payload: VoteRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """
    Accessible Voting Kiosk:
    - Ensure system is not paused
    - Ensure token exists and has not voted
    - Append block to ledger with blockchain-style hash and previous hash
    - Mark voter as has_voted
    - Trigger Agentic AI Guard in background
    - Broadcast via Socket.IO for dashboard updates
    """
    state = ensure_system_state(db)
    if state.system_paused:
        raise HTTPException(
            status_code=503,
            detail="System temporarily paused due to security safeguards.",
        )

    voter = db.query(Voter).filter(Voter.token == payload.token).first()
    if not voter:
        raise HTTPException(status_code=400, detail="Unrecognized voting token.")
    if voter.has_voted:
        raise HTTPException(status_code=400, detail="Token has already been used.")

    # Get previous block hash
    prev_block: Optional[LedgerBlock] = (
        db.query(LedgerBlock)
        .order_by(LedgerBlock.id.desc())
        .first()
    )
    prev_hash = prev_block.block_hash if prev_block else None

    now = datetime.now(timezone.utc)
    block_hash = compute_block_hash(
        token=payload.token,
        candidate_id=payload.candidate_id,
        timestamp=now,
        prev_block_hash=prev_hash,
    )

    source = get_client_ip(request)
    block = LedgerBlock(
        token=payload.token,
        candidate_id=payload.candidate_id,
        timestamp=now,
        block_hash=block_hash,
        prev_block_hash=prev_hash,
        source=source,
    )
    db.add(block)

    voter.has_voted = True
    db.add(voter)
    db.commit()
    db.refresh(block)

    # Background Agentic AI Guard
    background_tasks.add_task(agentic_ai_guard, source)

    # Compute a privacy-preserving receipt hash the client can store
    receipt_payload = f"{block.token}|{block.block_hash}"
    receipt_hash = hashlib.sha256(receipt_payload.encode("utf-8")).hexdigest()

    # Emit Socket.IO event for live dashboard
    await sio.emit(
        "vote_cast",
        {
            "block_id": block.id,
            "candidate_id": block.candidate_id,
            "timestamp": block.timestamp.isoformat(),
            "block_hash": block.block_hash,
        },
    )

    return VoteResponse(
        ok=True,
        message="Vote recorded securely.",
        block_id=block.id,
        receipt_hash=receipt_hash,
    )


@app.get("/results", response_model=List[ResultsOut])
def get_results(db: Session = Depends(get_db)):
    """
    Aggregated vote counts per candidate for initial dashboard state.
    """
    rows = (
        db.query(LedgerBlock.candidate_id, func.count(LedgerBlock.id))
        .group_by(LedgerBlock.candidate_id)
        .all()
    )
    return [
        ResultsOut(candidate_id=row[0], votes=row[1])
        for row in rows
    ]


@app.get("/ledger-log")
def ledger_log(limit: int = 50, db: Session = Depends(get_db)):
    """
    Recent ledger blocks for the security log.
    """
    blocks = (
        db.query(LedgerBlock)
        .order_by(LedgerBlock.id.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": b.id,
            "candidate_id": b.candidate_id,
            "timestamp": b.timestamp.isoformat(),
            "block_hash": b.block_hash,
        }
        for b in blocks
    ]


@app.get("/verify-ledger")
def verify_ledger(db: Session = Depends(get_db)):
    """
    Verify integrity of the entire ledger by recomputing hashes and linkage.
    """
    blocks: List[LedgerBlock] = (
        db.query(LedgerBlock).order_by(LedgerBlock.id.asc()).all()
    )

    if not blocks:
        return {
            "valid": True,
            "checked_blocks": 0,
            "genesis_hash": None,
            "latest_hash": None,
        }

    previous_hash: Optional[str] = None
    genesis_hash: Optional[str] = None

    for block in blocks:
        # Recompute expected hash from stored fields
        expected_hash = compute_block_hash(
            token=block.token,
            candidate_id=block.candidate_id,
            timestamp=block.timestamp.replace(tzinfo=timezone.utc)
            if block.timestamp.tzinfo is None
            else block.timestamp,
            prev_block_hash=previous_hash,
        )

        if genesis_hash is None:
            genesis_hash = expected_hash

        if expected_hash != block.block_hash:
            return {
                "valid": False,
                "error_at_block": block.id,
                "reason": "Hash mismatch",
            }

        # Verify the prev_block_hash linkage, except for the first block
        if block.id != blocks[0].id and block.prev_block_hash != previous_hash:
            return {
                "valid": False,
                "error_at_block": block.id,
                "reason": "Prev hash mismatch",
            }

        previous_hash = block.block_hash

    return {
        "valid": True,
        "checked_blocks": len(blocks),
        "genesis_hash": genesis_hash,
        "latest_hash": previous_hash,
    }


@app.get("/verify-receipt/{receipt_hash}")
def verify_receipt(receipt_hash: str, db: Session = Depends(get_db)):
    """
    Verify that a privacy-preserving receipt hash corresponds to a real ledger block.
    No candidate information is leaked.
    """
    blocks: List[LedgerBlock] = db.query(LedgerBlock).all()
    for block in blocks:
        payload = f"{block.token}|{block.block_hash}"
        expected = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        if expected == receipt_hash:
            return {
                "exists": True,
                "block_id": block.id,
                "timestamp": block.timestamp.isoformat(),
            }

    return {"exists": False}


@app.post("/admin/simulate-attack")
async def simulate_attack(db: Session = Depends(get_db)):
    """
    Threat simulation mode:
    - Inserts a burst of synthetic ledger entries from a single source.
    - Invokes the existing Agentic AI Guard to trigger system_paused.
    """
    simulation_source = "simulation"

    # Build a rapid sequence of synthetic blocks
    prev_block: Optional[LedgerBlock] = (
        db.query(LedgerBlock)
        .order_by(LedgerBlock.id.desc())
        .first()
    )
    prev_hash = prev_block.block_hash if prev_block else None

    now = datetime.now(timezone.utc)
    for i in range(10):
        # Use synthetic token / candidate that cannot collide with real ones semantically
        token = "SIMULATED_ATTACK_TOKEN"
        candidate_id = -1
        ts = now + timedelta(milliseconds=i)
        block_hash = compute_block_hash(
            token=token,
            candidate_id=candidate_id,
            timestamp=ts,
            prev_block_hash=prev_hash,
        )
        block = LedgerBlock(
            token=token,
            candidate_id=candidate_id,
            timestamp=ts,
            block_hash=block_hash,
            prev_block_hash=prev_hash,
            source=simulation_source,
        )
        db.add(block)
        db.flush()
        prev_hash = block_hash

    db.commit()

    # Run the same guard logic used for real votes
    await agentic_ai_guard(simulation_source)

    logger.warning("Simulated attack triggered – guardrail activated")

    return {"ok": True, "message": "Simulated attack executed."}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:socket_app", host="0.0.0.0", port=8000, reload=True)



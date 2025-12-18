## Secure Accessible Voting System (3-Interface Model)

This project is a small end-to-end prototype of a **secure, Aadhaar-tokenized voting system** with:

- **FastAPI + SQLite backend** (with a blockchain-style ledger and Agentic AI guardrail)
- **Three React / JS frontends**:
  - `frontend/admin.html` – Validation Desk
  - `frontend/vote.html` – Accessible Voting Kiosk
  - `frontend/dashboard.html` – Public Live Dashboard

### 1. Install & Run Backend

From the project root:

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate  # on Windows PowerShell
pip install -r requirements.txt

# run FastAPI + Socket.IO
uvicorn main:socket_app --reload --host 0.0.0.0 --port 8000
```

This creates `voting.db` (SQLite) with:

- `voters` – stores **only** SHA-256 tokens and `has_voted`
- `ledger` – vote blocks with previous-hash links
- `system_state` – `system_paused` flag controlled by the guardrail
- `candidates` – seeded demo candidates

### 2. Open the Three Interfaces

You can either open the HTML files directly in the browser or serve them via a simple static server:

```bash
cd ..
python -m http.server 9000
```

Then open:

- **Validation Desk**: `http://localhost:9000/frontend/admin.html`
- **Accessible Kiosk**: `http://localhost:9000/frontend/vote.html`
- **Public Dashboard**: `http://localhost:9000/frontend/dashboard.html`

The frontend talks to the backend at `http://localhost:8000` (configured inside the HTML/JS).

### 3. End-to-End Flow

- **Step 1 – Validation Desk (`/admin`)**
  - Officer enters an Aadhaar number and clicks **Verify & Unlock**.
  - Backend:
    - hashes Aadhaar with SHA-256 → `token`
    - creates / reuses a row in `voters(token, has_voted)`
    - returns success **only if `has_voted` is still `False`**.
  - No Aadhaar is stored in the database, only the token.

- **Step 2 – Accessible Voting Kiosk (`/vote`)**
  - Kiosk UI:
    - Officer/assistant enters the **same Aadhaar**, locally hashes it (Web Crypto API) to a token, and unlocks the kiosk.
    - Shows **4 large, high-contrast cards** (one per candidate).
    - Voter performs a **2-second long-press** on a card to cast a vote (mouse or touch).
  - Backend `/vote`:
    - Verifies:
      - `system_paused == False`
      - `token` exists in `voters`
      - `has_voted == False`
    - Creates a new `ledger` block with:
      - `(token, candidate_id, timestamp, prev_block_hash, block_hash)`
    - Sets `has_voted = True`.
    - Triggers background **Agentic AI Guard**:
      - Counts votes from the same `source` (IP) in last 60s.
      - If **> 5 votes / 60s**, sets `system_paused = True` and emits a Socket.IO `system_paused` event.
  - Kiosk UI:
    - Shows a **Digital Receipt (VVPAT-style)** overlay for 10 seconds with the chosen candidate & party.
    - Clears itself for the next voter after 10s.

- **Step 3 – Public Live Dashboard (`/dashboard`)**
  - Loads initial:
    - `/candidates` for labels
    - `/results` for counts
    - `/ledger-log` for recent blocks
  - Renders a **Chart.js bar chart** of vote counts.
  - Shows a scrolling **Security Log** with entries such as:
    - `Secure Vote Verified: Block #892`
  - Connects to backend via **Socket.IO**:
    - On `vote_cast`:
      - increments the candidate’s bar height
      - appends a new security log entry
    - On `system_paused`:
      - updates the header badge to indicate **Guardrail: Paused**
      - appends a log entry about the guardrail activation

### 4. Notes

- This is a **demo / educational** architecture, not production-grade election software.
- For a real deployment, you would harden:
  - authentication & authorization for admin endpoints
  - TLS, secure deployment, and key management
  - device hardening for kiosk terminals
  - stronger rate-limiting & anomaly detection beyond simple velocity checks.



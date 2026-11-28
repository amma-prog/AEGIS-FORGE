# AEGIS-FORGE — AI-Powered Digital Forensics Platform

AEGIS-FORGE is an end-to-end digital forensic investigation workbench combining read-only evidence preservation, automated Windows artifact extraction, UTC-normalized timeline reconstruction, confirmed-vs-inferred knowledge graphs, contradiction-aware competing hypothesis reasoning, a controlled allowlisted AI agent, adversarial evidence testing, scientific evaluation benchmarks, and PDF/JSON/CSV reporting.

## Architecture
- **Frontend:** React 18 + TypeScript + Vite (`frontend/`)
- **Backend:** Python + FastAPI + SQLAlchemy (`backend/`)
- **Database:** SQLite by default (`backend/aegis_forge.db`), PostgreSQL-compatible via `AEGIS_DATABASE_URL`
- **Forensic Integrity:** Streaming SHA-256 verification, read-only vault permissions, isolated working copies, and immutable chain-of-custody + audit logs
- **Optional External Tools:** Auto-detects The Sleuth Kit CLI (`mmls`, `fls`, `icat`, `fsstat`, `tsk_recover`) when installed; explicitly reports missing binaries and unsupported formats rather than fabricating results

## Prerequisites
- Python 3.11+ (tested on Python 3.14.0)
- Node.js 18+ and npm

## Installation & Execution

### 1. Backend Setup & Tests
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\pytest.exe -v
```

### 2. Start Backend API (Port 8000)
```powershell
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --reload --host 127.0.0.1 --port 8000
```
API docs are available at `http://127.0.0.1:8000/docs`. On first startup, AEGIS-FORGE automatically seeds two clearly labeled **DEMONSTRATION DATA (SYNTHETIC)** cases (`INV-DEMO-001` and `INV-DEMO-002`).

### 3. Frontend Setup & Launch (Port 5173)
In a second terminal:
```powershell
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` in your browser. Vite proxies `/api/*` requests directly to `http://127.0.0.1:8000`.

### 4. Production Frontend Build Check
```powershell
cd frontend
npm run build
```

## Optional LLM & Sleuth Kit Configuration
Copy `.env.example` to `backend/.env` and configure:
- `AEGIS_LLM_PROVIDER`: `local_deterministic` (default, zero external keys required), `ollama`, or `openai_compatible`
- `AEGIS_LLM_API_KEY`: Server-side only; never exposed to frontend code
- `AEGIS_TSK_BIN_DIR`: Optional path to Sleuth Kit `bin/` directory

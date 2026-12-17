<<<<<<< HEAD
# AgentShield

**AgentShield** is an action-level security layer for AI agents. It interprets natural-language user requests (using Google Gemini API or deterministic Demo Mode), converts them into structured tool proposals, validates user intent and permissions in an independent Python security engine, enforces human-in-the-loop approval for sensitive operations, and logs every action in SQLite.

---

## Project Structure

```text
AgentShield/
├── app.py                  # Streamlit cybersecurity dashboard
├── config.py               # Environment & .env configuration
├── requirements.txt        # Python dependencies
├── .env.example            # Gemini API key template
├── README.md               # Documentation & setup guide
├── core/
│   ├── agent.py            # Gemini planner + Pydantic output validator + Demo Mode
│   ├── security_engine.py  # Independent fail-closed security engine (ALLOW/ASK/BLOCK)
│   ├── policy_engine.py    # Configurable SQLite-backed tool policy engine
│   └── approval.py         # SHA-256 payload-bound human approval manager
├── tools/
│   └── safe_tools.py       # Simulated read_file, search_data, send_email, delete_file
├── database/
│   ├── db.py               # SQLite schema initialization & persistence
│   └── models.py           # Pydantic v2 validation models
└── tests/
    ├── test_security.py    # Security & authorization test suite
    └── test_tools.py       # Tool execution & approval integrity tests
```

---

## Setup Instructions (Windows PowerShell / Linux / macOS)

### 1. Create a Virtual Environment & Install Dependencies

```powershell
cd AgentShield
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 2. Add Your Google Gemini API Key (Optional — Demo Mode Works Without It)

Copy `.env.example` to `.env` and set your private key:

```powershell
Copy-Item .env.example .env
```

Edit `.env`:

```env
GEMINI_API_KEY=your_actual_gemini_api_key
GEMINI_MODEL=gemini-4-hydrogen
```

> **Security Note:** Never put your API key in frontend code or commit `.env`. When `GEMINI_API_KEY` is not set, AgentShield automatically runs in **Demo Mode**.

### 3. Run Automated Tests

```powershell
python -m pytest -v
```

### 4. Launch the Streamlit Dashboard

```powershell
python -m streamlit run app.py
```

The SQLite database (`agentshield.db`) initializes automatically on startup with default policies and virtual sandbox files.
=======
# agent-shield
A security layer for AI agents that makes sure they only perform actions requested by the user. It checks permissions, prevents unauthorized actions, and protects against prompt injection attacks.
>>>>>>> 4b1c678b7f4bcd5f5dd9d93f4a5641c575298174

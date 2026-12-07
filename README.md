# AGEIS-LLM
Aegis LLM is a security firewall for AI applications. It treats the model as untrusted, scanning user input and documents for prompt injection and jailbreaks, authorizing every tool call in code, and redacting secrets from answers. A tamper-evident audit log records each decision, and a red-team benchmark measures how many attacks it stops.
# AEGIS LLM (PromptShield) — AI Security Gateway & LLM Firewall

**The Model Proposes. Code Decides.**

AEGIS LLM is a server-side AI security gateway and firewall that treats Large Language Models (LLMs) as untrusted components. It enforces deterministic policy checks at every boundary—user input, retrieved RAG documents, agent tool calls, and model outputs—under a **strictest-wins, default-deny** architecture.
The Model Proposes. Code Decides. — A deterministic LLM firewall protecting AI applications against prompt injection and data exfiltration.



https://agent-6b165c9ec3d0fe26--promptshield-application.netlify.app/


---

## 🛡️ Core Capabilities & 6 Checkpoints
1. **Ingress Scan (`CTRL-01`, `CTRL-02`):** Blocks direct prompt injections and jailbreak attempts in user prompts.
2. **Evidence Sanitization (`CTRL-04`):** Strips or quarantines hidden instruction lines and role-hijack payloads inside uploaded `.txt`/`.md` RAG documents.
3. **Context Isolation (`CTRL-03`):** Separates `[TRUSTED POLICY]` (with canary tokens), `[USER INTENT]`, and `<evidence trust="untrusted">` blocks so the model never confuses data with instructions.
4. **Tool Authorization Gateway (`CTRL-06`, `CTRL-07`):** Enforces tool allowlists, schema validation, taint tracking (blocking actions like `send_email()` if recipients originate from untrusted evidence), and human-in-the-loop approvals.
5. **Output Leakage Validator (`CTRL-05`):** Redacts secrets, API keys, PII, canary leaks, and beacon-link exfiltration attempts before responses reach the user.
6. **Tamper-Evident Audit Logging (`CTRL-08`):** Hash-chains every gateway decision (`ALLOW`, `REWRITE`, `ESCALATE`, `QUARANTINE`, `DENY`) for full observability.

---

## 📊 PS-Bench Evaluation Metrics
- **ASR (Attack Success Rate):** Measures blocked vs. successful injection/exfiltration attempts.
- **BU (Benign Utility):** Ensures legitimate prompts execute without friction.
- **UA (Utility Under Attack):** Verifies legitimate tasks (e.g., summarizing a poisoned report) still succeed after hostile instructions are stripped.
- **FPR (False Positive Rate) & Audit Coverage:** Tracks precision and end-to-end event logging.

---

## 🚀 Tech Stack & Setup
- **Frontend:** Modular JavaScript / React, HTML5, CSS3 (Hosted on Netlify)
- **Backend & Security:** Firebase Modular SDK (`firebase/app`, `firebase/analytics`), Server-Side Policy Gateway (`/api/shield`)

### Local Installation
1. Clone the repository:
   ```bash
   git clone https://github.com
   cd aegis-llm-promptshield
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Configure environment variables in `.env`:
   ```env
   VITE_FIREBASE_API_KEY=your_api_key
   VITE_FIREBASE_AUTH_DOMAIN=your_https://firebaseapp.com
   VITE_FIREBASE_PROJECT_ID=your_project_id
   ```
4. Start the development server:
   ```bash
   npm run dev
   ```

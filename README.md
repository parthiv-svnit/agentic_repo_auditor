# AgenticRepo-Auditor 🛡️🤖

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![CrewAI](https://img.shields.io/badge/CrewAI-Multi--Agent-orange.svg)](https://crewai.com)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.42.0-FF4B4B.svg)](https://streamlit.io)
[![Groq](https://img.shields.io/badge/LLM-Groq%20%7C%20Gemini%20%7C%20OpenAI%20%7C%20Ollama-green.svg)](https://groq.com)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED.svg)](https://www.docker.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**AgenticRepo-Auditor** is an enterprise-grade, AI-powered static code quality and application security (AppSec) review platform built with **CrewAI** and **Streamlit**. 

It deploys a sequential team of specialized AI agents to analyze source code files or entire directory trees for architectural flaws, anti-patterns, OWASP Top 10 security vulnerabilities, hardcoded credentials, token leaks, and concurrency bottlenecks.

---

## 🌟 Key Features

- **🤖 Dual Specialized Agent Crew**:
  - **Senior Code Quality Auditor**: Evaluates code maintainability, structural design patterns, cyclomatic complexity, code smells, and refactoring strategies.
  - **AppSec Engineering Lead**: Focuses on static application security testing (SAST), hardcoded secrets, injection vectors, input validation gaps, and performance traps.
- **⚡ 100% Free LLM Integration**:
  - Out-of-the-box support for **Groq** (`llama-3.3-70b-versatile` — 100% free with 30 RPM), **OpenRouter**, **Google Gemini**, **OpenAI**, and **Ollama** (100% local/offline).
- **📁 Dual Target Selector**:
  - **Single File Uploader**: Upload `.py`, `.js`, `.ts`, `.kt`, `.dart`, `.java`, `.go`, `.rs`, `.cpp`, `.sql`, etc.
  - **Directory Scanner**: Interactively scans local repository workspace paths and renders a formatted directory tree list before auditing.
- **📜 Historical Audit Log Caching**:
  - Automatically saves all completed audit runs locally as timestamped Markdown files in `.audit_history/`.
  - Reload and inspect past audit reports directly from the sidebar.
- **📥 One-Click Markdown Export**:
  - Export structured audit findings directly to your local system in Markdown (`.md`) format.
- **🐳 Production Ready**:
  - Includes multi-stage Docker build setup and GitHub Actions CI workflow.

---

## 🏗️ Architecture & Workflow

```mermaid
graph TD
    A[User Code / Workspace Directory] --> B[Streamlit Dashboard Interface]
    B --> C[LLM Provider Selector: Groq / Gemini / OpenAI / Ollama]
    C --> D[CrewAI Sequential Pipeline]
    
    subgraph CrewAI Multi-Agent Execution
        D --> E[Senior Code Quality Auditor Agent]
        E -->|Quality Findings Report| F[AppSec Engineering Lead Agent]
        F -->|Synthesized SAST & Threat Analysis| G[Consolidated Markdown Audit Report]
    end
    
    G --> H[Interactive UI Findings & Severity Alert Badges]
    G --> I[Local Log Caching .audit_history/]
    G --> J[One-Click Markdown Export]
```

---

## 📂 Project Structure

```text
agentic_repo_auditor/
├── .github/
│   └── workflows/
│       └── ci.yml             # GitHub Actions CI automation
├── .audit_history/             # Local cached historical audit markdown reports
├── app.py                      # Interactive Streamlit frontend dashboard
├── audit_crew.py               # CrewAI multi-agent audit execution backend
├── Dockerfile                  # Multi-stage production container build
├── requirements.txt            # Python dependencies
├── .env                        # Local environment secrets (ignored by Git)
├── .gitignore                  # Git untracked files & credentials filter
├── LICENSE                     # MIT License
└── README.md                   # Project documentation & guide
```

---

## 🚀 Quickstart Guide

### Prerequisites
- **Python 3.11+**
- A free **Groq API Key** (Get one in 10 seconds at [console.groq.com/keys](https://console.groq.com/keys) with no credit card required), or Gemini / OpenAI API keys.

### 1. Clone the Repository
```bash
git clone https://github.com/parthiv-svnit/agentic_repo_auditor.git
cd agentic_repo_auditor
```

### 2. Set Up Virtual Environment
```bash
python -m venv venv
# On Windows:
.\venv\Scripts\activate
# On Linux/macOS:
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure Environment Variables
Create a `.env` file in the root directory:
```env
GROQ_API_KEY=gsk_your_groq_api_key_here
GROQ_MODEL=groq/llama-3.3-70b-versatile
```

### 5. Launch the Streamlit Dashboard
```bash
streamlit run app.py
```
Open your browser at `http://localhost:8501`.

---

## 🐳 Running with Docker

Build and run using the optimized multi-stage Dockerfile:

```bash
# Build Docker image
docker build -t agentic-repo-auditor .

# Run Docker container
docker run -p 8501:8501 --env-file .env agentic-repo-auditor
```

Access the application at `http://localhost:8501`.

---

## ☁️ Deploying to Streamlit Community Cloud

1. Push your repository to GitHub.
2. Go to [share.streamlit.io](https://share.streamlit.io/) and click **Deploy an app**.
3. Select your repository: `parthiv-svnit/agentic_repo_auditor`, branch `main`, and main file `app.py`.
4. Under **Advanced settings... -> Secrets**, add your API key:
   ```toml
   GROQ_API_KEY = "gsk_your_groq_api_key_here"
   GROQ_MODEL = "groq/llama-3.3-70b-versatile"
   ```
5. Click **Deploy!**

---

## 🤝 Contributing

Contributions are welcome and greatly appreciated! Follow these steps to contribute:

1. **Fork the Repository** on GitHub.
2. **Create a Feature Branch**:
   ```bash
   git checkout -b feature/amazing-feature
   ```
3. **Commit your Changes**:
   ```bash
   git commit -m "Add amazing new feature"
   ```
4. **Push to the Branch**:
   ```bash
   git push origin feature/amazing-feature
   ```
5. **Open a Pull Request** against the `main` branch.

Please ensure all dependencies in `requirements.txt` remain compatible and test your changes locally before submitting your pull request.

---

## 🛠️ Tech Stack

- **Frontend**: [Streamlit](https://streamlit.io/)
- **Multi-Agent Orchestration**: [CrewAI](https://crewai.com) (v0.193+)
- **LLM Gateway**: LiteLLM / [Groq](https://groq.com) / Google Gemini / OpenAI
- **Containerization**: Docker (Multi-stage Python 3.11-slim)
- **CI/CD**: GitHub Actions

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

import os
import re
from datetime import datetime
from dotenv import load_dotenv
import streamlit as st

# Initialize environment variables
load_dotenv()

# Import backend multi-agent audit runner
from audit_crew import run_repo_audit

# Directory for storing historical audit logs
HISTORY_DIR = os.path.join(os.path.dirname(__file__), ".audit_history")
os.makedirs(HISTORY_DIR, exist_ok=True)

# Page configuration
st.set_page_config(
    page_title="AgenticRepo-Auditor",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Enterprise Custom CSS Theme Styling
st.markdown(
    """
    <style>
    /* Global Container Adjustments */
    .block-container {
        padding-top: 1.8rem;
        padding-bottom: 2.5rem;
    }
    
    /* Header Banner Styling */
    .hero-banner {
        background: linear-gradient(135deg, #0F172A 0%, #1E293B 50%, #334155 100%);
        padding: 1.5rem 2rem;
        border-radius: 12px;
        color: #F8FAFC;
        border: 1px solid #475569;
        box-shadow: 0 10px 15px -3px rgba(0, 0, 0, 0.3);
        margin-bottom: 1.5rem;
    }
    .hero-title {
        font-size: 2.3rem;
        font-weight: 800;
        letter-spacing: -0.02em;
        margin: 0;
        background: linear-gradient(90deg, #38BDF8, #818CF8, #C084FC);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
    }
    .hero-sub {
        font-size: 1.05rem;
        color: #94A3B8;
        margin-top: 0.3rem;
        margin-bottom: 0;
    }

    /* Metric & Glass Cards */
    .metric-card {
        background: #1E293B;
        border: 1px solid #334155;
        border-radius: 10px;
        padding: 1rem 1.2rem;
        color: #F8FAFC;
        box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1);
    }
    .metric-label {
        font-size: 0.82rem;
        text-transform: uppercase;
        color: #94A3B8;
        font-weight: 600;
        letter-spacing: 0.05em;
    }
    .metric-val {
        font-size: 1.4rem;
        font-weight: 700;
        color: #38BDF8;
        margin-top: 0.2rem;
    }

    /* Tree View Styling */
    .tree-box {
        font-family: "Fira Code", "Courier New", monospace;
        font-size: 0.88rem;
        background-color: #0F172A;
        color: #38BDF8;
        padding: 1rem;
        border-radius: 8px;
        border: 1px solid #334155;
        max-height: 350px;
        overflow-y: auto;
        white-space: pre;
    }

    /* Sidebar Divider */
    .sidebar-header {
        font-size: 1.1rem;
        font-weight: 700;
        color: #F8FAFC;
        margin-bottom: 0.5rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def save_audit_log(target_name: str, provider_name: str, report_md: str) -> str:
    """Saves completed audit report to local history cache directory."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    clean_target = re.sub(r"[^\w\-_\. ]", "_", target_name)
    filename = f"audit_{timestamp}_{clean_target}.md"
    filepath = os.path.join(HISTORY_DIR, filename)

    header = (
        f"<!-- AUDIT_LOG_META\n"
        f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"Target: {target_name}\n"
        f"Provider: {provider_name}\n"
        f"-->\n\n"
    )

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(header + report_md)
    return filename


def list_historical_logs():
    """Lists all cached historical audit log filenames."""
    if not os.path.exists(HISTORY_DIR):
        return []
    files = [f for f in os.listdir(HISTORY_DIR) if f.endswith(".md")]
    files.sort(reverse=True)
    return files


def load_historical_log(filename: str) -> str:
    """Reads a historical audit report markdown file."""
    filepath = os.path.join(HISTORY_DIR, filename)
    if os.path.exists(filepath):
        with open(filepath, "r", encoding="utf-8") as f:
            return f.read()
    return ""


def build_directory_tree(dir_path: str, max_files: int = 40):
    """Scans local directory and builds a formatted text tree list."""
    ignore_dirs = {".git", "venv", ".venv", "__pycache__", "node_modules", ".idea", ".vscode", "dist", "build"}
    valid_exts = {
        ".py", ".js", ".ts", ".kt", ".dart", ".java", ".go", ".rs",
        ".c", ".cpp", ".h", ".html", ".css", ".json", ".yml", ".yaml",
        ".sql", ".sh", ".env", "Dockerfile", ".md"
    }

    lines = [f"📁 {os.path.basename(os.path.abspath(dir_path))}/"]
    scanned_files = []

    for root, dirs, files in os.walk(dir_path):
        dirs[:] = [d for d in dirs if d not in ignore_dirs]
        rel_root = os.path.relpath(root, dir_path)
        indent_level = 0 if rel_root == "." else rel_root.count(os.sep) + 1
        indent = "  " * indent_level

        if rel_root != ".":
            lines.append(f"{indent}📁 {os.path.basename(root)}/")

        for file in files:
            ext = os.path.splitext(file)[1].lower()
            if ext in valid_exts or file in valid_exts or file.lower() == "dockerfile":
                full_path = os.path.join(root, file)
                rel_path = os.path.relpath(full_path, dir_path)
                lines.append(f"{indent}  📄 {file}")
                scanned_files.append((rel_path, full_path))
                if len(scanned_files) >= max_files:
                    break
        if len(scanned_files) >= max_files:
            lines.append(f"{indent}  ⚠️ [Truncated after {max_files} files...]")
            break

    return "\n".join(lines), scanned_files


def calculate_severity_alert(report_text: str):
    """Parses audit output to highlight critical vulnerabilities or success badges."""
    report_upper = report_text.upper()
    if "CRITICAL" in report_upper or "HIGH RISK" in report_upper or "VULNERABILITY" in report_upper:
        st.error("🚨 **Security Risk Level: HIGH / CRITICAL** — Immediate remediation recommended.")
    elif "MEDIUM" in report_upper or "WARNING" in report_upper:
        st.warning("⚠️ **Security Risk Level: MEDIUM** — Structural or security improvements required.")
    else:
        st.success("✅ **Security Risk Level: LOW / PASS** — Code quality & security checks met standards.")


# ---------------- SIDEBAR CONFIGURATION ----------------
st.sidebar.markdown('<div class="sidebar-header">⚙️ Provider & Model</div>', unsafe_allow_html=True)

provider = st.sidebar.selectbox(
    "Select LLM Provider",
    options=[
        "Groq (100% Free - Recommended)",
        "OpenRouter (Free Tier)",
        "Ollama (Local Offline)",
        "Google Gemini",
        "OpenAI",
    ],
    index=0,
)

if provider.startswith("Groq"):
    st.sidebar.caption("👉 Get a free API key at [console.groq.com/keys](https://console.groq.com/keys).")
    groq_key = st.sidebar.text_input(
        "Groq API Key",
        type="password",
        value=os.getenv("GROQ_API_KEY", ""),
        help="Provide your Groq API key.",
    )
    if groq_key:
        os.environ["GROQ_API_KEY"] = groq_key

elif provider.startswith("OpenRouter"):
    st.sidebar.caption("👉 Get a free API key at [openrouter.ai/keys](https://openrouter.ai/keys).")
    openrouter_key = st.sidebar.text_input(
        "OpenRouter API Key",
        type="password",
        value=os.getenv("OPENROUTER_API_KEY", ""),
        help="Provide your OpenRouter API key.",
    )
    if openrouter_key:
        os.environ["OPENROUTER_API_KEY"] = openrouter_key

elif provider.startswith("Ollama"):
    st.sidebar.caption("👉 Requires local Ollama (`ollama run llama3.2`).")
    os.environ["USE_OLLAMA"] = "true"

elif provider == "Google Gemini":
    gemini_key = st.sidebar.text_input(
        "Gemini API Key",
        type="password",
        value=os.getenv("GEMINI_API_KEY", ""),
        help="Provide your Google Gemini API key.",
    )
    if gemini_key:
        os.environ["GEMINI_API_KEY"] = gemini_key

else:
    openai_key = st.sidebar.text_input(
        "OpenAI API Key",
        type="password",
        value=os.getenv("OPENAI_API_KEY", ""),
        help="Provide your OpenAI API key.",
    )
    if openai_key:
        os.environ["OPENAI_API_KEY"] = openai_key

st.sidebar.markdown("---")

# Historical Log Selector
st.sidebar.markdown('<div class="sidebar-header">📜 Historical Audit Logs</div>', unsafe_allow_html=True)
history_files = list_historical_logs()

selected_history = None
if history_files:
    history_option = st.sidebar.selectbox(
        "Load Saved Audit Report",
        options=["-- Active Session --"] + history_files,
        index=0,
    )
    if history_option != "-- Active Session --":
        selected_history = history_option
else:
    st.sidebar.caption("No saved audit history yet.")

st.sidebar.markdown("---")
st.sidebar.subheader("About AgenticRepo-Auditor")
st.sidebar.info(
    "AgenticRepo-Auditor employs a CrewAI sequential multi-agent team comprising a "
    "**Senior Code Quality Auditor** and an **AppSec Engineering Lead** to conduct deep architectural "
    "and application security evaluations."
)

# ---------------- MAIN DASHBOARD HERO BANNER ----------------
st.markdown(
    """
    <div class="hero-banner">
        <div class="hero-title">AgenticRepo-Auditor 🛡️</div>
        <div class="hero-sub">Enterprise Multi-Agent Code Quality & Application Security Auditor</div>
    </div>
    """,
    unsafe_allow_html=True,
)

# Check if viewing a historical log from sidebar
if selected_history:
    st.subheader(f"📜 Viewing Historical Audit: `{selected_history}`")
    history_content = load_historical_log(selected_history)

    calculate_severity_alert(history_content)

    st.markdown("---")
    st.markdown(history_content)

    st.download_button(
        label="📥 Export Historical Report (.md)",
        data=history_content,
        file_name=selected_history,
        mime="text/markdown",
        use_container_width=True,
    )

else:
    # Multi-Column Layout: Left (Input & Target Preview) | Right (Audit Findings & Export)
    left_col, right_col = st.columns([5, 7], gap="large")

    with left_col:
        st.subheader("🎯 Audit Target Selector")

        tab_file, tab_dir = st.tabs(["📄 Single File Upload", "📁 Directory Scanner"])

        audit_target_name = None
        audit_payload = None
        preview_lang = "python"
        tree_preview_text = None

        with tab_file:
            uploaded_file = st.file_uploader(
                "Choose Source File",
                type=["py", "js", "ts", "kt", "dart", "java", "go", "rs", "cpp", "h", "sql", "sh", "html", "css", "json", "yml", "yaml"],
                help="Select a single source code file.",
            )
            if uploaded_file is not None:
                audit_target_name = uploaded_file.name
                try:
                    audit_payload = uploaded_file.getvalue().decode("utf-8")
                except UnicodeDecodeError:
                    st.error("Failed to decode file as UTF-8 text.")
                    audit_payload = None

                if audit_payload is not None:
                    ext = audit_target_name.split(".")[-1].lower() if "." in audit_target_name else ""
                    ext_map = {"py": "python", "js": "javascript", "ts": "typescript", "kt": "kotlin", "dart": "dart", "go": "go", "rs": "rust"}
                    preview_lang = ext_map.get(ext, "python")

                    with st.expander(f"📄 Code Preview ({audit_target_name})", expanded=True):
                        st.code(audit_payload, language=preview_lang)

        with tab_dir:
            dir_input_path = st.text_input(
                "Absolute Directory Path",
                value=os.getcwd(),
                help="Specify local workspace directory to scan and analyze.",
            )

            if dir_input_path and os.path.exists(dir_input_path) and os.path.isdir(dir_input_path):
                tree_preview_text, scanned_files = build_directory_tree(dir_input_path)
                st.caption(f"Scanned {len(scanned_files)} valid source file(s) in `{os.path.basename(os.path.abspath(dir_input_path))}`:")

                st.markdown(f'<div class="tree-box">{tree_preview_text}</div>', unsafe_allow_html=True)

                if st.checkbox("Bundle directory files for multi-file audit", value=True):
                    audit_target_name = f"Directory: {os.path.basename(os.path.abspath(dir_input_path))}"
                    bundled = [f"=== DIRECTORY AUDIT TARGET: {os.path.abspath(dir_input_path)} ===\n"]

                    for rel_p, abs_p in scanned_files:
                        try:
                            with open(abs_p, "r", encoding="utf-8", errors="ignore") as f:
                                content = f.read(4000)  # Cap per file for context efficiency
                                bundled.append(f"\n--- File: {rel_p} ---\n{content}\n")
                        except Exception:
                            pass

                    audit_payload = "\n".join(bundled)
            elif dir_input_path:
                st.warning("Invalid directory path. Please enter a valid existing folder path.")

        st.markdown("---")

        # Metric summary card
        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">Active Provider</div>
                <div class="metric-val">{provider.split(" ")[0]}</div>
                <div style="font-size: 0.82rem; color: #94A3B8; margin-top: 0.4rem;">
                    Target: {audit_target_name if audit_target_name else "No target selected"}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown("<br>", unsafe_allow_html=True)
        trigger_audit = st.button("🚀 Trigger Multi-Agent Team Audit", type="primary", use_container_width=True)

    with right_col:
        st.subheader("📋 Audit Report & Analysis")

        if trigger_audit:
            has_key = (
                bool(os.getenv("GROQ_API_KEY", "").strip())
                or bool(os.getenv("OPENROUTER_API_KEY", "").strip())
                or bool(os.getenv("GEMINI_API_KEY", "").strip())
                or bool(os.getenv("OPENAI_API_KEY", "").strip())
                or os.getenv("USE_OLLAMA", "false").lower() == "true"
            )

            if not audit_payload or not audit_target_name:
                st.error("⚠️ No target file or directory selected for audit!")
            elif not has_key:
                st.error("⚠️ API key missing! Please enter your API key in the sidebar.")
            else:
                with st.status(f"Executing Multi-Agent Audit Crew ({provider})...", expanded=True) as status:
                    st.write("🔍 **Senior Code Quality Auditor** assessing architectural flaws & clean code patterns...")
                    st.write("🛡️ **AppSec Engineering Lead** scanning for security risks, token leaks & concurrency bugs...")

                    try:
                        audit_report = run_repo_audit(audit_payload, audit_target_name)
                        status.update(label="Audit Complete! ✅", state="complete", expanded=False)

                        # Save to history
                        saved_file = save_audit_log(audit_target_name, provider, audit_report)

                        # Store in session state for downloading
                        st.session_state["active_report"] = audit_report
                        st.session_state["active_target"] = audit_target_name
                        st.session_state["saved_file"] = saved_file

                    except Exception as err:
                        status.update(label="Audit Failed ❌", state="error", expanded=True)
                        st.error(f"Execution Error: {str(err)}")

        if "active_report" in st.session_state and st.session_state["active_report"]:
            report_text = st.session_state["active_report"]
            target_title = st.session_state.get("active_target", "Target")

            calculate_severity_alert(report_text)

            st.markdown("---")
            st.markdown(report_text)

            st.markdown("---")
            st.download_button(
                label="📥 Export Consolidated Audit Report (.md)",
                data=report_text,
                file_name=f"audit_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md",
                mime="text/markdown",
                use_container_width=True,
            )
        elif not trigger_audit:
            st.info(
                "👈 Select a single source file or specify a local directory on the left, "
                "then click **Trigger Multi-Agent Team Audit** to generate findings."
            )

import os
from dotenv import load_dotenv
import streamlit as st

# Initialize environment variables
load_dotenv()

# Import backend multi-agent audit runner
from audit_crew import run_repo_audit

# Page configuration
st.set_page_config(
    page_title="AgenticRepo-Auditor",
    page_icon="🤖",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom header styling
st.markdown(
    """
    <style>
    .main-title {
        font-size: 2.4rem;
        font-weight: 700;
        color: #1E293B;
        margin-bottom: 0.1rem;
    }
    .sub-title {
        font-size: 1.05rem;
        color: #64748B;
        margin-bottom: 1.5rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# Sidebar Configuration
st.sidebar.title("🤖 Configuration")
st.sidebar.markdown("---")

provider = st.sidebar.selectbox(
    "Select LLM Provider",
    options=["Groq (100% Free - Recommended)", "OpenRouter (Free Tier)", "Ollama (Local Offline)", "Google Gemini", "OpenAI"],
    index=0,
)

if provider.startswith("Groq"):
    st.sidebar.caption("👉 Get a free API key at [console.groq.com/keys](https://console.groq.com/keys) (No credit card needed).")
    groq_key = st.sidebar.text_input(
        "Groq API Key",
        type="password",
        value=os.getenv("GROQ_API_KEY", ""),
        help="Provide your Groq API key.",
    )
    if groq_key:
        os.environ["GROQ_API_KEY"] = groq_key

elif provider.startswith("OpenRouter"):
    st.sidebar.caption("👉 Get a free API key at [openrouter.ai/keys](https://openrouter.ai/keys) (No credit card needed).")
    openrouter_key = st.sidebar.text_input(
        "OpenRouter API Key",
        type="password",
        value=os.getenv("OPENROUTER_API_KEY", ""),
        help="Provide your OpenRouter API key.",
    )
    if openrouter_key:
        os.environ["OPENROUTER_API_KEY"] = openrouter_key

elif provider.startswith("Ollama"):
    st.sidebar.caption("👉 Requires Ollama running locally (`ollama run llama3.2`). No API key needed.")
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
st.sidebar.subheader("About AgenticRepo-Auditor")
st.sidebar.info(
    "This tool leverages a CrewAI multi-agent crew consisting of a "
    "Senior Code Quality Auditor and an AppSec Engineering Lead to perform static code analysis "
    "and security assessments."
)

# Main Application Dashboard
st.markdown('<div class="main-title">AgenticRepo-Auditor 🤖</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="sub-title">AI-Powered Multi-Agent Code Quality & Security Audit Dashboard</div>',
    unsafe_allow_html=True,
)

st.write(
    "Upload a source code file (`.py`, `.js`, `.kt`, or `.dart`) to initiate an automated audit "
    "by the AI multi-agent crew."
)

uploaded_file = st.file_uploader(
    "Choose a Source File",
    type=["py", "js", "kt", "dart"],
    help="Select a file ending in .py, .js, .kt, or .dart",
)

if uploaded_file is not None:
    file_name = uploaded_file.name
    try:
        file_contents = uploaded_file.getvalue().decode("utf-8")
    except UnicodeDecodeError:
        st.error("Failed to read file as UTF-8 text. Please upload a valid text file.")
        file_contents = None

    if file_contents is not None:
        ext_map = {
            "py": "python",
            "js": "javascript",
            "kt": "kotlin",
            "dart": "dart",
        }
        file_ext = file_name.split(".")[-1].lower() if "." in file_name else ""
        syntax_lang = ext_map.get(file_ext, "python")

        with st.expander(f"📄 Uploaded Source Code ({file_name})", expanded=False):
            st.code(file_contents, language=syntax_lang)

        st.markdown("---")

        if st.button("🚀 Trigger Multi-Agent Team Audit", type="primary", use_container_width=True):
            has_key = (
                bool(os.getenv("GROQ_API_KEY", "").strip())
                or bool(os.getenv("OPENROUTER_API_KEY", "").strip())
                or bool(os.getenv("GEMINI_API_KEY", "").strip())
                or bool(os.getenv("OPENAI_API_KEY", "").strip())
                or os.getenv("USE_OLLAMA", "false").lower() == "true"
            )

            if not has_key:
                st.error("⚠️ API Key is missing! Please enter your provider API key in the sidebar.")
            else:
                with st.status(f"Running Multi-Agent Audit Crew ({provider})...", expanded=True) as status:
                    st.write("🔍 **Senior Code Quality Auditor** analyzing architecture & maintainability...")
                    st.write("🛡️ **AppSec Engineering Lead** identifying security vulnerabilities & bottlenecks...")

                    try:
                        audit_report = run_repo_audit(file_contents, file_name)
                        status.update(label="Audit Complete! ✅", state="complete", expanded=False)

                        st.subheader("📋 Consolidated Audit Findings")
                        st.markdown(audit_report)
                    except Exception as err:
                        status.update(label="Audit Execution Error ❌", state="error", expanded=True)
                        st.error(f"Execution error: {str(err)}")

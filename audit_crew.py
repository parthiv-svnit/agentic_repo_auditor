import os
from crewai import Agent, Task, Crew, Process, LLM


def run_repo_audit(file_contents: str, file_name: str) -> str:
    """Analyzes a single local code file's contents for architectural flaws

    and security risks using a sequential multi-agent crew.

    Args:
        file_contents (str): The raw code payload of the file to analyze.
        file_name (str): The filename or path for context.

    Returns:
        str: The consolidated execution output from the audit crew.
    """
    groq_key = os.getenv("GROQ_API_KEY")
    openrouter_key = os.getenv("OPENROUTER_API_KEY")
    gemini_key = os.getenv("GEMINI_API_KEY")
    openai_key = os.getenv("OPENAI_API_KEY")
    use_ollama = os.getenv("USE_OLLAMA", "false").lower() == "true"

    if groq_key and groq_key.strip():
        model_name = os.getenv("GROQ_MODEL", "groq/llama-3.3-70b-versatile")
        audit_llm = LLM(model=model_name, api_key=groq_key)
    elif openrouter_key and openrouter_key.strip():
        model_name = os.getenv("OPENROUTER_MODEL", "openrouter/google/gemini-2.0-flash-lite:free")
        audit_llm = LLM(model=model_name, api_key=openrouter_key)
    elif use_ollama:
        model_name = os.getenv("OLLAMA_MODEL", "ollama/llama3.2")
        base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
        audit_llm = LLM(model=model_name, base_url=base_url)
    elif gemini_key and gemini_key.strip():
        model_name = os.getenv("GEMINI_MODEL", "gemini/gemini-2.0-flash")
        audit_llm = LLM(model=model_name, api_key=gemini_key)
    elif openai_key and openai_key.strip():
        model_name = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
        audit_llm = LLM(model=model_name, api_key=openai_key)
    else:
        raise ValueError(
            "No API key provided. Please set GROQ_API_KEY, OPENROUTER_API_KEY, "
            "GEMINI_API_KEY, or OPENAI_API_KEY."
        )

    # Instantiate Senior Code Quality Auditor Agent
    quality_auditor = Agent(
        role="Senior Code Quality Auditor",
        goal=(
            f"Analyze the code file '{file_name}' for maintainability, style, "
            "structural flaws, and design pattern adherence."
        ),
        backstory=(
            "You are a veteran Principal Architect with extensive experience in software design, "
            "clean code principles, modular architecture, and code maintainability. "
            "Your objective is to identify structural weaknesses, code smells, and refactoring opportunities."
        ),
        llm=audit_llm,
        verbose=True,
        allow_delegation=False,
    )

    # Instantiate AppSec Engineering Lead Agent
    appsec_lead = Agent(
        role="AppSec Engineering Lead",
        goal=(
            f"Analyze the code file '{file_name}' for security vulnerabilities, "
            "hardcoded secrets, injection vectors, and concurrency bottlenecks."
        ),
        backstory=(
            "You are a renowned Application Security Lead specializing in static vulnerability analysis, "
            "secure coding practices, threat modeling, and concurrency safety. "
            "Your objective is to find security risks, potential exploits, leak risks, and performance traps."
        ),
        llm=audit_llm,
        verbose=True,
        allow_delegation=False,
    )

    # Define sequential audit tasks
    quality_task = Task(
        description=(
            f"Conduct a thorough code quality analysis of the file '{file_name}'.\n\n"
            f"--- File Name: {file_name} ---\n"
            f"--- File Contents ---\n{file_contents}\n---------------------\n\n"
            "Analyze maintainability, code formatting, anti-patterns, structural design, "
            "and cyclomatic complexity. Provide clear actionable feedback."
        ),
        expected_output=(
            "A structured report listing code quality issues, design pattern improvements, "
            "and maintainability recommendations."
        ),
        agent=quality_auditor,
    )

    appsec_task = Task(
        description=(
            f"Conduct a security and performance bottleneck audit on file '{file_name}'.\n\n"
            f"--- File Name: {file_name} ---\n"
            f"--- File Contents ---\n{file_contents}\n---------------------\n\n"
            "Examine for security vulnerabilities (e.g., injection, insecure deserialization), "
            "hardcoded credentials/tokens, input validation gaps, and concurrency or threading bottlenecks."
        ),
        expected_output=(
            "An Application Security audit report classifying vulnerabilities by severity, "
            "detailing risk impact, and providing secure code remedies."
        ),
        agent=appsec_lead,
    )

    # Assemble crew in sequential mode
    crew = Crew(
        agents=[quality_auditor, appsec_lead],
        tasks=[quality_task, appsec_task],
        process=Process.sequential,
        verbose=True,
    )

    # Execute crew execution and return consolidated output string
    result = crew.kickoff()
    return str(result)

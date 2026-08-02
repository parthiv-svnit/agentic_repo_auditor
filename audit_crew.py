import os
from crewai import Agent, Task, Crew, Process, LLM


def run_repo_audit(file_contents: str, file_name: str) -> str:
    """Analyzes source code file or directory payload for architectural flaws

    and security risks using a sequential multi-agent crew.

    Args:
        file_contents (str): The raw code payload or aggregated directory payload.
        file_name (str): The filename, directory name, or target path for context.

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
            "No API key configured. Please provide an API key for Groq, OpenRouter, Gemini, or OpenAI."
        )

    # Instantiate Senior Code Quality Auditor Agent
    quality_auditor = Agent(
        role="Senior Code Quality Auditor",
        goal=(
            f"Analyze target '{file_name}' for maintainability, style, "
            "structural flaws, code smells, and design pattern adherence."
        ),
        backstory=(
            "You are a veteran Principal Architect specializing in clean architecture, "
            "design patterns, code maintainability, and refactoring strategies. "
            "Provide an in-depth, structured evaluation with concrete recommendations."
        ),
        llm=audit_llm,
        verbose=True,
        allow_delegation=False,
    )

    # Instantiate AppSec Engineering Lead Agent
    appsec_lead = Agent(
        role="AppSec Engineering Lead",
        goal=(
            f"Analyze target '{file_name}' for security vulnerabilities, "
            "hardcoded secrets, injection vectors, input validation flaws, and concurrency traps."
        ),
        backstory=(
            "You are a Principal Application Security Engineer specializing in threat modeling, "
            "OWASP Top 10 vulnerabilities, secure coding practices, and risk mitigation. "
            "Highlight high-risk security flaws, severity ratings, and actionable fixes."
        ),
        llm=audit_llm,
        verbose=True,
        allow_delegation=False,
    )

    # Define sequential audit tasks
    quality_task = Task(
        description=(
            f"Conduct a thorough code quality and architecture review of target '{file_name}'.\n\n"
            f"--- Target: {file_name} ---\n"
            f"--- Source Code / Directory Payload ---\n{file_contents}\n---------------------\n\n"
            "Analyze readability, maintainability, structural smells, and anti-patterns. "
            "Formulate clear refactoring guidance."
        ),
        expected_output=(
            "A structured report detailing code quality findings, architectural flaws, "
            "and design pattern improvements."
        ),
        agent=quality_auditor,
    )

    appsec_task = Task(
        description=(
            f"Conduct a comprehensive security and concurrency audit of target '{file_name}'.\n\n"
            f"--- Target: {file_name} ---\n"
            f"--- Source Code / Directory Payload ---\n{file_contents}\n---------------------\n\n"
            "Examine for security vulnerabilities (injection, hardcoded credentials, token leaks, "
            "insecure deserialization) and concurrency bottlenecks. Synthesize with prior findings."
        ),
        expected_output=(
            "An AppSec vulnerability report detailing security risks, severity ratings (CRITICAL/HIGH/MEDIUM/LOW), "
            "and defensive remediation steps."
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

    # Execute crew kickoff and return consolidated output
    result = crew.kickoff()
    return str(result)

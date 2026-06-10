# PromptShield

PromptShield is a browser-based AI prompt injection detector and educational security lab.

It checks for:

- Attempts to ignore or replace previous instructions
- System prompt and secret extraction
- Role or authority hijacking
- Encoded and hidden payload clues
- Unsafe tool control
- Data exfiltration requests
- Indirect injection in documents and webpages
- Coercion and guardrail-evasion language

All analysis happens locally in the browser. Prompts are never uploaded or stored.

PromptShield uses explainable heuristics. A risk score is a review signal, not proof that a prompt is malicious or safe.

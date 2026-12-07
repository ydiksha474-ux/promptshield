# PromptShield

A security firewall for LLM applications. It blocks prompt injection, jailbreaks and data leaks, and measures itself with a built-in red-team benchmark.

## Features
- Input guard: regex rules for prompt injection, jailbreak, data leak and PII (English, Hinglish, Hindi)
- Output guard: redacts API keys, emails, phone numbers and card numbers from model replies
- Live playground with Shield ON/OFF comparison and a pipeline view
- Red-team benchmark (attack success, false positives, latency, per-category detection)
- Threat feed with live counters and an Auto red-team wave

## Run
Open `index.html` in a browser (or use VS Code Live Server). No install needed.

## Limits
- Detection is rule-based. A Gemini or embeddings classifier is the next layer.
- The benchmark uses a small starter set, not an official dataset yet.
- The LLM reply is simulated.

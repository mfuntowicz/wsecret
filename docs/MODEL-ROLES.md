# Model routing for agent waves

Owner's standing instruction (2026-11-02). Applies to every wave from now on.

| role | model | why |
|---|---|---|
| coding / fixing / refactoring | `XiaomiMiMo/MiMo-V2.6-Pro-RL:openrouter` | preferred coding model |
| security review / attack / investigation | `deepseek-ai/DeepSeek-V4.1-Flash-1017:openrouter` | inverted on purpose: the security lane is deliberately a *different* model from the one that wrote the code, so the fixer and the auditor do not share blind spots |
| reducer / judge (security rounds) | `moonshotai/Kimi-K3:openrouter` | independent third opinion, re-runs PoCs |
| platform-lane verifier (optional) | `mistralai/Mistral-Large-4-1T-A52B:openrouter` | **provider guardrail blocks offensive-security prompts** (measured: 4× `guardrail_violation` 403). Only usable for defensive/verification framing; never the only auditor |

Rules that follow from the inversion:

1. **The same model must not both write and audit the same change.** Coding → one model, security
   review of that code → the other. When a round has both a fixer and an attacker, they take
   different models by construction.
2. Correctness review is a *coding* activity: assign the coding model unless a round explicitly
   asks for a security lens.
3. Judge/reducer must have re-run the PoCs; a judge that only reads reports is a formatter.
4. Model self-reports inside agent sessions are unreliable (`PI_MODEL` is unset for sub-agents —
   two agents have already claimed to be Claude/GPT-5.5 while running MiMo/Kimi). The authoritative
   record is `~/.pi/agent/pi-agents/sessions/<id>/storage/*.jsonl`, which stores
   `"model": "<provider>/<id>"` per request. Check there when it matters.
5. A model added to `~/.pi/agent/models.json` mid-session is invisible to a running pi process:
   the registry is read at start-up. New ids need `/reload` before `agent_spawn` can resolve them.

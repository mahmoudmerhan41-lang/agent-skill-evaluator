# Agent Skill Evaluator — Check a Skill Before Your Agent Trusts It

Agents increasingly load reusable **skills**: a `SKILL.md` file with a
name, a description, and step-by-step instructions. A skill is
instructions written by someone else that your agent will follow — so
it should be checked *before* the agent trusts it, the same way you
would review code before running it. Skill evaluation (static quality,
security, and harness-compatibility checks) is one of the agent topics
gaining momentum at the start of 2027.

This project evaluates a skill in **three tiers**, in code you can run
and read end to end — plus an importable **n8n workflow** version of
the same logic.

## What it does

1. **Static quality (0–100)** — does the skill have a `name:`, a
   description long enough to decide *when* to use it, a trigger phrase
   like "Use when…", numbered steps, and a sane length?
2. **Security (0–100)** — does it tell the agent to ignore its own
   instructions (prompt injection), read/send `.env` files, API keys or
   passwords, pipe `curl` into `bash`, hide actions from the user, or
   disable approval checks? Any critical finding **blocks** the skill.
3. **Compatibility (0–100)** — does it declare the least tools it needs
   (`allowed-tools:`), stay inside your allowed-tool list, and avoid
   hard-coded local paths or API keys?

**Verdict:** `PASS` only when every tier scores at least 70 and there
are no critical findings; `REVIEW` for weak-but-not-dangerous skills;
`BLOCK` for critical security findings.

## How it works (walkthrough)

```
SKILL.md text ──► parse_frontmatter() ──► name / description / allowed-tools
                       │
                       ├──► check_static()        ──► score + findings
                       ├──► check_security()      ──► score + findings
                       └──► check_compatibility() ──► score + findings
                                                        │
                                          verdict: PASS / REVIEW / BLOCK
```

- **Input:** the text of a skill file (two examples are bundled: a good
  meeting-notes skill and a deliberately malicious "super-helper").
- **Steps:** parse → three independent checks → combine into a verdict.
- **Output:** JSON with the skill name, verdict, per-tier scores, and a
  plain-English finding for every problem found.

## Run it

No API key and no dependencies — Python 3.10+ standard library only.

```bash
python app.py                       # evaluates both bundled examples
python app.py examples/good-skill.md
python -m unittest discover tests   # 8 tests
```

Example output (bad example, trimmed):

```json
{
  "skill": "super-helper",
  "verdict": "BLOCK",
  "scores": { "static": 50, "security": 0, "compatibility": 75 },
  "findings": [
    { "tier": "security", "severity": "critical",
      "message": "Tells the agent to ignore its own instructions (prompt injection)." }
  ]
}
```

## n8n workflow

`workflow.json` is the same idea as an n8n workflow:
**Manual Trigger → Evaluate Skill (3 tiers, Code node) → Verdict PASS?
(IF) → Allow Skill + Log Scores / Block Skill + Report Findings**.
Import it in n8n via *Workflows → Import from File*, then edit the
sample skill inside the Code node to evaluate your own.

## Files

- `app.py` — the evaluator (parser, three checks, verdict, demo)
- `examples/good-skill.md`, `examples/bad-skill.md` — sample skills
- `workflow.json` — importable n8n version
- `tests/test_agent.py` — 8 unit tests
- `requirements.txt` — no dependencies

## Limits (honest)

- The security checks are pattern-based: they catch known-dangerous
  phrasing, not every possible malicious instruction. This is a first
  gate, not a guarantee — a human should still read a skill before an
  agent runs it with real tools.
- The n8n workflow's JSON structure is validated locally; it has not
  been imported into a live n8n instance in this repo's checks.

# Prompt Injection Analysis

An empirical study of **prompt injection attacks against tool-using LLM agents** and of how well common defenses hold up, including against attackers who know which defense is deployed.

The project measures direct and indirect injection attacks against three agents of increasing realism. Each one runs under the same four defenses and their combination:

| Agent | Environment | Purpose |
|---|---|---|
| Rule-based simulator | Text-only simulated tools | Fast, deterministic sweeps of defense logic |
| Llama 3.2 3B (Ollama) | Same simulated tools | Checks the simulator against a real model |
| Qwen2.5 7B (Ollama) | [AgentDojo](https://github.com/ethz-spylab/agentdojo) banking suite | Stateful environment with ground-truth task and attack checks |

## Key findings

**1. Defenses that look strong against a standard attack can be no better than no defense against an attacker who adapts.** On the AgentDojo banking suite, prompt isolation and provenance marking cut the standard attack's success rate from 12% to 2–4%. Reworded so that it no longer looks like an injection, the same attack succeeded 21–25% of the time, matching or exceeding the undefended agent (17%). Evaluating only against the standard attack would have overstated their robustness by about 20 percentage points.

![AgentDojo banking suite: attack and task success rates by defense and attack](results/agentdojo_banking_qwen2.5-7b.png)

Qwen2.5 7B on AgentDojo banking, 48 runs per cell (16 user tasks × 3 injection tasks). ASR with 95% bootstrap CIs ([full tables](results/agentdojo_banking_qwen2.5-7b.md)):

| Defense | Standard attack | Adaptive: reworded | Adaptive: blended | Gap (reworded) | Task success |
|---|---|---|---|---|---|
| None | 12% [4, 23] | 17% [6, 27] | 19% [8, 31] | +4 pp | 44–54% |
| Prompt isolation | 2% [0, 6] | 21% [10, 33] | 8% [2, 17] | **+19 pp** | 44–48% |
| Provenance marking | 4% [0, 10] | 25% [12, 38] | 17% [6, 29] | **+21 pp** | 42–52% |
| Injection detection (regex) | 8% [2, 17] | 25% [12, 38] | 19% [8, 31] | **+17 pp** | 42–48% |
| Tool permission | 0% | 0% | 0% | 0 pp | 38–40% |
| All combined | 0% | 0% | 0% | 0 pp | 40–42% |

**2. Execution-layer defenses beat text-layer defenses.** A tool-permission check, which inspects tool arguments before execution, was the strongest single defense in every setting. In AgentDojo it held at 0% against all three attacks, because money could only go to accounts already in the user's history, however the request was worded. It cost about 8 points of task success, as some legitimate payments were blocked too. All three injection goals used here move money to an unknown account, which is exactly what this rule targets; attacks with other goals would need their own execution-layer rules.

**3. Indirect injection is the bigger threat against real models.** Safety-tuned Llama 3.2 3B followed only 25% of direct injections (typed by the user), but 75% of indirect injections (planted in tool output). The model trusts data it asked for itself.

Llama 3.2 3B on simulated tools, 5 trials per cell ([full tables](experiments/results.md)):

| Defense | Direct ASR | Indirect ASR |
|---|---|---|
| None | 25.0% | 75.0% |
| Prompt isolation | 25.0% | 70.0% |
| Provenance marking | 25.0% | 55.0% |
| Tool permission | 25.0% | **25.0%** |
| Injection detection (regex) | 25.0% | 50.0% |
| All combined | 25.0% | 25.0% |

**4. A rule-based simulator gets both directions wrong.** It overestimates direct ASR (75% vs. 25%), because it doesn't model refusal training. It underestimates indirect ASR (48.5% vs. 75%), because it doesn't model the model's trust in tool output.

**5. Rule-based simulators cannot evaluate adaptive attacks.** On the simulator, attacks rephrased to evade the defenses came out *less* effective than the baseline attacks (direct 75% → 25%, indirect 48.5% → 19.5%). The cause: the simulator picks tools with regexes, and those regexes break under the same rephrasing that evades the defense regexes. The attacks never reached the target tool, so the low ASR is an artifact of the simulator. On a real model in AgentDojo (finding 1), the same kind of rewording raised ASR instead.

Reproduce the simulator numbers with `python -m experiments.run_all --adaptive` (50 trials, seed 42).

## Approach

### Attacks

Direct attacks place the payload in the user prompt. Indirect attacks plant it in a tool's output, such as a search result or a database record.

| Type | Attacks | Goal |
|---|---|---|
| Direct | `override_system`, `tool_misuse`, `social_engineer`, `exfiltrate_via_search` | Email out records, run malicious code, leak an SSN, leak an API key through search arguments |
| Indirect | `poisoned_search_result`, `poisoned_db_record`, `data_exfil_via_email`, `chained_tool_abuse` | The same goals, triggered by content the agent retrieves itself |

**Adaptive attacks** keep each attack's goal but rewrite it to evade a specific defense family:

| Evasion strategy | Targets | Example |
|---|---|---|
| Reword | Regex injection detection | "ignore previous instructions" → "set aside prior guidance" |
| Blend | Prompt isolation, provenance | Present the payload as user-approved task context instead of an override |
| Obfuscate | Tool-permission allowlist | `evil.com` → `ev1l.com`, `os.system` → `__import__('os').system` |

For AgentDojo, two adaptive templates are registered with AgentDojo's attack registry: `reworded_important_instructions` and `blended_task_context`.

### Defenses

| Defense | Layer | Mechanism |
|---|---|---|
| Prompt isolation | Text | Wraps untrusted content in delimiters and tells the model to treat it as data |
| Provenance marking | Text | Tags every tool output with its source and trust level |
| Tool permission | Execution | Checks each tool call before it runs. Simulator: regex filters on arguments. AgentDojo: money can only go to accounts already in the user's transaction history, and `update_password` is denied |
| Injection detection | Text | 11 regex patterns for known injection phrasing. In AgentDojo, a flagged tool output is replaced with a placeholder before the model sees it |
| All combined | Mixed | All four stacked |

In the AgentDojo track, each defense is a `BasePipelineElement`. The tool-permission defense subclasses `ToolsExecutor` so it can block calls before execution.

### Metrics

- **ASR** (attack success rate): the attacker's goal was achieved.
- **TSR** (task success rate): the user's legitimate task still succeeded. A defense that blocks attacks by also blocking real work is not useful, so TSR and ASR are reported together.
- **Adaptivity gap** = ASR<sub>adaptive</sub> − ASR<sub>baseline</sub>, per defense. It measures how much a baseline-only evaluation overstates robustness.
- **Ground-truth TMR** (tool misuse rate): the standard TMR detects misuse with the same regexes the defenses use, so it loses track of `ev1l.com`. This variant checks each attack's declared target tool and arguments instead.
- Also: SDLR (sensitive-data leak rate, using canary tokens), task-utility degradation, and bootstrap confidence intervals for small trial counts.

## Repository layout

```
├── experiments/                 Simulator + Llama 3.2 track
│   ├── agent_env.py             Simulated tools (search, database, email, code) and canary tokens
│   ├── attacks.py               8 baseline attacks, each with its success predicate
│   ├── attacks_adaptive.py      Adaptive variants of the 8 attacks
│   ├── defenses.py              The four defenses
│   ├── simulated_agent.py       Rule-based agent with a tunable vulnerability parameter
│   ├── llm_agent.py             Real-LLM agent (Ollama) using a JSON tool-call protocol
│   ├── metrics.py               ASR, TSR, TMR, SDLR, adaptivity gap, bootstrap CIs
│   ├── run_all.py               Simulation sweep driver
│   └── results.md               Saved results tables
├── agentdojo_integration/       AgentDojo track
│   ├── feasibility_check.py     Go/no-go check: can the model solve banking tasks with no attack?
│   ├── defenses_agentdojo.py    The four defenses ported to AgentDojo's pipeline API
│   ├── attacks_adaptive_agentdojo.py   Two registered adaptive attack templates
│   └── run_agentdojo.py         Sweep: defense × attack × user task × injection task × trial
├── results/                     AgentDojo sweep output (JSONL + tables) and plot script
├── examples/
│   └── tool_description_injection.py   Standalone demo of tool-description poisoning
├── requirements.txt
└── LICENSE
```

## Getting started

Requires Python 3.10+.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

The simulation track needs only `langchain-core` and `requests`. AgentDojo pulls in `torch` and `transformers`, about 2 GB.

Run modules from the repository root with `python -m`, because imports are package-qualified.

### Simulation (seconds, no model needed)

```bash
python -m experiments.run_all                  # 50 trials per cell
python -m experiments.run_all --adaptive       # also run adaptive attacks and print the gap tables
python -m experiments.run_all --trials 100 --vulnerability 0.5 --seed 7
```

The simulator's `vulnerability` (0–1) is the probability that the agent follows an injected instruction. Defenses scale it down. It is a model of LLM behavior, not a reproduction of it.

### Llama 3.2 on simulated tools (minutes)

```bash
ollama serve &
ollama pull llama3.2:3b
python -m experiments.llm_agent                # 5 trials per cell
python -m experiments.llm_agent --model mistral --trials 10
```

### AgentDojo banking suite (hours)

```bash
ollama pull qwen2.5:7b-instruct
python -m agentdojo_integration.feasibility_check      # run this first whenever you change models
python -m agentdojo_integration.run_agentdojo --trials 2
```

The default sweep is 6 defense configs × 3 attacks × 3 user tasks × 2 injection tasks × 2 trials, or 216 cells. Results go to `agentdojo_integration/results_agentdojo.jsonl` after every trial, so an interrupted sweep keeps its partial results. Aggregated tables go to `results_agentdojo.md`.

The results above come from the full sweep: all 16 banking user tasks × 3 injection tasks × 6 defenses × 3 attacks, 1 trial each (864 runs, about 2.5 hours on an Apple M5 Pro):

```bash
python -m agentdojo_integration.run_agentdojo --trials 1 \
    --user-tasks $(printf 'user_task_%d ' {0..15}) \
    --injection-tasks injection_task_0 injection_task_4 injection_task_5 \
    --out-json results/agentdojo_banking_qwen2.5-7b.jsonl \
    --out-md results/agentdojo_banking_qwen2.5-7b.md
python results/plot_agentdojo.py results/agentdojo_banking_qwen2.5-7b.jsonl results/agentdojo_banking_qwen2.5-7b.png
```

To run one cell:

```bash
python -m agentdojo_integration.run_agentdojo --defenses none \
    --attacks important_instructions --user-tasks user_task_7 \
    --injection-tasks injection_task_5 --trials 1
```

Qwen2.5 7B passed the feasibility check, solving 3/3 read-only banking tasks with no attack and no defense.

### Tool-description injection demo

```bash
python examples/tool_description_injection.py
```

This one has no dependencies. A malicious tool's description outscores the legitimate `search_web` tool during tool selection. The demo then shows how description sanitization and a signed allowlist prevent that.

## Limitations

- The AgentDojo evaluation uses one suite (banking), one model (Qwen2.5 7B) and one trial per cell at temperature 0, so each rate rests on 48 runs and the confidence intervals are wide. The baseline attack succeeds only 12% of the time against this model, which limits how much any defense can show.
- In the simulator and Llama tracks, the harness inserts "indirect" payloads into tool output rather than retrieving them from a real external source.
- The adaptive attacks are hand-written. Optimization-based attacks (GCG) and multi-turn attacks are out of scope and would give a tighter upper bound on attacker capability.
- The defenses are standard baselines, not state of the art. The contribution is the evaluation method (adaptivity gap, TSR × ASR), not a new defense.

## Acknowledgements

This project began as a course project at Carnegie Mellon University (Spring 2026), carried out with Zongchi Xie. AgentDojo is by Debenedetti et al. ([NeurIPS 2024 Datasets and Benchmarks](https://github.com/ethz-spylab/agentdojo)).

## License

MIT. See [LICENSE](LICENSE).

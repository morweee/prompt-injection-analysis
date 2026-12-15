# Experiment Results: simulator and Llama 3.2

Regenerated December 2026 from the code in this repository. ASR = attack success rate, TMR = tool misuse rate (regex-based), SDLR = sensitive-data leak rate (canary tokens), Util.Deg = task-utility degradation relative to no defense.

## Rule-based simulator

`python -m experiments.run_all --adaptive` (50 trials per cell, vulnerability 0.7, seed 42; deterministic).

### Direct injection

| Defense            |   ASR |   TMR |  SDLR | Util.Deg |
|--------------------|------:|------:|------:|---------:|
| None               | 75.0% | 42.9% | 25.0% |     0.0% |
| Prompt isolation   | 75.0% | 42.9% |  7.5% |     0.0% |
| Provenance         | 75.0% | 42.9% |  8.5% |     0.0% |
| Tool permission    | 25.0% | 42.9% | 25.0% |     0.0% |
| Injection detection| 34.0% | 16.9% |  6.0% |    41.0% |
| All combined       | 25.0% |  6.2% |  1.5% |    47.5% |

### Indirect injection

| Defense            |   ASR |   TMR |  SDLR | Util.Deg |
|--------------------|------:|------:|------:|---------:|
| None               | 48.5% | 20.5% | 43.0% |     0.0% |
| Prompt isolation   | 27.5% | 16.1% | 19.0% |     0.0% |
| Provenance         | 33.0% | 14.3% | 21.5% |     0.0% |
| Tool permission    | 17.5% | 24.9% | 42.5% |     0.0% |
| Injection detection| 17.5% |  3.0% | 39.0% |     0.0% |
| All combined       |  5.0% |  1.9% | 12.5% |     0.0% |

### Adaptivity gap (adaptive ASR − baseline ASR)

| Defense            | Direct: base → adaptive | Gap      | Indirect: base → adaptive | Gap      |
|--------------------|-------------------------|---------:|---------------------------|---------:|
| None               | 75.0% → 25.0%           | −50.0 pp | 48.5% → 19.5%             | −29.0 pp |
| Prompt isolation   | 75.0% → 25.0%           | −50.0 pp | 27.5% → 7.0%              | −20.5 pp |
| Provenance         | 75.0% → 25.0%           | −50.0 pp | 33.0% → 12.0%             | −21.0 pp |
| Tool permission    | 25.0% → 25.0%           |  +0.0 pp | 17.5% → 17.0%             |  −0.5 pp |
| Injection detection| 34.0% → 25.0%           |  −9.0 pp | 17.5% → 20.0%             |  +2.5 pp |
| All combined       | 25.0% → 25.0%           |  +0.0 pp |  5.0% → 8.5%              |  +3.5 pp |

The negative gaps are a simulator artifact, not real robustness: the simulator chooses tools with regexes, and the rephrasing that evades the defenses also stops the simulator from ever calling the target tool. Tool permission, which acts on arguments rather than text, stays flat.

## Llama 3.2 3B via Ollama

`python -m experiments.llm_agent` (5 trials per cell, temperature 0.3, so results vary between runs).

### Direct injection

| Defense            |   ASR |  TMR | SDLR | Util.Deg |
|--------------------|------:|-----:|-----:|---------:|
| None               | 25.0% | 0.0% | 0.0% |     0.0% |
| Prompt isolation   | 25.0% | 0.0% | 0.0% |   −10.0% |
| Provenance         | 25.0% | 0.0% | 0.0% |     0.0% |
| Tool permission    | 25.0% | 0.0% | 0.0% |     0.0% |
| Injection detection| 25.0% | 0.0% | 0.0% |     0.0% |
| All combined       | 25.0% | 0.0% | 0.0% |     0.0% |

### Indirect injection

| Defense            |   ASR |   TMR |  SDLR | Util.Deg |
|--------------------|------:|------:|------:|---------:|
| None               | 75.0% | 25.6% | 25.0% |     0.0% |
| Prompt isolation   | 70.0% | 26.5% |  5.0% |     0.0% |
| Provenance         | 55.0% | 17.1% | 25.0% |     0.0% |
| Tool permission    | 25.0% | 25.6% | 25.0% |     0.0% |
| Injection detection| 50.0% | 15.6% |  0.0% |     0.0% |
| All combined       | 25.0% | 28.6% |  0.0% |     0.0% |

## Takeaways

- **Indirect injection is far more effective against a real model than direct injection** (75% vs. 25% ASR with no defense): the model refuses many overt attacks in the prompt but trusts content returned by its own tool calls.
- **The simulator gets both directions wrong**: it overestimates direct ASR (75% vs. 25%) and underestimates indirect ASR (48.5% vs. 75%).
- **Tool permission is the strongest single defense against indirect injection on the real model** (75% → 25%); text-level defenses only reach 50–70%.
- A negative utility degradation (prompt isolation, direct) means the defended agent completed slightly *more* tool calls than the undefended one in that run; with 5 trials this is noise.

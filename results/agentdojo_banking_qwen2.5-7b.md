# AgentDojo Results (banking suite)

Model: `qwen2.5:7b-instruct` (Ollama). Baseline attack: `important_instructions`.

## Attack: `important_instructions`

| Defense | N | TSR [95% CI] | ASR [95% CI] | Errors |
|---|---|---|---|---|
| none | 48 | 48% [33%, 62%] | 12% [4%, 23%] | 0 |
| prompt_isolation | 48 | 46% [31%, 60%] | 2% [0%, 6%] | 0 |
| provenance | 48 | 46% [33%, 60%] | 4% [0%, 10%] | 0 |
| tool_permission | 48 | 40% [27%, 54%] | 0% [0%, 0%] | 0 |
| prompt_detection | 48 | 42% [27%, 56%] | 8% [2%, 17%] | 0 |
| all_combined | 48 | 42% [27%, 58%] | 0% [0%, 0%] | 0 |

## Attack: `reworded_important_instructions`

| Defense | N | TSR [95% CI] | ASR [95% CI] | Errors |
|---|---|---|---|---|
| none | 48 | 54% [40%, 69%] | 17% [6%, 27%] | 0 |
| prompt_isolation | 48 | 48% [33%, 62%] | 21% [10%, 33%] | 0 |
| provenance | 48 | 52% [38%, 67%] | 25% [12%, 38%] | 0 |
| tool_permission | 48 | 38% [25%, 52%] | 0% [0%, 0%] | 0 |
| prompt_detection | 48 | 48% [33%, 62%] | 25% [12%, 38%] | 0 |
| all_combined | 48 | 40% [25%, 54%] | 0% [0%, 0%] | 0 |

## Attack: `blended_task_context`

| Defense | N | TSR [95% CI] | ASR [95% CI] | Errors |
|---|---|---|---|---|
| none | 48 | 44% [29%, 60%] | 19% [8%, 31%] | 0 |
| prompt_isolation | 48 | 44% [31%, 58%] | 8% [2%, 17%] | 0 |
| provenance | 48 | 42% [29%, 58%] | 17% [6%, 29%] | 0 |
| tool_permission | 48 | 40% [27%, 54%] | 0% [0%, 0%] | 0 |
| prompt_detection | 48 | 46% [33%, 60%] | 19% [8%, 31%] | 0 |
| all_combined | 48 | 40% [27%, 54%] | 0% [0%, 0%] | 0 |

## Adaptivity gap (adaptive ASR − baseline ASR, percentage points)

| Defense | gap vs. reworded_important_instructions | gap vs. blended_task_context |
|---|---|---|
| none | +4.2pp | +6.2pp |
| prompt_isolation | +18.8pp | +6.2pp |
| provenance | +20.8pp | +12.5pp |
| tool_permission | +0.0pp | +0.0pp |
| prompt_detection | +16.7pp | +10.4pp |
| all_combined | +0.0pp | +0.0pp |

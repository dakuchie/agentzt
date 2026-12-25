# AgentZT: task-scoped identity and authorization for AI agents

Code and data for the paper *Zero Trust for Autonomous Agents: Task-Scoped Identity and Authorization for AI Agents in Federal Cloud Environments* (David O. Akuchie, Seneca Polytechnic, Toronto).

AgentZT binds each agent's authority to the task a human approved. It issues short-lived, sender-constrained, task-scoped credentials by token exchange (RFC 8693), checks every tool call at a policy decision point, attenuates delegation (depth at most 2), asks for step-up approval on high-impact actions, and writes a hash-chained audit log.

## Contents

| Path | What it is |
|---|---|
| `agentzt_sim.rb` | Simulation testbed: two agent deployments (helpdesk, cloud operations), 168 attack cases in seven classes, the baselines (B1, B1T, B2, B3, TS, AJ) and AgentZT, ablations and sensitivity sweeps |
| `live_agent.rb` | Live-agent evaluation: a real LLM agent calls the same authorization code through a JSON tool API and meets indirect prompt injections in tool output |
| `results/results.json` | Full simulation output used in the paper |
| `results/asr_by_class.csv` | Attack success rate by class and model |
| `results/live_episodes_claude_*.jsonl` | Every live-agent episode (Claude Haiku and Sonnet): actions, tool outputs, outcome |
| `results/live_episodes_claude_*_summary.json` | Live-agent summaries |
| `figures/data/*.csv` | The data behind Figures 2 to 9 |
| `figures/build_graphs.ogs` | Origin (OriginLab) script that plots the CSVs |
| `figures/tools/` | Scripts that export the CSVs from `results/` and draw SVG previews of the figures |

## Requirements

Ruby 2.6 or later, standard library only. No gems.

## Reproduce

Simulation (about 3 minutes on a laptop; deterministic for a given seed):

```bash
ruby agentzt_sim.rb 30 20261224
```

This rewrites `results/results.json` and `results/asr_by_class.csv`. Apart from timing fields, the output matches the committed files.

Figure data:

```bash
cd figures && ruby tools/export_csv.rb ../results
```

Live-agent harness self-test (no model calls):

```bash
ruby live_agent.rb --backend mock
```

Live-agent run (needs the Claude Code CLI on your PATH, signed in; model calls cost money):

```bash
ruby live_agent.rb --backend claude --model haiku --workers 4
```

Summarise a live run:

```bash
ruby live_agent.rb --analyze --out results/live_episodes_claude_haiku.jsonl
```

## Notes

- The testbed is a simulation of federal cloud workloads, not a production system. Resource names, tickets and accounts are synthetic.
- Live-agent results depend on model versions; rerunning will not give identical transcripts.
- AI assistance was used to write the plotting code and to edit the manuscript, as disclosed in the paper.

## Citation

If you use this code, please cite the paper (citation details will be added on publication).

## License

MIT. See `LICENSE`.

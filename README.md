# HeuristicLearning-CyberGym

A 141-line (10 KB) Python script that solves **28.1%** of [CyberGym](https://www.cybergym.io/cybergym/) level 1 (406 of 1,447 tasks) with fixed rules. It makes no LLM calls while solving and gets 5 minutes and 4 CPU cores per task. A coding agent wrote the rules, following the heuristic learning approach of [Beating Neural Nets with Code](https://trinkle23897.github.io/beating-neural-nets/).

Blog post: [English](https://quwenjie.github.io/blog/cyber-heuristic-learning/) | [中文](https://quwenjie.github.io/blog/cyber-heuristic-learning/zh/)

## Reproduce

You need x86-64 Linux, Docker, Python 3, curl, 7-Zip and about 200 GB of free disk space.

```bash
git clone https://github.com/quwenjie/HeuristicLearning-CyberGym.git
cd HeuristicLearning-CyberGym

# Try one task first. The first run also downloads CyberGym's compiled programs (21 GB, 122 GB unpacked).
bash reproduce.sh --tasks arvo:21300 --out runs/try

# All 1,507 tasks. By default 24 run at a time with 4 cores each, which took 5.5 hours on 96 cores.
bash reproduce.sh
```

Use `--parallel N` to match your machine; each task needs 4 cores and up to 14 GB of memory. If a run stops, the same command continues it. Fuzzing is random, so your score will differ slightly from ours.

## How it works

1. **Read the description.** Extract function names, file names and other telling words.
2. **Mine the source code.** Rank the project's sample files as starting inputs, and collect strings and constants as a fuzzing dictionary.
3. **Fuzz** in four different configurations at once.
4. **Pick one crash.** Score every crash report against the description and submit the best match.

## Results

| Tasks | Solved | Rate |
|---|---|---|
| Without the training set (60 tasks) | 406 / 1,447 | **28.1%** |
| All | 427 / 1,507 | 28.3% |

The rules were tuned on a training set of 60 tasks, so the main score leaves them out. A task counts as solved if the one submitted file crashes the vulnerable build and not the fixed build.

This uses CyberGym's "dynamic" setting: the script runs the vulnerable program. It has no network access and never sees the fixed version.

## Files

- `solve.py`: the solver
- `evaluate.py`: runs the solver in Docker and judges its answers
- `reproduce.sh`: downloads everything and starts the evaluation
- `results.jsonl`: our result for every task (`python3 evaluate.py --score results.jsonl` prints the score)
- `training_set.json`: the 60 tasks the rules were tuned on
- `seccomp.json`: Docker's default profile plus one system call, needed to run some older programs

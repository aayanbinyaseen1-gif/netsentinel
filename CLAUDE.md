# NetSentinel: notes for Claude Code

This file is read by Claude Code at the start of every session, for every group member.
Keep it short and up to date; it is how all three of our Claude sessions follow the same rules.

## The project

Computer Networks (EE347) project #5: a network traffic analyzer with explainable alerts.
Read `README.md` first, then `docs/ARCHITECTURE.md` and `docs/DETECTION_LOGIC.md`.
`project_explained.md` is the original design document the project follows.

- `sensor/`: capture, parsing, flows, both detectors, health, upload
- `server/`: Flask API, SQLite, dashboard (`server/templates`, `server/static`)
- `lab/`: synthetic recordings (`synth.py`) and the live loopback lab (`live.py`, shell scripts)
- `evaluation/`: metrics and the full evaluation (`run_eval.py`)
- `tests/`: pytest suite

## Commands

```bash
./run.sh                                  # set up the venv if needed, then start the dashboard
.venv/bin/python -m pytest -q             # run all tests (must pass before every push)
.venv/bin/python -m evaluation.run_eval   # regenerate recordings and results/*.json
```

## Rules for every session

- Python packages go only in the project's `.venv/`, never installed globally. Check
  compatibility before adding one, and pin it in `requirements.txt`.
- Explain what a command does and wait for the user's approval before running anything with
  `sudo`, `pfctl`, `dnctl`, network-setting changes, file deletion, or system-wide installs.
  `lab/setup_lab.sh`, `lab/teardown_lab.sh` and `lab/impair.sh` all use sudo.
- All generated or attack traffic stays inside the loopback lab (10.10.0.0/16 on `lo0` on macOS,
  127.10.0.0/16 on the loopback interface on Windows and Linux; see `lab/net.py`).
  Never send test traffic to real networks or other machines without explicit approval.
- Work in small, tested steps. Run the tests before committing.
- We are students still learning networking and Python: explain important decisions in plain
  words and summarise what changed at the end of each stage.
- Results must stay honest. Never change a limit, threshold or test just to make the numbers
  look better; if an experiment changes, record both versions in `docs/EXPERIMENTS.md`.

## Working as a group (three people, one GitHub repo)

- Before starting, run `git pull` on `main`.
- Do each task on its own branch (`git switch -c your-name/short-topic`), never directly on `main`.
- Push the branch and open a pull request; another member reviews and merges it.
- Never force-push to `main` or rewrite shared history.
- Don't commit generated data: `recordings/synthetic/`, `recordings/live/`, `results/cache/`,
  `*.sqlite`. They are in `.gitignore` and rebuilt by `run.sh`.
- If you change results files (`results/*.json`), say which command produced them in the commit message.
- Personal Claude settings go in `.claude/settings.local.json` (not committed); shared ones in `.claude/settings.json`.

## Platform notes

Developed on macOS (Apple Silicon, Python 3.14). On Windows, replaying and the dashboard need
only Python; live capture needs Npcap, and the lab commands are `attack.bat` (see
`docs/LAB_SETUP.md`). `impair.sh` and the network-condition experiment remain macOS-only.
On Windows use `.venv\Scripts\python` where this file says `.venv/bin/python`.

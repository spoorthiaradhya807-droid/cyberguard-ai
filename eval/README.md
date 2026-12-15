# Evaluation (Step 13)

Read `TARGETS.md` first: it lists what is measured, the targets, and the limitations. It was frozen before any run
(`FROZEN.sha256`). Results are in `results/`. One file per evaluation and attempt; files are never overwritten.

## Run (Windows PowerShell, project folder, virtual environment on)

Offline, no Gemini calls:

    python -m eval.run_approval_enforcement
    python -m eval.run_retrieval

With Gemini (uses your API quota; run when the quota is free):

    python -m eval.run_mapping --dry-run          # plumbing check with a fake model, writes nothing
    python -m eval.run_mapping                    # about 34 calls
    python -m eval.run_scenarios --dry-run --repeats 1 --only S01
    python -m eval.run_scenarios --attempt 0 --repeats 1 --only S01   # real trial of ONE scenario; attempt 0 is never reported
    python -m eval.run_scenarios                  # 12 scenarios x 3 repeats, several minutes

Then:

    python -m eval.make_report                    # writes results/EVAL_REPORT.md

If a long run is interrupted: `python -m eval.run_scenarios --resume`.
Attempt 0 is for trials: its files are kept but ignored by the report. A repeat run after any change must use `--attempt 2` (and `--note "what changed"`). Both attempts stay in the report.

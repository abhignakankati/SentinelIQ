# SentinelIQ: instructions for the coding agent

## Project
Flask + scikit-learn/XGBoost web app that classifies uploaded NSL-KDD connection records
(Normal, DoS, Probe, R2L, U2R), ranks risk, explains with SHAP and tracks analyst triage.
The full spec is in SentinelIQ_Antigravity_Build_Spec.md. Most of it is already built.
Upgrade what exists. Do not rewrite from scratch or change the stack (Flask, Jinja, SQLite).

## Commands
- Install: `pip install -r requirements.txt`
- Train (needed once, the model file is not in git): `python train_model.py` (a few minutes)
- Test: `python -m pytest -q`
- Run: `python app/app.py` then open http://127.0.0.1:5000
- Developer machine: Windows, Python 3.11.

## Rules
- Never tune or select anything using KDDTest+.
- Never hard-code metrics, counts or chart values. Read models/metrics.json or the database.
- Never claim live packet capture or automatic blocking.
- Report weak results honestly (R2L and U2R recall are low).
- Keep all existing tests passing. Do not delete or weaken a test to make it pass.
- Every bug fix gets a test that fails before the fix.
- No new dependency without saying why.

## After every task
Run the tests, start the app, check the pages you touched, then report: files changed,
what you ran, the output, and anything you could not verify. Explain new files in simple
language. Commit on a new branch and wait for approval before the next task.

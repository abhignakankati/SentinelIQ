# SentinelIQ: Network Intrusion Detection and Alert Triage Platform
Build specification for an existing Flask + scikit-learn project

## Instructions to the agent
- Upgrade the existing project. Do not start from scratch.
- Build one phase at a time. After each phase, run it, show me the result and wait for my approval.
- Never hard-code metrics, counts or chart values. Read them from the model output or the database.
- Never tune anything on KDDTest+. It is used only for the final evaluation.
- Do not claim live packet capture or automatic blocking anywhere in the UI or documents.
- Explain each file you create in simple language so I can defend it in my viva.

## Problem statement
Security analysts receive more network events than they can inspect. This web app classifies uploaded connection records (NSL-KDD format) into Normal, DoS, Probe, R2L and U2R, ranks them by risk, explains each decision and tracks the analyst's response.

## Current state (baseline)
- Random Forest, 200 trees, class_weight="balanced"
- KDDTest+: accuracy 74.23%, macro F1 0.506
- Recall: Normal 97.2%, DoS 76.9%, Probe 61.5%, U2R 9.0%, R2L 2.3%
- 2,807 of 2,887 R2L attacks are predicted as Normal
- The UI only replays random test rows
- The one-hot encoder is not saved, so new data cannot be scored

## Stack
Python, Flask (blueprints), scikit-learn, imbalanced-learn, XGBoost, SHAP, SQLite with SQLAlchemy, Flask-Login, Jinja templates, Tailwind CSS, Chart.js, pytest.

## Phase 1: Clean up and fix
- Remove from the repo: venv, __pycache__, duplicate confusion_matrix.png files, generated .npy and .pkl files. Add .gitignore and requirements.txt.
- Rename check_dataset.py to ml/preprocess.py.
- Fix attack_mapping: "worm" appears under both DoS and R2L. Keep one (DoS) and record the choice.
- Save encoder + model together as one scikit-learn Pipeline, with the column order.
- Read class names from the saved label encoder.
- Turn Flask debug off by default.

## Phase 2: Better ML
- Make a stratified validation split from KDDTrain+.
- Compare Logistic Regression (baseline), Random Forest and XGBoost.
- Compare class weights against SMOTE (applied to training folds only).
- Tune per-class decision thresholds on validation data.
- Add an Isolation Forest trained on Normal traffic to flag "Suspicious / unknown".
- Report per-class recall, macro F1, false positive rate and confusion matrix.
- Save every experiment to metrics.json. Report results honestly, even if a class stays weak.

## Phase 3: Features
1. CSV upload with validation and clear error messages
2. Single-record form with three preset examples
3. Batch prediction with confidence score
4. Risk level (Critical, High, Medium, Low) from attack class and confidence, with the rule shown in the UI
5. SHAP explanation: top 5 features for each alert, in plain English
6. Alert queue: status (New, Investigating, Resolved, False positive) and analyst notes
7. Traffic replay: stream test rows at a set speed, clearly labelled "Simulation"
8. Recommended actions per attack class (advice only)
9. Export filtered alerts as CSV and a summary report as PDF
10. Login with two roles: Admin and Analyst

## Pages
| Page | Contents |
|---|---|
| Login | Sign in |
| Overview | KPI cards (records, threats, critical alerts, false positives), attack trend, class donut, latest alerts |
| Analyze | CSV upload, manual form, results table |
| Live Monitor | Start/pause replay, rolling chart, alert feed |
| Alerts | Search, filters, sorting, pagination, bulk status change |
| Alert Detail | Features, confidence, SHAP chart, actions, notes, status history |
| Analytics | Attacks by protocol, service and flag; risk distribution |
| Model Performance | Model comparison, per-class metrics, confusion matrix, feature importance, known limitations |
| About | Problem, architecture diagram, dataset, limitations |

## Database
users, uploads, predictions, alerts, alert_history

## Frontend design
- Dark SOC theme with a light mode toggle
- Background #0B1220, cards #131C2E, accent #22D3EE
- Critical #EF4444, High #F97316, Medium #EAB308, Low #22C55E
- Inter for text, JetBrains Mono for IDs and numbers
- Left sidebar, top bar, responsive layout
- Loading, empty and error states on every page
- Show risk with text as well as colour
- No gradients on every button, no emoji icons (use Lucide)

## Remove from the current UI
- IEEE paper and project report buttons
- "First Sample" and "Reset" buttons
- Static chart image gallery (replace with interactive charts)
- Hard-coded metric cards
- "Real-Time Detection" and "Defense System" wording
- "Ground Truth" in normal use (show it only in Simulation mode)

## Out of scope
Deep learning, blockchain, chatbot, packet sniffing, firewall blocking, mobile app.

## Final checks
- pytest covers preprocessing, prediction, upload validation and login
- README with setup steps and screenshots
- Sample CSV files for the demo
- A fresh clone runs with: install, preprocess, train, run

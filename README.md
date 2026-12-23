# SentinelIQ

[![Train and test](https://github.com/abhignakankati/SentinelIQ/actions/workflows/ci.yml/badge.svg)](https://github.com/abhignakankati/SentinelIQ/actions/workflows/ci.yml)

SentinelIQ turns NSL-KDD connection records into a review queue. Upload a batch or enter one connection, inspect the predicted class and risk, then record an analyst decision. The app works with saved records. It has no packet capture or automatic blocking capability.

![Overview with the hourly trend, predicted classes and alert queue](docs/screenshots/overview-dark-1440.png)

[Alert queue](docs/screenshots/alerts-dark-1440.png) · [Explanation and triage](docs/screenshots/detail-light-1440.png) · [Mobile upload](docs/screenshots/analyze-light-390.png)

These screenshots use model predictions on sample data with staged timestamps and analyst decisions. A new database starts empty.

## Run locally

Install Git and 64-bit Python 3.11. Linux also needs the Python venv module and the OpenMP runtime for XGBoost. Run these commands from a directory where you can create a project folder.

### Windows PowerShell

```powershell
git clone https://github.com/abhignakankati/SentinelIQ.git
Set-Location SentinelIQ
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe ml/preprocess.py
.\.venv\Scripts\python.exe train_model.py
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe app/app.py
```

### Linux

```bash
git clone https://github.com/abhignakankati/SentinelIQ.git
cd SentinelIQ
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python ml/preprocess.py
python train_model.py
python -m pytest -q
python app/app.py
```

Open [localhost:5000](http://127.0.0.1:5000). On an empty database the server creates **admin** and **analyst**. It prints a random password once for each account whose password you did not supply. Save these privately. Setting a password variable later does not change an existing account. Stop the server with Ctrl+C.

The raw splits are in `dataset/raw/`. Preprocessing checks the input schema. Training writes `models/sentineliq_bundle.joblib` and replaces `models/metrics.json`. The bundle is excluded from Git, so train before testing or scoring. Restart the app after retraining. Only load trusted local joblib files.

## Create an Analyst account

For a private server bound to 127.0.0.1, set `SENTINELIQ_LOCAL_REGISTRATION=1` before startup. Select **Create account** on the sign-in page. Choose a username and a password of 8 to 128 characters, confirm it and sign in. Registration never grants Admin privileges.

For a hosted workspace, leave local registration off. Set SENTINELIQ_REGISTRATION_CODE to a long random secret and share it privately with invited analysts. With Firebase enabled, anyone can leave the invitation blank to create a private workspace. An incorrect code is rejected. A valid code gives access to the shared workspace, including records and alert updates. Without Firebase, the code is mandatory when configured. With both registration settings unset, registration is disabled.

Workspace membership is assigned at registration. Existing users and historical records remain shared. Private analysts see only their own uploads, simulations, alerts, analytics and exports. Shared accounts, including the app Admin, cannot open private alerts. All workspaces use the same server and database. The profile shows Private or Shared.

## Firebase Authentication and recovery

Use a dedicated Firebase project. In Authentication, enable Email/Password and set the password policy to Require with a minimum of 8 and a maximum of 128 characters. This policy also applies to Firebase-hosted resets. Register a web app and configure its web API key in the server environment. No service account or browser SDK is required.

When Firebase is configured, new Analysts register a username and email, then verify the email before signing in. The app checks the invitation before contacting Firebase. Flask uses the [Firebase Authentication REST API](https://firebase.google.com/docs/reference/rest/auth) for sign-up, verification, sign-in and password reset emails. SQLite keeps usernames, roles, email addresses and Firebase IDs. Back up the database and retain the project association across deployments.

Choose **Forgot password?** and enter the registered username or email. Follow the link sent by Firebase. Password changes do not end existing Flask sessions automatically. Sign out on shared devices.

Existing local accounts, including the built-in accounts, retain their local password hashes. They do not have recovery emails. The server operator can run `python -m flask --app app.app:create_app auth reset-local-password USERNAME` in the same environment and enter a new password twice at the hidden prompts. This command refuses Firebase accounts. Never put passwords on the command line.

## Analyze labeled CSVs

In **Analyze**, upload either a labeled IP reputation report or a labeled traffic log. SentinelIQ detects columns by name, regardless of filename. Each file can contain up to 10,000 data rows and 5 MB. Results include a searchable table, a flagged-record filter and the ten most frequent values per group. Only use data you have permission to share with the server.

- IP reports need ip_address, abuse_confidence_score (0 to 100), country_name, last_reported_at, label and risk_level. Malicious and suspicious labels are counted as flagged.
- Traffic logs need timestamp, src_ip, dst_ip, src_port, dst_port, protocol, bytes_sent, bytes_received, label and attack_type. Use 0 for benign and 1 for attacks.

These reports describe the supplied labels and disappear when you leave the page. They do not affect dashboard counts or the alert queue. Model predictions still require the NSL-KDD schema and have a 5,000-row limit.

## Five-minute walkthrough

1. Sign in as **analyst**, open **Analyze** and download **Sample CSV**. Drop it onto the upload area and select **Analyze file**. NSL-KDD UTF-8 CSV and TXT files can contain up to 5 MB and 5,000 records. Use the sample's 41 feature columns.
2. Open an alert from the results. Compare the confidence, anomaly flag and feature contributions. Set the status to **Investigating**, add a note and save. Check **Status history**.
3. In **Alerts**, filter by status, select records for a bulk update and export a filtered CSV or PDF. Only Admin can delete alerts.
4. Send one event in **Live Monitor** to replay a historical KDDTest+ row. **Include simulation** adds replay data to Overview, Analytics and Alerts. It is off by default.
5. Open **Model performance** and compare validation with the held-out test split. Pay particular attention to missed R2L and U2R attacks.

## Architecture

![SentinelIQ processing and analyst workflows](docs/figures/system_architecture.png)

| Component | Responsibility |
| --- | --- |
| `ml/preprocess.py` and `ml/train.py` | Map attack names, encode features, compare models and save the selected pipeline. |
| `app/services/ml_service.py` and `ml/domain.py` | Score records, flag anomalies, assign risk and explain individual decisions. |
| `app/blueprints/` and `app/templates/` | Serve Flask JSON endpoints and Jinja pages with local fonts, charts and icons. |
| `app/models.py` and `app/services/export_service.py` | Persist users, uploads, predictions, alerts and history in SQLite. Export filtered results. |

## Saved benchmark results

<!-- results:start -->

| Model | Accuracy | Macro F1 | Normal FPR | R2L recall | U2R recall |
| --- | --- | --- | --- | --- | --- |
| Historical Random Forest | 74.23% | 0.5058 | 2.80% | 2.25% | 8.96% |
| XGBoost (balanced sample weights) | 77.83% | 0.5925 | 2.75% | 10.33% | 22.39% |

<!-- results:end -->

The historical baseline is a separate run. The current pipeline selects the highest validation macro F1 on a stratified KDDTrain+ split. KDDTest+ is reserved for reporting and labelled replay. Training on another machine can produce a different snapshot.

### Limits on interpretation

- R2L means remote-to-local access and U2R means user-to-root escalation. Low recall makes a Normal prediction insufficient to rule either out.
- The classifier's false positive rate excludes the separate anomaly signal. A Normal prediction can still open an alert.
- Confidence is the original model probability for the selected class. Class multipliers affect the decision, so the selected class may differ from the largest raw probability.
- Tree explanations can fall back to a feature-importance approximation. The current interface does not distinguish that fallback from SHAP.
- NSL-KDD is a historical benchmark. Results do not establish performance on present-day networks.

## Configuration

Set variables in the launching shell before startup. The app reads the process environment directly. No .env loader is required or invoked.

| Variable | Behavior when unset or disabled |
| --- | --- |
| `FIREBASE_WEB_API_KEY` | Enables Firebase email/password for new registrations. Without this setting, only local accounts can sign in. |
| `SENTINELIQ_ADMIN_PASSWORD`, `SENTINELIQ_ANALYST_PASSWORD` | Random first-run passwords, printed once to the server terminal. |
| `SENTINELIQ_SECRET_KEY` | Local session key stored in `instance/secret_key` for a persistent database. |
| `DATABASE_URL` | SQLite at `instance/sentineliq.db`. Use `sqlite:///:memory:` for disposable data. |
| `SENTINELIQ_DEMO` | Only `1` displays newly generated credentials on the login page for that process. Keep disabled outside an isolated demo. |
| `SENTINELIQ_SECURE_COOKIES` | Cookies use Secure on HTTPS. Set to `1` to force it behind TLS termination. Leave unset for local HTTP. |
| `PORT`, `FLASK_DEBUG` | Flask development server defaults to port 5000 and debug off. Only `FLASK_DEBUG=1` enables debug. |

## Windows production server

After setup, stop the development server and run [Waitress](https://flask.palletsprojects.com/en/stable/deploying/waitress/) from the repository root. It serves the Flask application factory directly.

```powershell
.\.venv\Scripts\python.exe -m waitress --host=127.0.0.1 --port=8080 --call app.app:create_app
```

Open [localhost:8080](http://127.0.0.1:8080). Waitress uses the port supplied on the command line. This example binds to loopback. For a network deployment, configure TLS and trusted client addresses at a reverse proxy, protect the database and key, and keep demo mode and debug off. The login limiter is per process and sees the immediate client IP. SQLite is intended for a small workspace.

## Reports and checks

Run `python generate_report_assets.py` after training, or `.\.venv\Scripts\python.exe generate_report_assets.py` from PowerShell. It refreshes the benchmark section above, figures, report and paper using the matching bundle and JSON files. Edit narrative sources in `docs/templates/` before regenerating. Screenshots remain examples from the original demo.

- [Project report](docs/Project_Report.md) · [Research paper](docs/IEEE_Research_Paper.md) · [IEEE LaTeX source](docs/IEEE_Research_Paper.tex)
- Open the HTML copies in `docs/` locally with the adjacent `figures/` directory. Compile the paper from `docs/` with a LaTeX installation containing IEEEtran.
- [Continuous integration](.github/workflows/ci.yml) installs dependencies, checks preprocessing, trains and runs pytest on Python 3.11 for pushes and pull requests. Chrome and Node enable optional layout and date-format tests.
- [Saved evaluation](models/metrics.json) · [Historical baseline](models/baseline_metrics.json) · [Sample records](sample_data/)

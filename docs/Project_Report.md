# SentinelIQ project report

SentinelIQ helps analysts review saved network connection records. It assigns a class, highlights unusual records and keeps a history of review decisions. The selected classifier is XGBoost (balanced sample weights). Its accuracy on KDDTest+ is 77.83%, but it misses many remote-to-local and user-to-root attacks.

## From a connection to an alert

![Processing stages from input validation to analyst review](figures/system_architecture.png)

Flask accepts a CSV batch or a single manual entry. The fitted pipeline transforms 41 fields into 122 features. An independent Isolation Forest checks whether the record resembles the Normal training population. An attack prediction or an unusual Normal record can enter the review queue. Risk helps prioritize review. It does not measure the probability of compromise.

SQLite stores analysis results and analyst actions. The Overview and Alerts pages exclude simulations by default. Enable Include simulation to inspect replay data. Review a record's class probabilities, feature contributions and status history before entering a note or exporting results.

## Data and model selection

We mapped NSL-KDD labels to Normal, denial of service (DoS), Probe, remote-to-local (R2L) and user-to-root (U2R). A stratified split of KDDTrain+ with seed 42 provided 100,778 fitting records and 25,195 validation records. KDDTest+ supplied 22,544 evaluation records. Its labels played no role in fitting, selection or calibration.

Each candidate learned categorical encodings on the fitting split. Unknown categories map to zeros within their encoded group. Logistic regression also scales numeric fields. We compared class or sample weighting with SMOTE applied only to transformed fitting rows. Synthetic rows can contain fractional categorical indicators, a limitation of this approach.

We selected the candidate with the highest validation macro F1, giving each class equal weight. A validation search evaluated class multipliers under a false positive rate ceiling of 12.00%. The decision uses the largest adjusted score. Confidence reports the original probability of that class.

![Class support on a logarithmic scale](figures/class_distribution.png)

| Candidate before tuning | Validation macro F1 |
| --- | --- |
| Logistic Regression (class_weight=balanced) | 0.6984 |
| Logistic Regression + SMOTE | 0.7547 |
| Random Forest (200 trees, class_weight=balanced) | 0.9677 |
| Random Forest (200 trees) + SMOTE | 0.9659 |
| XGBoost (balanced sample weights) | 0.9798 |
| XGBoost + SMOTE | 0.9697 |

## Evaluation

| Model | Accuracy | Macro F1 | Normal FPR | R2L recall | U2R recall |
| --- | --- | --- | --- | --- | --- |
| Historical Random Forest | 74.23% | 0.5058 | 2.80% | 2.25% | 8.96% |
| XGBoost (balanced sample weights) | 77.83% | 0.5925 | 2.75% | 10.33% | 22.39% |

The historical Random Forest comes from a separate run. Its scores provide context rather than a controlled estimate of the effect of changing classifiers. Normal FPR is the fraction of true Normal records assigned an attack class. For the selected classifier this was 267 of 9,711 records.

For XGBoost (balanced sample weights), macro F1 went from 0.9798 before calibration to 0.9804 at the deployed settings on validation. On KDDTest+ the corresponding scores were 0.6052 and 0.5925. The validation gain did not carry over to the test split.

| Class | Precision | Recall | F1 | Support |
| --- | --- | --- | --- | --- |
| DoS | 96.49% | 81.13% | 0.8814 | 7,460 |
| Normal | 68.53% | 97.25% | 0.8041 | 9,711 |
| Probe | 80.15% | 71.71% | 0.7569 | 2,421 |
| R2L | 98.35% | 10.33% | 0.1870 | 2,885 |
| U2R | 65.22% | 22.39% | 0.3333 | 67 |

![Actual classes by row and predictions by column on KDDTest+](figures/confusion_matrix.png)

The classifier correctly identified 298 of 2,885 R2L records and 15 of 67 U2R records. It labelled 2,568 R2L and 48 U2R records as Normal. An analyst cannot safely dismiss these attacks on the strength of a Normal prediction.

A separate Isolation Forest fitted on Normal training records uses the fifth percentile of Normal validation scores as its cutoff. It flagged 6.58% of Normal records and 64.06% of attacks on KDDTest+. The signals can overlap, so adding these rates to the classifier rates would double count records.

![Precision, recall and F1 on KDDTest+](figures/performance_metrics.png)

## Interpreting a decision

![Global importance from the selected fitted pipeline](figures/feature_importance.png)

The global ranking describes how the fitted model uses features across records. An individual explanation can differ. If tree SHAP is unavailable the service can approximate contributions using global importance. The interface does not currently identify that fallback. Verify suspect records using independent evidence.

## Reproducing the report

Follow README.md to install dependencies, validate the raw splits and train. Run python generate_report_assets.py from the repository root. The generator compares the local bundle with models/metrics.json and reads models/baseline_metrics.json for the historical comparison. The saved evaluation timestamp is 2026-12-22T18:07:53.508944+00:00.

NSL-KDD is a historical benchmark. Replay cannot establish current network detection rates, analyst workload or deployment latency. SentinelIQ performs neither live capture nor automatic blocking.

# SentinelIQ: Validation and Rare-Class Recall in Network Intrusion Classification

We evaluated supervised classifiers for analyst triage on NSL-KDD. The validation procedure selected XGBoost (balanced sample weights). On KDDTest+ it achieved 77.83% accuracy and 0.5925 macro F1, compared with 74.23% and 0.5058 for a historical Random Forest. Recall remained low for R2L (10.33%) and U2R (22.39%).

## Introduction

An analyst reviewing an automated queue depends on which attacks reach it. On an imbalanced dataset, a high overall score can coexist with many missed attacks. We ask how a decision rule chosen on a stratified validation split transfers to the distinct NSL-KDD test population [1]. We compare weighting and synthetic oversampling [2] and examine a separate anomaly signal [3].

## Experimental design

We mapped NSL-KDD labels to Normal, denial of service (DoS), Probe, remote-to-local (R2L) and user-to-root (U2R). A stratified split of KDDTrain+ with seed 42 provided 100,778 fitting records and 25,195 validation records. KDDTest+ supplied 22,544 evaluation records. Its labels played no role in fitting, selection or calibration.

Each candidate learned categorical encodings on the fitting split. Unknown categories map to zeros within their encoded group. Logistic regression also scales numeric fields. We compared class or sample weighting with SMOTE applied only to transformed fitting rows. Synthetic rows can contain fractional categorical indicators, a limitation of this approach.

We selected the candidate with the highest validation macro F1, giving each class equal weight. A validation search evaluated class multipliers under a false positive rate ceiling of 12.00%. The decision uses the largest adjusted score. Confidence reports the original probability of that class.

| Candidate before tuning | Validation macro F1 |
| --- | --- |
| Logistic Regression (class_weight=balanced) | 0.6984 |
| Logistic Regression + SMOTE | 0.7547 |
| Random Forest (200 trees, class_weight=balanced) | 0.9677 |
| Random Forest (200 trees) + SMOTE | 0.9659 |
| XGBoost (balanced sample weights) | 0.9798 |
| XGBoost + SMOTE | 0.9697 |

## Results and error analysis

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

## Threats to validity

The U2R share changes from 0.04% in KDDTrain+ to 0.30% in KDDTest+. Sparse examples make recall sensitive to individual decisions. A single split provides no estimate of variability across random seeds. The benchmark also predates contemporary network workloads.

## Conclusion

Overall accuracy obscures the concentration of missed attacks in the Normal column. Future work should measure combined alert coverage and review volume on an independent contemporary dataset, with decision rules fixed before evaluation.

## References

[1] M. Tavallaee, E. Bagheri, W. Lu and A. A. Ghorbani, "A detailed analysis of the KDD CUP 99 data set," IEEE CISDA, 2009.

[2] N. V. Chawla, K. W. Bowyer, L. O. Hall and W. P. Kegelmeyer, "SMOTE: Synthetic Minority Over-sampling Technique," Journal of Artificial Intelligence Research, vol. 16, pp. 321-357, 2002.

[3] F. T. Liu, K. M. Ting and Z.-H. Zhou, "Isolation Forest," IEEE ICDM, pp. 413-422, 2008.

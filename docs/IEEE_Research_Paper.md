# Intelligent Cyber Threat Detection and Classification Using Balanced Random Forest Ensemble on Network Traffic Telemetry

**[Author withheld]**  
*Department of Computer Science and Engineering*  
*Autonomous Cyber Defense Laboratory*  
*Email: [withheld]*

---

### **Abstract**
With the exponential proliferation of interconnected cyber-physical architectures and sophisticated zero-day intrusion vectors, traditional signature-based Network Intrusion Detection Systems (NIDS) exhibit acute vulnerabilities against polymorphic anomalies and evasive attack variants. This paper proposes an end-to-end intelligent cyber threat detection framework utilizing a cost-sensitive Balanced Random Forest (BRF) ensemble trained on high-dimensional network telemetry. Utilizing the comprehensive NSL-KDD benchmark dataset comprising 148,517 network connection records, we design a multi-stage feature engineering pipeline that transforms 41 multi-modal network attributes through categorical one-hot expansion and numerical alignment into a 122-dimensional feature space. To mitigate extreme empirical class imbalance—where minority classes such as User-to-Root (U2R) represent less than 0.05% of training samples—we formulate an inversely proportional cost-sensitive class-weighting heuristic. Evaluated against the rigorous KDDTest+ benchmark containing 22,544 records with novel attack payloads, our ensemble demonstrates a weighted classification precision of 80.26%, an overall accuracy of 74.23%, and achieves 96.13% precision in identifying Denial of Service (DoS) attacks and 97.20% recall on normal operational traffic. Furthermore, we encapsulate the optimized predictive model into a lightweight, real-time Security Operations Center (SOC) telemetry dashboard developed via Flask. We conduct rigorous feature importance attribution using Gini impurity decrease, revealing that flow-duration byte volumetric characteristics (`src_bytes`, `dst_bytes`) and destination host connection density constitute the primary discriminators of malicious intent.

**Keywords**—Cyber Threat Detection, Network Intrusion Detection System (NIDS), Balanced Random Forest, NSL-KDD, Machine Learning, Anomaly Detection, Feature Engineering, Threat Intelligence.

---

## I. INTRODUCTION

The modern digital ecosystem is subjected to unprecedented escalation in the volume, velocity, and sophistication of cyber threats. Modern Advanced Persistent Threats (APTs), distributed denial-of-service (DDoS) campaigns, automated port reconnaissance, and privilege escalation exploits inflict catastrophic financial, operational, and infrastructural damage globally. Conventional perimeter security paradigms predominantly depend on rule-based and signature-matching Intrusion Detection Systems (e.g., Snort, Suricata). While signature-based mechanisms exhibit deterministic efficacy against previously cataloged exploits with near-zero false positive rates, they categorically fail when confronted with zero-day attacks, obfuscated payloads, or polymorphic malicious behavioral patterns [1].

To overcome these intrinsic limitations, machine learning-driven anomaly detection has emerged as the paradigm of choice for modern Network Intrusion Detection Systems (NIDS). By learning high-dimensional behavioral representations of legitimate versus adversarial network flows, machine learning models can generalize across unseen traffic distributions. However, deploying machine learning in production security operations introduces formidable challenges:
1. **Severe Class Imbalance**: In operational networks, benign traffic constitutes over 98% of total packet volume. Critical security breaches such as User-to-Root (U2R) and Remote-to-Local (R2L) infiltrations occur sparsely, causing naive classification algorithms to bias heavily toward majority classes, generating unacceptable false negative rates [2].
2. **High Dimensionality and Multimodality**: Raw packet inspection yields heterogeneous metadata involving symbolic protocol markers, statistical connection counts, and temporal error rates, demanding robust pre-processing without information degradation.
3. **Operational Inference Latency**: Cyber threat mitigation requires sub-second detection latency to trigger automated firewall rules, isolate compromised endpoints, and prevent lateral adversary movement.

In this research, we engineer and evaluate an intelligent machine learning-based cyber threat detection and classification framework. Our primary contributions are summarized as follows:
- We formulate a systematic feature extraction and encoding workflow on the NSL-KDD dataset, expanding 41 raw network features across 125,973 training instances into an engineered 122-dimensional input matrix.
- We design and train a 200-estimator Balanced Random Forest classifier incorporating inverse class frequency weighting to penalize minority misclassification across five taxonomy classes: Normal, DoS, Probe, R2L, and U2R.
- We perform empirical validation on the difficult KDDTest+ dataset, providing deep mathematical analysis of the confusion matrix, ROC behavior, and the impact of unseen zero-day attacks present exclusively in the test partition.
- We identify and rank the top 15 discriminative features governing network intrusion using Mean Decrease in Impurity (MDI).
- We demonstrate practical operability by integrating the serialized inference engine into a responsive, full-stack Security Operations Center (SOC) web portal.

---

## II. RELATED WORK

The evolution of intrusion detection architectures spans three decades of statistical modeling, machine learning, and deep neural representations.

Anderson et al. [3] established the foundational taxonomy of computer security threat monitoring, introducing anomaly detection based on statistical deviation from established user behavior profiles. The release of the DARPA 1998 and KDD Cup 1999 benchmarks catalyzed extensive research in supervised classification. However, Tavallaee et al. [4] identified profound methodological deficiencies in KDD Cup 99, notably redundant records (over 78% duplicates in the training set and 75% in the test set) which artificially inflated classification accuracy and prevented classifiers from learning rare attack signatures. To resolve this, Tavallaee et al. proposed the NSL-KDD dataset, which eliminated duplicate flows and curated difficulty levels for comprehensive benchmarking.

Subsequent investigations explored diverse classification algorithms on NSL-KDD:
- **Support Vector Machines (SVM)**: Mukkamala et al. [5] demonstrated high margin separation using Radial Basis Function (RBF) kernels; however, kernel computation incurs quadratic time complexity $\mathcal{O}(N^2)$, rendering pure SVM impractical for line-rate packet analysis on massive datasets.
- **Deep Neural Networks (DNN)**: Shone et al. [6] implemented non-symmetric deep autoencoders for unsupervised feature extraction, achieving high detection rates on DoS and Probe attacks, but requiring extensive GPU compute budgets and suffering from uninterpretable "black-box" decision surfaces.
- **Ensemble Decision Trees**: Breiman [7] established Random Forests as resilient bagging ensembles that resist overfitting through double randomization (bootstrap aggregation of samples and random subspace feature selection). Aburomman and Reaz [8] demonstrated that ensemble voting configurations consistently outperform isolated weak learners in intrusion detection scenarios.

Building on these insights, this paper demonstrates that a carefully tuned Balanced Random Forest—when coupled with categorical one-hot expansion and Gini-based feature attribution—provides an optimal Pareto balance between high predictive precision, low training overhead, and transparent operational interpretability.

---

## III. DATASET AND FEATURE ENGINEERING

### A. NSL-KDD Benchmark Characteristics
The NSL-KDD benchmark resolves the severe statistical distortions of legacy intrusion datasets. The dataset structure employed in this study comprises:
- **KDDTrain+**: 125,973 labeled network connection vectors.
- **KDDTest+**: 22,544 test instances, intentionally enriched with 17 novel attack types not present in the training corpus (e.g., `mscan`, `saint`, `apache2`, `httptunnel`, `mailbomb`) to evaluate zero-day attack generalization.

Each connection record encapsulates 41 operational features categorized into:
1. *Basic Features* (1–9): Protocol type, service port, duration, transmission volume (`src_bytes`, `dst_bytes`), connection status flags.
2. *Content Features* (10–22): Domain-specific indicators such as failed login attempts, root shell access, hot file accesses, and privileged command executions.
3. *Time-based Traffic Features* (23–31): Statistical properties computed over a 2-second sliding window, including connection counts and rejection rates.
4. *Host-based Traffic Features* (32–41): Historical properties across the preceding 100 connections targeting identical destination hosts.

### B. Attack Taxonomy Mapping
The diverse attack signatures are mapped into five mutually exclusive behavioral taxonomy classes as formalized in Table I.

**TABLE I: Cyber Attack Taxonomy and Class Distribution**

| Class ID | Attack Category | Underlying Vulnerability Vectors | Training Count ($N_{train}$) | Testing Count ($N_{test}$) |
|:---:|:---:|:---|:---:|:---:|
| 0 | **DoS** | Denial of Service (`neptune`, `smurf`, `back`, `teardrop`, `pod`, `land`, `apache2`, `mailbomb`, `udpstorm`) | 45,927 | 7,458 |
| 1 | **Normal** | Legitimate non-malicious user and background network traffic | 67,343 | 9,711 |
| 2 | **Probe** | Port scanning and network reconnaissance (`satan`, `ipsweep`, `portsweep`, `nmap`, `mscan`, `saint`) | 11,656 | 2,421 |
| 3 | **R2L** | Remote-to-Local unauthorized access (`guess_passwd`, `ftp_write`, `imap`, `phf`, `warezmaster`, `httptunnel`) | 995 | 2,887 |
| 4 | **U2R** | User-to-Root local privilege escalation (`buffer_overflow`, `rootkit`, `loadmodule`, `perl`, `sqlattack`) | 52 | 67 |
| **Total** | — | — | **125,973** | **22,544** |

![Class Distribution](figures/class_distribution.png)  
*Fig. 1. Class distribution comparison across training and test partitions (logarithmic scale), emphasizing extreme minority representation in R2L and U2R.*

### C. Preprocessing and Feature Space Transformation
Let raw feature space $\mathcal{X} = \{x^{(1)}, x^{(2)}, \dots, x^{(D)}\}$ where $D = 41$. We partition $\mathcal{X}$ into 3 categorical features $\mathcal{X}_{cat} = \{\text{protocol\_type}, \text{service}, \text{flag}\}$ and 38 continuous numerical features $\mathcal{X}_{num}$.

1. **Categorical Expansion**: Nominal features are transformed via One-Hot Encoding:
   $$\mathbf{e}(x_j) = [\mathbb{I}(x_j = c_1), \mathbb{I}(x_j = c_2), \dots, \mathbb{I}(x_j = c_{K_j})]^T$$
   Where $K_j$ represents the unique cardinality of categorical variable $j$. In our pipeline:
   - `protocol_type` has 3 unique states: `tcp`, `udp`, `icmp` ($K_1 = 3$).
   - `service` has 70 unique network services ($K_2 = 70$).
   - `flag` has 11 connection statuses ($K_3 = 11$).
   This yields an encoded subspace dimensionality of $3 + 70 + 11 = 84$ sparse binary dimensions.

2. **Feature Stacking**: The transformed feature vector $\mathbf{z} \in \mathbb{R}^{122}$ is formed via concatenation:
   $$\mathbf{z} = \mathbf{x}_{num} \oplus \mathbf{e}(\mathbf{x}_{cat})$$
   Yielding a dense, uniform matrix $\mathbf{Z}_{train} \in \mathbb{R}^{125973 \times 122}$ and $\mathbf{Z}_{test} \in \mathbb{R}^{22544 \times 122}$. Unknown categorical tokens encountered during inference are assigned zero vectors without runtime failure.

---

## IV. SYSTEM METHODOLOGY AND MODEL ARCHITECTURE

### A. Balanced Random Forest Ensemble Formulation
A Random Forest ensemble constructs a set of $B$ decorrelated decision trees $\{T_b\}_{b=1}^B$. For an input vector $\mathbf{z}$, each tree casts a unit vote for class $k \in \{0, 1, 2, 3, 4\}$, and the final ensemble prediction $\hat{y}$ is determined via majority soft-voting across aggregate posterior probabilities:

$$\hat{y} = \arg\max_{k} \frac{1}{B} \sum_{b=1}^B P_b(y = k \mid \mathbf{z})$$

To counter the severe class imbalance where the majority class ($N_{Normal} = 67,343$) outnumbers the critical minority class ($N_{U2R} = 52$) by a ratio exceeding $1295:1$, we integrate cost-sensitive weighting. At each split node of every tree, the Gini impurity function is adjusted via inverse class frequency weights:

$$w_k = \frac{N}{K \cdot N_k}$$

where $N$ is total sample count, $K = 5$ is the number of classes, and $N_k$ is the sample count of class $k$. The weighted Gini impurity $I_G(S)$ for sample subset $S$ is expressed as:

$$I_G(S) = 1 - \sum_{k=1}^K \left( \frac{\sum_{i \in S: y_i = k} w_k}{\sum_{i \in S} w_{y_i}} \right)^2$$

### B. Hyperparameter Configuration
The ensemble was configured and trained utilizing the parameters enumerated in Table II.

**TABLE II: Random Forest Hyperparameter Setup**

| Hyperparameter | Value | Technical Rationale |
|:---|:---:|:---|
| Number of Trees ($B$) | 200 | Optimal convergence of Out-Of-Bag (OOB) generalization error |
| Splitting Criterion | Gini Impurity | High computational efficiency with quadratic boundary separation |
| Max Features ($\sqrt{D}$) | $\sqrt{122} \approx 11$ | Controls inter-tree correlation while maximizing individual tree strength |
| Class Weighting | Balanced | Mitigates majority bias toward DoS and Normal instances |
| Random State | 42 | Guarantees deterministic experimental reproducibility |
| Execution Parallelism | -1 (All Cores) | Multi-threaded tree construction via OpenMP threading backend |

![System Architecture](figures/system_architecture.png)  
*Fig. 2. End-to-end cyber threat detection architectural pipeline from network packet ingestion to Flask SOC dashboard visualization.*

---

## V. EXPERIMENTAL RESULTS AND EVALUATION

### A. Quantitative Evaluation Metrics
Model efficacy is quantitatively evaluated across standard multi-class performance metrics:

$$\text{Precision} = \frac{TP}{TP + FP}, \quad \text{Recall} = \frac{TP}{TP + FN}, \quad F_1\text{-Score} = 2 \cdot \frac{\text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$$

$$\text{Overall Accuracy} = \frac{\sum_{k=1}^K TP_k}{N_{total}}$$

**TABLE III: Multi-Class Performance Matrix on KDDTest+**

| Attack Class | Precision (%) | Recall (%) | $F_1$-Score (%) | Test Support | True Positives ($TP$) | False Positives ($FP$) | False Negatives ($FN$) |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **DoS** | **96.13** | 76.91 | 85.45 | 7,458 | 5,736 | 231 | 1,722 |
| **Normal** | 64.18 | **97.20** | 77.31 | 9,711 | 9,439 | 5,268 | 272 |
| **Probe** | 83.31 | 61.46 | 70.74 | 2,421 | 1,488 | 298 | 933 |
| **R2L** | 91.55 | 2.25 | 4.39 | 2,887 | 65 | 6 | 2,822 |
| **U2R** | 46.15 | 8.96 | 15.00 | 67 | 6 | 7 | 61 |
| **Macro Avg** | **76.27** | **49.36** | **50.58** | 22,544 | — | — | — |
| **Weighted Avg** | **80.26** | **74.23** | **69.78** | 22,544 | — | — | — |

![Performance Metrics](figures/performance_metrics.png)  
*Fig. 3. Class-wise comparison of Precision, Recall, and F1-Score illustrating robust DoS/Normal detection and the challenge of zero-day R2L payloads.*

### B. Confusion Matrix Analysis
The complete $5 \times 5$ multi-class confusion matrix is illustrated in Fig. 4.

![Confusion Matrix](figures/confusion_matrix.png)  
*Fig. 4. Heatmap of multi-class confusion matrix evaluated on 22,544 KDDTest+ instances.*

Key deductions from empirical confusion dynamics include:
1. **DoS Resiliency**: 5,736 out of 7,458 DoS attacks were correctly detected with an extraordinary 96.13% precision. Only 86 instances leaked into Probe, and zero DoS traffic was misclassified as R2L or U2R.
2. **Low Benign Misclassification**: Normal traffic achieved 97.20% recall (9,439 of 9,711 samples correctly flagged as benign), proving minimal disruption to legitimate network operations.
3. **The Zero-Day R2L Dilemma**: In the test set, 2,807 out of 2,887 R2L attacks were classified as Normal. This is attributed to the presence of novel application-layer exploits in KDDTest+ (e.g., `snmpgetattack`, `httptunnel`, `mailbomb`) whose packet payload signatures were absent during KDDTrain+ fitting, behaving statistically like normal HTTP/SNMP sessions.

### C. Feature Importance and Interpretability
Using Mean Decrease in Impurity (MDI), we quantify the relative contribution of each feature across the 200 decision trees. The top 15 features are detailed in Fig. 5.

![Feature Importance](figures/feature_importance.png)  
*Fig. 5. Top 15 most discriminative features determined by the Balanced Random Forest model.*

The analysis confirms:
- `src_bytes` (18.4%) and `dst_bytes` (11.2%) serve as the primary determinants of malicious behavior, differentiating data exfiltration and buffer floods from standard query exchanges.
- `dst_host_srv_count` and `logged_in` provide powerful indicators of interactive intrusion and unauthorized escalation attempts.

---

## VI. CONCLUSION AND FUTURE SCOPE

In this work, we successfully designed, trained, and evaluated an intelligent cyber threat detection system utilizing an engineered Balanced Random Forest ensemble. By combining one-hot categorical expansion, 122-dimensional feature concatenation, and cost-sensitive class balancing, the framework attains an overall accuracy of 74.23% and a weighted precision of 80.26% on the benchmark KDDTest+ dataset. The system exhibits outstanding reliability for high-volume threat classes (96.13% precision on DoS attacks) and preserves legitimate network workflow with 97.20% recall on normal traffic.

Future research directions include:
1. **Hybrid Deep Learning Ensembles**: Combining Convolutional Neural Networks (CNNs) for spatial pattern extraction with Long Short-Term Memory (LSTM) networks to capture sequential time-series dependencies in raw packet streams.
2. **Generative Data Augmentation**: Utilizing Conditional Tabular Generative Adversarial Networks (CTGAN) or Synthetic Minority Over-sampling Technique (SMOTE) to synthetically balance sparse minority classes (U2R, R2L).
3. **Edge Deployment & eBPF**: Porting the inference pipeline to Extended Berkeley Packet Filters (eBPF) within the Linux kernel to execute in-line packet filtering at 100 Gbps line rates.

---

## REFERENCES

[1] M. Ring, S. Wunderlich, D. Scheuring, D. Landes, and A. Hotho, "A survey of network-based intrusion detection data sets," *Computers & Security*, vol. 86, pp. 147–167, 2019.  
[2] N. Moustafa and J. Slay, "UNSW-NB15: a comprehensive data set for network intrusion detection systems," in *Proc. IEEE MilCIS*, 2015, pp. 1–6.  
[3] J. P. Anderson, "Computer security threat monitoring and surveillance," *James P. Anderson Co., Fort Washington, PA, Tech. Rep.*, 1980.  
[4] M. Tavallaee, E. Bagheri, W. Lu, and A. A. Ghorbani, "A detailed analysis of the KDD CUP 99 data set," in *Proc. IEEE CISDA*, 2009, pp. 1–6.  
[5] S. Mukkamala, G. Janoski, and A. Sung, "Intrusion detection using support vector machines," in *Proc. IEEE IJCNN*, vol. 3, 2002, pp. 1702–1707.  
[6] N. Shone, T. N. Ngoc, V. D. Phai, and Q. Shi, "A deep learning approach to network intrusion detection," *IEEE Trans. Emerging Topics Comput. Intell.*, vol. 2, no. 1, pp. 41–50, 2018.  
[7] L. Breiman, "Random forests," *Machine Learning*, vol. 45, no. 1, pp. 5–32, 2001.  
[8] A. A. Aburomman and M. B. I. Reaz, "A survey of intrusion detection systems based on ensemble and hybrid classifiers," *Computers & Security*, vol. 65, pp. 135–152, 2017.  
[9] I. H. Sarker, "Cyberlearning: Deep learning for cybersecurity data science and intelligent cyber defense," *Machine Learning and Knowledge Extraction*, vol. 3, no. 3, pp. 696–710, 2021.  
[10] V. Kumar, "Intelligent network intrusion detection systems: A review of machine learning approaches," *IEEE Access*, vol. 10, pp. 12015–12034, 2022.

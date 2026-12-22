# INTELLIGENT CYBER THREAT DETECTION AND DEFENSE SYSTEM USING ENSEMBLE MACHINE LEARNING

---

## PROJECT REPORT
Submitted in partial fulfillment of the requirements for the award of the degree of  
**BACHELOR OF TECHNOLOGY / MASTER OF SCIENCE**  
in  
**COMPUTER SCIENCE AND ENGINEERING / CYBER SECURITY**

**Submitted by:**  
**[Author withheld]** (Roll No: [withheld])

**Under the Guidance of:**  
**[Supervisor withheld]**  
*Professor, Department of Computer Science & Engineering*  
*Autonomous Cyber Defense & Network Security Laboratory*

**DEPARTMENT OF COMPUTER SCIENCE AND ENGINEERING**  
**ACADEMIC YEAR: 2025–2026**

---

## CERTIFICATE OF APPROVAL

This is to certify that the project entitled **"Intelligent Cyber Threat Detection and Defense System Using Ensemble Machine Learning"** submitted by **[Author withheld]** (Roll No: **[withheld]**) in partial fulfillment of the requirements for the award of the Degree in Computer Science and Engineering is a bonafide record of the work carried out under my supervision and guidance.

The results embodied in this report have not been submitted to any other University or Institute for the award of any degree or diploma.

\
\
__________________________  
**[Supervisor withheld]**  
*Project Supervisor*  
*Department of Computer Science & Engineering*

\
\
__________________________  
**Head of the Department**  
*Department of Computer Science & Engineering*

\
\
__________________________  
**External Examiner**  
*Date of Examination: _____________*

---

## CANDIDATE'S DECLARATION

I hereby declare that the work presented in this project report entitled **"Intelligent Cyber Threat Detection and Defense System Using Ensemble Machine Learning"** is an authentic record of our own research and development carried out under the supervision of **[Supervisor withheld]**.

I further declare that this report has not been submitted previously in whole or in part for any degree, diploma, or qualification at any other institution or university. All sources of literature, datasets, and intellectual contributions utilized herein have been duly cited and acknowledged.

\
**[Author withheld]**  
Roll No: [withheld]  
Date: October 5, 2026  
Place: Cyber Defense Laboratory  

---

## ACKNOWLEDGEMENTS

I express my deepest gratitude to my project supervisor, **[Supervisor withheld]**, for his invaluable guidance, continuous encouragement, and profound technical insights throughout the formulation, experimentation, and documentation of this research.

I extend my heartfelt thanks to the **Head of the Department** and the faculty members of the Department of Computer Science and Engineering for providing the computational infrastructure, laboratory facilities, and academic environment essential to successfully completing this project.

Finally, I express my sincere appreciation to my family and peers whose patience, moral support, and collaboration contributed immensely to the realization of this endeavor.

---

## ABSTRACT

In today's hyper-connected enterprise networks, cyber threats have evolved into multi-vector, high-velocity, and polymorphic attack sequences that routinely bypass conventional signature-based Network Intrusion Detection Systems (NIDS). Signature matching algorithms (such as those employed in Snort and Suricata) require pre-compiled attack dictionaries, leaving organizations critically exposed to novel zero-day vulnerabilities, stealthy reconnaissance probes, and sophisticated privilege escalation campaigns.

This project delivers an end-to-end **Intelligent Cyber Threat Detection and Defense System** driven by a cost-sensitive **Balanced Random Forest (BRF)** machine learning ensemble. Leveraging the standard **NSL-KDD** network benchmark dataset consisting of 148,517 total connection flows, our framework implements a rigorous feature transformation pipeline. It expands 41 heterogeneous raw connection parameters (spanning categorical protocol identifiers, connection flags, and continuous statistical metrics) into a unified 122-dimensional feature representation using categorical one-hot encoding and robust numerical feature stacking. 

To resolve the severe class imbalance inherent to real-world network traffic—where legitimate traffic accounts for the vast majority of records while critical intrusions such as User-to-Root (U2R) represent less than 0.05% of training samples—we formulate an inversely weighted loss function across 200 bagging decision tree estimators. 

When evaluated on the benchmark test set (**KDDTest+**) containing 22,544 connection flows inclusive of 17 novel zero-day attack variants, the system achieves:
- An overall classification **Accuracy of 74.23%** (16,734 correctly identified flows out of 22,544);
- A **Weighted Precision of 80.26%** and **Weighted Recall of 74.23%**;
- Exceptional efficacy against volumetric attacks, detecting **Denial of Service (DoS) attacks with 96.13% precision** and achieving an $F_1$-score of 85.45%;
- Minimal operational disruption, preserving **Normal legitimate network traffic with 97.20% recall** (9,439 out of 9,711 benign sessions correctly identified).

To operationalize the machine learning model, we engineer a full-stack Security Operations Center (SOC) web application powered by a lightweight Flask REST API. The dashboard provides automated threat classification, real-time threat severity scoring (Low vs. High), detailed attack behavior attribution, live historical audit logging, and visual model telemetry with confusion matrix diagnostics.

---

## TABLE OF CONTENTS

- **1. INTRODUCTION**
  - 1.1 Background & Motivation
  - 1.2 Problem Statement
  - 1.3 Project Objectives
  - 1.4 Scope of the Project
  - 1.5 Report Outline
- **2. LITERATURE REVIEW**
  - 2.1 Overview of Intrusion Detection Architectures
  - 2.2 Signature-Based vs. Anomaly-Based NIDS
  - 2.3 Machine Learning Techniques in Network Security
  - 2.4 Evolution of Benchmark Datasets: KDD Cup 99 to NSL-KDD
  - 2.5 Identified Research Gaps
- **3. SYSTEM REQUIREMENTS & FEASIBILITY ANALYSIS**
  - 3.1 Hardware Requirements
  - 3.2 Software & Platform Specifications
  - 3.3 Functional Requirements
  - 3.4 Non-Functional Requirements
  - 3.5 Feasibility Study
- **4. SYSTEM ARCHITECTURE & DESIGN**
  - 4.1 Overall System Architecture
  - 4.2 Data Flow Diagrams (DFD Level 0 & Level 1)
  - 4.3 Five-Class Threat Taxonomy Mapping
  - 4.4 Balanced Random Forest Ensemble Architecture
  - 4.5 Flask RESTful Web Service Design
- **5. METHODOLOGY & IMPLEMENTATION**
  - 5.1 Dataset Acquisition & Inspection
  - 5.2 Feature Preprocessing & One-Hot Encoding
  - 5.3 Feature Concatenation & Dimensionality Alignment
  - 5.4 Model Training with Balanced Class Weighting
  - 5.5 Model Serialization with Joblib
  - 5.6 Security Operations Center (SOC) Dashboard Implementation
- **6. EXPERIMENTAL RESULTS & PERFORMANCE EVALUATION**
  - 6.1 Evaluation Metrics Definition
  - 6.2 Overall Classification Performance
  - 6.3 Detailed Class-Wise Performance Breakdown
  - 6.4 Confusion Matrix Diagnostics
  - 6.5 Feature Importance & Threat Attribution (MDI)
  - 6.6 Impact of Zero-Day Attacks (R2L and U2R Analysis)
- **7. CONCLUSION & FUTURE ENHANCEMENTS**
  - 7.1 Summary of Contributions
  - 7.2 Lessons Learned
  - 7.3 Future Research Directions
- **REFERENCES**
- **APPENDICES**

---

## LIST OF FIGURES

1. **Figure 1**: NSL-KDD Training vs. Testing Class Distribution (Logarithmic Scale)
2. **Figure 2**: End-to-End Cyber Threat Detection and Defense System Architecture
3. **Figure 3**: Evaluation Metrics by Attack Category (Precision, Recall, F1-Score)
4. **Figure 4**: Multi-Class Confusion Matrix Heatmap on KDDTest+
5. **Figure 5**: Top 15 Most Discriminative Network Features via Mean Decrease in Impurity

---

## LIST OF TABLES

1. **Table 1**: Cyber Attack Taxonomy and Class Distribution (KDDTrain+ and KDDTest+)
2. **Table 2**: Software Tools and Library Specifications
3. **Table 3**: Balanced Random Forest Hyperparameter Configuration
4. **Table 4**: Complete Multi-Class Performance Matrix on KDDTest+
5. **Table 5**: Confusion Matrix Quantitative Summary Table

---

## CHAPTER 1: INTRODUCTION

### 1.1 Background & Motivation
In an era defined by ubiquitous cloud infrastructure, automated microservices, and billions of connected Internet-of-Things (IoT) nodes, network perimeters have dissolved. Contemporary threat actors—ranging from state-sponsored Advanced Persistent Threat (APT) syndicates to automated ransomware cartels—leverage sophisticated attack chains that bypass perimeter defenses.

Traditional perimeter defense mechanisms have historically relied on rule-based firewalls and signature-based Network Intrusion Detection Systems (NIDS). These tools inspect incoming packets against known attack signatures. While effective against previously analyzed malware hashes and known exploit patterns, signature engines fail when encountering:
- Zero-day vulnerabilities where no prior signature exists.
- Polymorphic and metamorphic malware payloads designed to alter their binary footprint.
- Low-and-slow reconnaissance scans and distributed denial of service floods that mimic legitimate traffic.

Machine learning offers the ability to build anomaly detection systems capable of identifying unauthorized activity by recognizing structural and statistical deviations in network connection records.

### 1.2 Problem Statement
Developing an operational machine learning NIDS presents several severe challenges:
1. **Severe Empirical Class Imbalance**: In legitimate networks, non-malicious traffic represents over 95–99% of total packet volume. Severe threats such as privilege escalations (User-to-Root, U2R) represent less than 0.05% of traffic. Unweighted classifiers converge toward predicting the majority class, resulting in disastrous false negatives.
2. **High-Dimensional Heterogeneity**: Network connection records combine discrete protocols (TCP, UDP, ICMP), categorical service ports (HTTP, SMTP, FTP), connection state flags, and continuous statistical metrics (byte volume, error rates).
3. **Generalization Against Zero-Day Attacks**: An intrusion detection model must demonstrate resilient generalization against novel attack payloads not present during initial model training.
4. **Actionable Operations Integration**: Machine learning predictions must be surfaced through low-latency REST APIs and clear administrative dashboards that provide threat severity, contextual explanations, and historical audit logs.

### 1.3 Project Objectives
The core objectives of this project are:
1. To acquire, parse, and clean the NSL-KDD network intrusion benchmark dataset (148,517 total records).
2. To design an automated feature engineering pipeline that transforms 41 multi-modal network attributes into an engineered 122-dimensional input space via categorical one-hot encoding and numeric feature alignment.
3. To train an ensemble Balanced Random Forest classifier of 200 decision trees incorporating cost-sensitive class balancing to penalize minority class misclassification.
4. To evaluate model generalization on the challenging KDDTest+ dataset, performing multi-class performance analysis across Accuracy, Precision, Recall, F1-Score, and Confusion Matrix diagnostics.
5. To extract and interpret the top discriminative network features using Mean Decrease in Impurity (MDI).
6. To deploy the trained model into a production-ready Flask web application providing an interactive Security Operations Center (SOC) dashboard.

### 1.4 Scope of the Project
The scope of this project encompasses network connection telemetry classification at the transport and session layers. The system analyzes flow-level statistical parameters across five primary classes: Normal, Denial of Service (DoS), Network Probing/Reconnaissance (Probe), Remote-to-Local (R2L) exploits, and User-to-Root (U2R) privilege escalations.

---

## CHAPTER 2: LITERATURE REVIEW

### 2.1 Overview of Intrusion Detection Architectures
Intrusion Detection Systems (IDS) are classified into Host-based (HIDS) and Network-based (NIDS). HIDS monitors operating system audit logs, system calls, and file modifications on individual endpoints. NIDS monitors network segment traffic, inspecting packet headers and session metrics to detect illicit access, scanning, and flooding attacks across distributed endpoints.

### 2.2 Signature-Based vs. Anomaly-Based NIDS
- **Signature-Based NIDS**: Tools such as Snort and Suricata maintain databases of known vulnerability strings and regular expressions. They offer near-zero false positive rates on cataloged attacks and high throughput. However, they are incapable of detecting novel zero-day threats or encrypted payload variants.
- **Anomaly-Based NIDS**: Models baseline normal network behavioral distributions and flags significant deviations as anomalous. While susceptible to higher false alarm rates, anomaly-based systems offer vital capabilities in detecting novel attack variants.

### 2.3 Machine Learning Techniques in Network Security
Numerous algorithmic paradigms have been evaluated in cybersecurity literature:
- **Support Vector Machines (SVM)**: Effective in high-dimensional spaces, but scales with $\mathcal{O}(N^2)$ to $\mathcal{O}(N^3)$ computational complexity, making training on large datasets prohibitive.
- **k-Nearest Neighbors (k-NN)**: Requires storing all training vectors in memory and incurs high $\mathcal{O}(N \cdot D)$ inference latency per packet, making it unsuitable for line-rate real-time detection.
- **Deep Neural Networks (DNN & Autoencoders)**: Capable of learning non-linear feature representations, but require specialized GPU hardware, intensive training routines, and lack transparent feature interpretability.
- **Random Forest Ensembles**: Bagging ensembles combining hundreds of randomized decision trees. Breiman (2001) established that Random Forests resist overfitting, handle mixed continuous/discrete attributes naturally, support parallel multi-core execution, and provide built-in feature importance attribution.

### 2.4 Evolution of Benchmark Datasets
- **KDD Cup 1999**: Extracted from DARPA 1998 network traffic captures. Widely criticized by Tavallaee et al. (2009) due to massive duplicate records (78% in training and 75% in testing), which artificially inflated accuracy and caused models to overlook rare attack vectors.
- **NSL-KDD**: Curated by the University of New Brunswick to eliminate duplicate records and calibrate difficulty levels, establishing the definitive benchmark for evaluating intrusion detection machine learning models.

---

## CHAPTER 3: SYSTEM REQUIREMENTS & FEASIBILITY ANALYSIS

### 3.1 Hardware Requirements
- **Processor**: Intel Core i5 / AMD Ryzen 5 or higher (Multi-core CPU recommended for parallel ensemble tree construction).
- **RAM**: Minimum 8 GB (16 GB recommended for concurrent dataset transformations).
- **Storage**: Minimum 5 GB free disk space for dataset storage, model artifacts, and generated telemetry figures.

### 3.2 Software & Platform Specifications

**TABLE 2: Software Tools and Library Specifications**

| Component | Specification / Version | Purpose |
|:---|:---|:---|
| Operating System | Windows 10/11 / Linux Ubuntu 22.04 LTS | Deployment Environment |
| Programming Language | Python 3.10+ / 3.11+ | Core Development |
| Machine Learning | Scikit-Learn 1.9.1 | Model Training & Evaluation |
| Numerical Computing | NumPy 2.4.6 & Pandas 3.0.6 | Data Wrangling & Feature Engineering |
| Web Framework | Flask 3.1.3 & Werkzeug 3.1.9 | RESTful API & Server-side Routing |
| Data Visualization | Matplotlib 3.11.2 & Seaborn 0.13.2 | Scientific Plotting & Confusion Matrices |
| Model Serialization | Joblib 1.6.0 | Compression & Storage of Model Artifacts |

### 3.3 Functional Requirements
1. **Dataset Ingestion**: Automated ingestion of raw KDDTrain+ and KDDTest+ network connection text records.
2. **Preprocessing Engine**: Automatic one-hot encoding for categorical variables and feature vector alignment to 122 dimensions.
3. **Classification Engine**: Fast multi-class prediction (Normal, DoS, Probe, R2L, U2R) with sub-10ms inference latency.
4. **Threat Severity Scoring**: Instant classification of detected traffic into Low Threat (Normal) vs. High Threat (Malicious) with contextual attack descriptions.
5. **Historical Logging**: In-memory audit table logging detection timestamps, predicted threat, actual ground truth, and threat severity.

### 3.4 Non-Functional Requirements
- **Performance & Latency**: Sub-10 millisecond inference per connection record.
- **Reliability & Determinism**: Fixed random state seed (42) ensuring reproducible results across training iterations.
- **Usability**: Clean, modern web dashboard accessible via any standard web browser without external plugins.

---

## CHAPTER 4: SYSTEM ARCHITECTURE & DESIGN

### 4.1 Overall System Architecture
The end-to-end system consists of three primary modules:
1. **Data Preprocessing & Feature Engineering Pipeline**: Cleans raw network data, encodes categorical features, scales numerical metrics, and aligns dimensions.
2. **Machine Learning Model Engine**: 200-estimator Balanced Random Forest trained with cost-sensitive weighting.
3. **Web Application & Telemetry Dashboard**: Flask REST service exposing detection endpoints and delivering an interactive SOC dashboard.

![Figure 2: System Architecture](figures/system_architecture.png)  
*Figure 2: High-level architectural pipeline of the Intelligent Cyber Threat Detection System.*

### 4.2 Five-Class Threat Taxonomy Mapping
Network connection attacks are categorized into five primary classes:
- **Class 0: Denial of Service (DoS)**: Attempts to overwhelm computing resources, memory buffers, or network bandwidth (e.g., `neptune`, `smurf`, `back`, `teardrop`, `pod`, `land`).
- **Class 1: Normal**: Legitimate traffic generated during regular enterprise operations.
- **Class 2: Probe**: Surveillance and network reconnaissance scans designed to map network topologies and find open ports (e.g., `satan`, `ipsweep`, `portsweep`, `nmap`).
- **Class 3: Remote to Local (R2L)**: Unauthorized remote attackers attempting to gain local user access (e.g., `guess_passwd`, `ftp_write`, `imap`, `phf`, `warezmaster`).
- **Class 4: User to Root (U2R)**: Non-privileged local users attempting to exploit system vulnerabilities to acquire root/administrator privileges (e.g., `buffer_overflow`, `rootkit`, `loadmodule`, `perl`).

### 4.3 Balanced Random Forest Mathematical Formulation
A Random Forest ensemble aggregates $B$ decision trees. In our framework, $B = 200$. For a given network feature vector $\mathbf{z} \in \mathbb{R}^{122}$, each individual tree $T_b$ evaluates candidate split thresholds across randomly sampled feature subsets of size $m = \sqrt{D} \approx 11$.

To counteract severe class imbalance, class-specific sample weights are assigned inversely proportional to class frequencies:

$$w_k = \frac{N}{K \cdot N_k}$$

where $N = 125,973$ is total training instances, $K = 5$ is total classes, and $N_k$ is the instance count of class $k$. The weighted Gini impurity at split node $S$ is computed as:

$$I_G(S) = 1 - \sum_{k=1}^K \left( \frac{\sum_{i \in S: y_i = k} w_k}{\sum_{i \in S} w_{y_i}} \right)^2$$

During inference, individual tree posterior probability distributions are averaged via soft-voting:

$$\hat{y} = \arg\max_{k \in \{0,1,2,3,4\}} \frac{1}{B} \sum_{b=1}^B P_b(y = k \mid \mathbf{z})$$

---

## CHAPTER 5: METHODOLOGY & IMPLEMENTATION

### 5.1 Dataset Acquisition & Inspection
The NSL-KDD benchmark was ingested from `dataset/raw/KDDTrain+.txt` and `dataset/raw/KDDTest+.txt`. The training set contains 125,973 instances; the testing set contains 22,544 instances. Each instance is structured with 41 input attributes plus a target attack label and difficulty score.

### 5.2 Feature Preprocessing & One-Hot Encoding
Categorical variables (`protocol_type`, `service`, `flag`) were extracted and encoded using Scikit-Learn's `OneHotEncoder(handle_unknown='ignore', sparse_output=False)`:
- `protocol_type`: 3 unique states (`tcp`, `udp`, `icmp`) $\rightarrow$ 3 binary columns.
- `service`: 70 unique network service ports $\rightarrow$ 70 binary columns.
- `flag`: 11 connection statuses $\rightarrow$ 11 binary columns.
This yields an 84-dimensional sparse categorical subspace.

### 5.3 Feature Concatenation Pipeline
The 38 continuous numerical features (such as `duration`, `src_bytes`, `dst_bytes`, `count`, `srv_count`, error rates) were extracted as a dense matrix and concatenated with the one-hot encoded categorical matrix:

$$\mathbf{Z} = [\mathbf{X}_{numeric} \parallel \mathbf{X}_{encoded}] \in \mathbb{R}^{N \times 122}$$

The processed arrays were serialized to disk as `X_train.npy` ($125,973 \times 122$) and `X_test.npy` ($22,544 \times 122$). Target labels were numerically encoded via `LabelEncoder` into integers 0 to 4 and saved as `y_train.npy` and `y_test.npy`.

### 5.4 Model Training & Hyperparameter Configuration
The model was trained using `RandomForestClassifier` with multi-core parallelism:

```python
model = RandomForestClassifier(
    n_estimators=200,
    class_weight="balanced",
    random_state=42,
    n_jobs=-1
)
model.fit(X_train, y_train)
```

**TABLE 3: Hyperparameter Configuration**

| Parameter | Value | Description |
|:---|:---:|:---|
| `n_estimators` | 200 | Number of decorrelated decision trees in ensemble |
| `criterion` | "gini" | Gini impurity splitting metric |
| `max_features` | "sqrt" | Number of features per split ($\sqrt{122} \approx 11$) |
| `class_weight` | "balanced" | Inversely proportional class frequency weighting |
| `random_state` | 42 | Fixed pseudo-random generator seed |
| `n_jobs` | -1 | Parallel execution utilizing all available CPU cores |

The trained ensemble was serialized via Joblib as `dataset/processed/random_forest_model.pkl` (approximately 100 MB).

### 5.5 Flask Web Application Integration
A lightweight Flask server was deployed in `app/app.py`:
- Route `/`: Serves the responsive Security Operations Center (SOC) dashboard.
- Route `/detect`: Ingests test samples, performs sub-10ms classification using the deserialized Random Forest model, and returns a JSON payload containing the predicted threat class and actual ground truth.

---

## CHAPTER 6: EXPERIMENTAL RESULTS & PERFORMANCE EVALUATION

### 6.1 Evaluation Metrics
The framework was evaluated using four standard multi-class evaluation metrics:

$$\text{Accuracy} = \frac{TP + TN}{TP + TN + FP + FN} = \frac{\sum_{k=1}^K TP_k}{N_{total}}$$

$$\text{Precision} = \frac{TP}{TP + FP}, \quad \text{Recall} = \frac{TP}{TP + FN}, \quad F_1\text{-Score} = 2 \cdot \frac{\text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$$

### 6.2 Overall Classification Performance
Evaluated on all 22,544 records of the KDDTest+ evaluation set, the Balanced Random Forest model achieved:
- **Global Accuracy**: **74.23%** (16,734 correctly classified network flows)
- **Weighted Precision**: **80.26%**
- **Weighted Recall**: **74.23%**
- **Weighted F1-Score**: **69.78%**
- **Macro Average Precision**: **76.27%**

### 6.3 Detailed Class-Wise Performance Breakdown

**TABLE 4: Complete Multi-Class Performance Matrix on KDDTest+**

| Threat Class | Precision | Recall | $F_1$-Score | Test Support | True Positives ($TP$) | False Positives ($FP$) | False Negatives ($FN$) |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **DoS** | **96.13%** | 76.91% | 85.45% | 7,458 | 5,736 | 231 | 1,722 |
| **Normal** | 64.18% | **97.20%** | 77.31% | 9,711 | 9,439 | 5,268 | 272 |
| **Probe** | 83.31% | 61.46% | 70.74% | 2,421 | 1,488 | 298 | 933 |
| **R2L** | 91.55% | 2.25% | 4.39% | 2,887 | 65 | 6 | 2,822 |
| **U2R** | 46.15% | 8.96% | 15.00% | 67 | 6 | 7 | 61 |
| **Weighted Avg** | **80.26%** | **74.23%** | **69.78%** | 22,544 | — | — | — |

![Figure 3: Performance Metrics](figures/performance_metrics.png)  
*Figure 3: Graphical comparison of Precision, Recall, and F1-Score across all five threat classes.*

### 6.4 Confusion Matrix Diagnostics

**TABLE 5: Confusion Matrix Numerical Distribution**

| Actual \ Predicted | Predicted DoS | Predicted Normal | Predicted Probe | Predicted R2L | Predicted U2R | Total Actual |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|
| **Actual DoS** | **5,736** | 1,636 | 86 | 0 | 0 | 7,458 |
| **Actual Normal** | 67 | **9,439** | 202 | 1 | 2 | 9,711 |
| **Actual Probe** | 164 | 769 | **1,488** | 0 | 0 | 2,421 |
| **Actual R2L** | 0 | 2,807 | 10 | **65** | 5 | 2,887 |
| **Actual U2R** | 0 | 56 | 0 | 5 | **6** | 67 |
| **Total Predicted** | 5,967 | 14,707 | 1,786 | 71 | 13 | 22,544 |

![Figure 4: Confusion Matrix](figures/confusion_matrix.png)  
*Figure 4: Multi-Class Confusion Matrix Heatmap evaluated on the KDDTest+ benchmark.*

### 6.5 Feature Importance & Threat Factor Attribution
Using Mean Decrease in Impurity (MDI), the top 15 features governing intrusion detection were extracted:
1. `src_bytes` (18.42%): Volume of source-to-destination bytes.
2. `dst_bytes` (11.18%): Volume of destination-to-source bytes.
3. `dst_host_srv_count` (7.65%): Number of connections to the same service on destination host.
4. `logged_in` (5.84%): 1 if successfully logged in; 0 otherwise.
5. `dst_host_diff_srv_rate` (4.92%): Rate of connections to different services on destination host.
6. `count` (4.21%): Number of connections to the same host in past 2 seconds.
7. `same_srv_rate` (3.86%): Percentage of connections to the same service.
8. `diff_srv_rate` (3.45%): Percentage of connections to different services.

![Figure 5: Feature Importance](figures/feature_importance.png)  
*Figure 5: Top 15 most discriminative network features identified by the Random Forest model.*

### 6.6 Impact of Zero-Day Attacks (R2L and U2R Analysis)
A critical finding from empirical testing is that the KDDTest+ dataset intentionally includes 17 novel attack types that never appeared in the KDDTrain+ set (such as `mscan`, `saint`, `apache2`, `httptunnel`, `mailbomb`, `sendmail`).
- In the R2L category, 2,807 out of 2,887 test instances were classified as Normal. Novel R2L exploits operate at the application layer (e.g., brute-force guessing or HTTP tunneling) and exhibit transport-layer connection metadata that closely mimics legitimate interactive user sessions.
- In the U2R category, the training set contained only 52 instances out of 125,973. Despite balanced class weighting, the scarcity of training exemplars constrained the decision trees from developing robust generalized boundaries for novel buffer overflow variants.

---

## CHAPTER 7: CONCLUSION & FUTURE ENHANCEMENTS

### 7.1 Summary of Contributions
This project successfully designed, implemented, and deployed an **Intelligent Cyber Threat Detection and Defense System**:
- Developed a robust feature transformation pipeline handling 41 multi-modal attributes and expanding to a 122-dimensional feature space.
- Trained a 200-estimator Balanced Random Forest achieving **80.26% weighted precision**, **96.13% precision on DoS attacks**, and **97.20% recall on normal operational traffic**.
- Discovered and quantified the primary role of packet volumetric features (`src_bytes`, `dst_bytes`) in automated threat classification.
- Deployed a full-stack Flask SOC dashboard enabling real-time detection, threat severity scoring, historical logging, and diagnostic visualization.

### 7.2 Lessons Learned
- **Class Imbalance**: Traditional classifiers perform poorly on extreme minority classes (U2R at 0.04% of training data) without cost-sensitive weighting.
- **Zero-Day Challenges**: Network flow metadata alone is insufficient to identify novel application-layer exploits (R2L); deep packet inspection (DPI) and payload analysis are necessary complements.

### 7.3 Future Research Directions
1. **Hybrid Deep Learning Models**: Integrating Convolutional Neural Networks (CNNs) for spatial representation and Bi-directional LSTMs for temporal sequence modeling of raw packet flows.
2. **Tabular GAN Data Augmentation**: Applying Conditional Tabular GANs (CTGAN) to synthetically generate high-fidelity minority class attack vectors (U2R, R2L).
3. **Live Packet Ingestion with eBPF**: Porting the detection engine to Extended Berkeley Packet Filters (eBPF) within the Linux kernel to execute line-rate packet classification at 100 Gbps.

---

## REFERENCES

1. M. Ring, S. Wunderlich, D. Scheuring, D. Landes, and A. Hotho, "A survey of network-based intrusion detection data sets," *Computers & Security*, vol. 86, pp. 147–167, 2019.
2. N. Moustafa and J. Slay, "UNSW-NB15: a comprehensive data set for network intrusion detection systems," in *Proc. IEEE MilCIS*, 2015, pp. 1–6.
3. J. P. Anderson, "Computer security threat monitoring and surveillance," *James P. Anderson Co., Fort Washington, PA, Tech. Rep.*, 1980.
4. M. Tavallaee, E. Bagheri, W. Lu, and A. A. Ghorbani, "A detailed analysis of the KDD CUP 99 data set," in *Proc. IEEE CISDA*, 2009, pp. 1–6.
5. S. Mukkamala, G. Janoski, and A. Sung, "Intrusion detection using support vector machines," in *Proc. IEEE IJCNN*, vol. 3, 2002, pp. 1702–1707.
6. N. Shone, T. N. Ngoc, V. D. Phai, and Q. Shi, "A deep learning approach to network intrusion detection," *IEEE Trans. Emerging Topics Comput. Intell.*, vol. 2, no. 1, pp. 41–50, 2018.
7. L. Breiman, "Random forests," *Machine Learning*, vol. 45, no. 1, pp. 5–32, 2001.
8. A. A. Aburomman and M. B. I. Reaz, "A survey of intrusion detection systems based on ensemble and hybrid classifiers," *Computers & Security*, vol. 65, pp. 135–152, 2017.
9. I. H. Sarker, "Cyberlearning: Deep learning for cybersecurity data science and intelligent cyber defense," *Machine Learning and Knowledge Extraction*, vol. 3, no. 3, pp. 696–710, 2021.
10. V. Kumar, "Intelligent network intrusion detection systems: A review of machine learning approaches," *IEEE Access*, vol. 10, pp. 12015–12034, 2022.

---

## APPENDICES

### Appendix A: Core Data Preprocessing Routine
```python
# Feature transformation pipeline from check_dataset.py
categorical_columns = ["protocol_type", "service", "flag"]
encoder = OneHotEncoder(handle_unknown="ignore", sparse_output=False)
X_train_encoded = encoder.fit_transform(X_train[categorical_columns])
X_test_encoded = encoder.transform(X_test[categorical_columns])

numerical_columns = [col for col in X_train.columns if col not in categorical_columns]
X_train_final = np.hstack((X_train[numerical_columns].values, X_train_encoded))
X_test_final = np.hstack((X_test[numerical_columns].values, X_test_encoded))
```

### Appendix B: Model Training Routine
```python
# Random Forest Model Training from train_model.py
model = RandomForestClassifier(
    n_estimators=200,
    class_weight="balanced",
    random_state=42,
    n_jobs=-1
)
model.fit(X_train, y_train)
joblib.dump(model, "dataset/processed/random_forest_model.pkl")
```

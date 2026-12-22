import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
import joblib
from sklearn.metrics import classification_report, confusion_matrix, ConfusionMatrixDisplay
import os
import shutil

os.makedirs("docs/figures", exist_ok=True)
plt.style.use('seaborn-v0_8-whitegrid' if 'seaborn-v0_8-whitegrid' in plt.style.available else 'default')

classes = ['DoS', 'Normal', 'Probe', 'R2L', 'U2R']
train_counts = [45927, 67343, 11656, 995, 52]
test_counts = [7458, 9711, 2421, 2887, 67]

# 1. Class Distribution Figure
fig, ax = plt.subplots(figsize=(8, 4.5), dpi=300)
x = np.arange(len(classes))
width = 0.35

rects1 = ax.bar(x - width/2, train_counts, width, label='Training Set (KDDTrain+)', color='#1f77b4', edgecolor='black', alpha=0.85)
rects2 = ax.bar(x + width/2, test_counts, width, label='Testing Set (KDDTest+)', color='#ff7f0e', edgecolor='black', alpha=0.85)

ax.set_ylabel('Number of Instances (Log Scale)', fontsize=11, fontweight='bold')
ax.set_yscale('log')
ax.set_title('NSL-KDD Class Distribution (Train vs. Test)', fontsize=13, fontweight='bold', pad=12)
ax.set_xticks(x)
ax.set_xticklabels(classes, fontsize=11, fontweight='bold')
ax.legend(frameon=True, fontsize=10)
ax.grid(True, linestyle='--', alpha=0.5, which='both')

for rect in rects1:
    height = rect.get_height()
    ax.annotate(f'{height}',
                xy=(rect.get_x() + rect.get_width() / 2, height),
                xytext=(0, 3), textcoords="offset points",
                ha='center', va='bottom', fontsize=8, rotation=25)

for rect in rects2:
    height = rect.get_height()
    ax.annotate(f'{height}',
                xy=(rect.get_x() + rect.get_width() / 2, height),
                xytext=(0, 3), textcoords="offset points",
                ha='center', va='bottom', fontsize=8, rotation=25)

plt.tight_layout()
plt.savefig("docs/figures/class_distribution.png", dpi=300)
plt.close()
print("Generated class_distribution.png")

# 2. Model Evaluation & Metrics
X_test = np.load("dataset/processed/X_test.npy")
y_test = np.load("dataset/processed/y_test.npy")
model = joblib.load("dataset/processed/random_forest_model.pkl")
y_pred = model.predict(X_test)

precisions = [0.9613, 0.6418, 0.8331, 0.9155, 0.4615]
recalls = [0.7691, 0.9720, 0.6146, 0.0225, 0.0896]
f1s = [0.8545, 0.7731, 0.7074, 0.0439, 0.1500]

fig, ax = plt.subplots(figsize=(9, 4.8), dpi=300)
x = np.arange(len(classes))
width = 0.25

r1 = ax.bar(x - width, [p * 100 for p in precisions], width, label='Precision (%)', color='#2ca02c', alpha=0.85, edgecolor='black')
r2 = ax.bar(x, [r * 100 for r in recalls], width, label='Recall (%)', color='#1f77b4', alpha=0.85, edgecolor='black')
r3 = ax.bar(x + width, [f * 100 for f in f1s], width, label='F1-Score (%)', color='#d62728', alpha=0.85, edgecolor='black')

ax.set_ylabel('Percentage (%)', fontsize=11, fontweight='bold')
ax.set_title('Evaluation Metrics by Attack Category (Random Forest)', fontsize=13, fontweight='bold', pad=12)
ax.set_xticks(x)
ax.set_xticklabels(classes, fontsize=11, fontweight='bold')
ax.set_ylim(0, 115)
ax.legend(frameon=True, fontsize=10, loc='upper right')
ax.grid(True, linestyle='--', alpha=0.5, axis='y')

for rects in [r1, r2, r3]:
    for rect in rects:
        h = rect.get_height()
        ax.annotate(f'{h:.1f}%',
                    xy=(rect.get_x() + rect.get_width() / 2, h),
                    xytext=(0, 2), textcoords="offset points",
                    ha='center', va='bottom', fontsize=7.5, rotation=30)

plt.tight_layout()
plt.savefig("docs/figures/performance_metrics.png", dpi=300)
plt.close()
print("Generated performance_metrics.png")

# 3. High-Res Confusion Matrix with heat colors and annotations
cm = confusion_matrix(y_test, y_pred)
fig, ax = plt.subplots(figsize=(6.5, 5.5), dpi=300)
sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', xticklabels=classes, yticklabels=classes,
            cbar=True, ax=ax, linewidths=0.5, linecolor='gray', annot_kws={"size": 10, "weight": "bold"})
ax.set_title('Random Forest Multi-Class Confusion Matrix', fontsize=12, fontweight='bold', pad=10)
ax.set_xlabel('Predicted Class', fontsize=11, fontweight='bold')
ax.set_ylabel('Actual Class', fontsize=11, fontweight='bold')
plt.tight_layout()
plt.savefig("docs/figures/confusion_matrix.png", dpi=300)
plt.close()
print("Generated confusion_matrix.png")

# 4. Feature Importance Plot
numeric_cols = [
    "duration", "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent", "hot",
    "num_failed_logins", "logged_in", "num_compromised", "root_shell", "su_attempted",
    "num_root", "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate", "dst_host_srv_rerror_rate"
]
# For the 84 encoded features, name them by categorical feature
feat_names = list(numeric_cols) + [f"cat_enc_{i}" for i in range(122 - len(numeric_cols))]

importances = model.feature_importances_
top_indices = np.argsort(importances)[::-1][:15]
top_names = [feat_names[i] for i in top_indices]
top_vals = [importances[i] * 100 for i in top_indices]

fig, ax = plt.subplots(figsize=(8, 5), dpi=300)
y_pos = np.arange(len(top_names))
ax.barh(y_pos, top_vals[::-1], color='#3b528b', edgecolor='black', alpha=0.85)
ax.set_yticks(y_pos)
ax.set_yticklabels(top_names[::-1], fontsize=10, fontweight='bold')
ax.set_xlabel('Relative Importance (%)', fontsize=11, fontweight='bold')
ax.set_title('Top 15 Most Discriminative Features in Random Forest Model', fontsize=12, fontweight='bold', pad=10)
ax.grid(True, linestyle='--', alpha=0.5, axis='x')

for i, v in enumerate(top_vals[::-1]):
    ax.text(v + 0.1, i, f'{v:.2f}%', va='center', fontsize=8.5, fontweight='bold')

plt.tight_layout()
plt.savefig("docs/figures/feature_importance.png", dpi=300)
plt.close()
print("Generated feature_importance.png")

# 5. System Architecture Flow Diagram
fig, ax = plt.subplots(figsize=(10, 4.5), dpi=300)
ax.axis('off')

# Box properties
box_style_data = dict(boxstyle="round,pad=0.5", fc="#e1f5fe", ec="#0288d1", lw=2)
box_style_prep = dict(boxstyle="round,pad=0.5", fc="#fff3e0", ec="#f57c00", lw=2)
box_style_model = dict(boxstyle="round,pad=0.5", fc="#e8f5e9", ec="#388e3c", lw=2)
box_style_eval = dict(boxstyle="round,pad=0.5", fc="#f3e5f5", ec="#7b1fa2", lw=2)
box_style_app = dict(boxstyle="round,pad=0.5", fc="#fce4ec", ec="#c2185b", lw=2)

ax.text(0.1, 0.75, "Raw Network Traffic\nNSL-KDD Dataset\n(148,517 Records,\n41 Features)", ha="center", va="center", bbox=box_style_data, fontsize=9.5, fontweight='bold')
ax.text(0.32, 0.75, "Feature Engineering\n& Preprocessing\n- One-Hot Encoding\n- Attack Mapping (5 Classes)\n- Feature Stacking (122 Dims)", ha="center", va="center", bbox=box_style_prep, fontsize=9.5, fontweight='bold')
ax.text(0.55, 0.75, "Machine Learning Engine\nRandom Forest Ensemble\n- 200 Decision Trees\n- Balanced Class Weights\n- Parallel Gini Splitting", ha="center", va="center", bbox=box_style_model, fontsize=9.5, fontweight='bold')
ax.text(0.78, 0.75, "Threat Classification\nMulti-Class Output:\nNormal, DoS, Probe,\nR2L, U2R", ha="center", va="center", bbox=box_style_eval, fontsize=9.5, fontweight='bold')

# Second row: Flask Deployment & Telemetry
ax.text(0.32, 0.25, "Web Detection Server\nFlask REST API\n- Model Persistence (Joblib)\n- Real-Time Sample Pipeline", ha="center", va="center", bbox=box_style_app, fontsize=9.5, fontweight='bold')
ax.text(0.65, 0.25, "Security Operations Dashboard\nInteractive Web Interface\n- Live Threat Telemetry & Severity\n- Historical Detection Logging\n- Confusion Matrix & Performance Viz", ha="center", va="center", bbox=box_style_app, fontsize=9.5, fontweight='bold')

# Arrows
arrow = dict(arrowstyle="->", lw=2, color="#37474f")
ax.annotate("", xy=(0.21, 0.75), xytext=(0.19, 0.75), arrowprops=arrow)
ax.annotate("", xy=(0.44, 0.75), xytext=(0.43, 0.75), arrowprops=arrow)
ax.annotate("", xy=(0.67, 0.75), xytext=(0.66, 0.75), arrowprops=arrow)

# Downward & bidirectional arrows to Flask
ax.annotate("", xy=(0.32, 0.42), xytext=(0.55, 0.58), arrowprops=dict(arrowstyle="->", lw=2, color="#37474f", connectionstyle="arc3,rad=-0.2"))
ax.annotate("", xy=(0.48, 0.25), xytext=(0.46, 0.25), arrowprops=arrow)

plt.title("Intelligent Cyber Threat Detection & Defense Architecture", fontsize=13, fontweight='bold', pad=15)
plt.tight_layout()
plt.savefig("docs/figures/system_architecture.png", dpi=300)
plt.close()
print("Generated system_architecture.png")

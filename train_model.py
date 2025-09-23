# train_model.py
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import LabelEncoder
import pickle

# --- Dummy training dataset ---
# We craft some simple numeric features and labels.
data = {
    "packet_size": [120, 200, 300, 150, 400, 500, 600, 250, 130, 420],
    "duration":    [1,   2,   2,   1,   3,   3,   4,   2,   1,   3],
    "attack_type": [
        "SQL Injection", "XSS", "Brute Force", "SQL Injection", "XSS",
        "SQL Injection", "Brute Force", "XSS", "SQL Injection", "XSS"
    ]
}
df = pd.DataFrame(data)

# Features and target
X = df[["packet_size", "duration"]]
y = df["attack_type"]

# Encode labels so model predicts numeric class internally, but we'll keep label encoder
le = LabelEncoder()
y_enc = le.fit_transform(y)

# Train a simple classifier
model = LogisticRegression(max_iter=1000)
model.fit(X, y_enc)

# Save both model and label encoder in a single pickle
with open("model.pkl", "wb") as f:
    pickle.dump({"model": model, "label_encoder": le}, f)

print("✅ Trained model saved to model.pkl")
print("Classes:", le.classes_)

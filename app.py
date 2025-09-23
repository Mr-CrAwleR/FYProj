# app.py
from flask import Flask, render_template,Response,jsonify
import sqlite3
import pandas as pd
import plotly.express as px
import plotly.io as pio
import pickle
import os

app = Flask(__name__)

MODEL_PATH = "model.pkl"

# Load model + label encoder; instructive error message if missing
if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError("model.pkl not found. Run `python train_model.py` first to create it.")

with open(MODEL_PATH, "rb") as f:
    saved = pickle.load(f)
model = saved["model"]
label_encoder = saved["label_encoder"]

def get_db_data():
    """Return list of dicts for all rows in attacks table."""
    conn = sqlite3.connect("attacks.db")
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM attacks")
    rows = cur.fetchall()
    conn.close()
    # Convert Row objects to normal dicts (ensures columns are preserved)
    return [dict(r) for r in rows]

@app.route("/")
def index():
    rows = get_db_data()
    if len(rows) == 0:
        # nothing in DB -- create an empty dataframe with expected columns
        df = pd.DataFrame(columns=["id", "source", "packet_size", "duration", "severity", "timestamp"])
    else:
        df = pd.DataFrame(rows)

    # Ensure packet_size and duration exist and are numeric
    for col in ["packet_size", "duration"]:
        if col not in df.columns:
            df[col] = pd.NA
    df["packet_size"] = pd.to_numeric(df["packet_size"], errors="coerce").fillna(0).astype(int)
    df["duration"] = pd.to_numeric(df["duration"], errors="coerce").fillna(0).astype(int)

    # Use the loaded model to predict attack type
    try:
        X = df[["packet_size", "duration"]]
        y_pred_enc = model.predict(X)
        y_pred = label_encoder.inverse_transform(y_pred_enc)
        df["predicted_attack"] = y_pred
    except Exception as e:
        # Fallback: if prediction fails, set nulls and keep going
        df["predicted_attack"] = "N/A"
        print("Warning: model prediction failed:", e)

    # Build bar chart from predicted_attack counts
    attack_counts = df["predicted_attack"].value_counts().reset_index()
    attack_counts.columns = ["Attack", "Count"]
    if attack_counts.empty:
        # create empty plot placeholder
        bar_fig = px.bar(pd.DataFrame({"Attack":[], "Count":[]}), x="Attack", y="Count", title="Predicted Attack Frequency")
    else:
        bar_fig = px.bar(attack_counts, x="Attack", y="Count", title="Predicted Attack Frequency")

    bar_html = pio.to_html(bar_fig, full_html=False)

    # Heatmap: count of events by source vs severity
    heatmap_data = df.groupby(["source", "severity"]).size().reset_index(name="Count")
    if heatmap_data.empty:
        heatmap_fig = px.density_heatmap(pd.DataFrame({"source":[], "severity":[], "Count":[]}), x="source", y="severity", z="Count", title="Attack Sources Heatmap")
    else:
        heatmap_fig = px.density_heatmap(heatmap_data, x="source", y="severity", z="Count", color_continuous_scale="Reds", title="Attack Sources Heatmap")
    heatmap_html = pio.to_html(heatmap_fig, full_html=False)

    # Convert df to records for Jinja rendering
    table_data = df.to_dict(orient="records")
    
    # Timeline chart
    if "timestamp" in df.columns and not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
        timeline_fig = px.scatter(
            df,
            x="timestamp",
            y="predicted_attack",
            color="severity",
            title="Attack Timeline",
            hover_data=["source", "packet_size", "duration"]
        )
        timeline_html = pio.to_html(timeline_fig, full_html=False)
    else:
        timeline_html = "<p>No timeline data available.</p>"

    return render_template("index.html", table_data=table_data, bar_html=bar_html, heatmap_html=heatmap_html, timeline_html=timeline_html)

    
@app.route("/export/csv")
def export_csv():
    rows = get_db_data()
    df = pd.DataFrame(rows)
    if not df.empty:
        X = df[["packet_size", "duration"]]
        df["predicted_attack"] = label_encoder.inverse_transform(model.predict(X))
    csv_data = df.to_csv(index=False)
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=attacks_report.csv"}
    )

@app.route("/export/json")
def export_json():
    rows = get_db_data()
    df = pd.DataFrame(rows)
    if not df.empty:
        X = df[["packet_size", "duration"]]
        df["predicted_attack"] = label_encoder.inverse_transform(model.predict(X))
    return jsonify(df.to_dict(orient="records"))

if __name__ == "__main__":
    app.run(debug=True)

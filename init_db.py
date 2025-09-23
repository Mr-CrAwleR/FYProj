# init_db.py
import sqlite3
from datetime import datetime

conn = sqlite3.connect("attacks.db")
c = conn.cursor()

# Drop + recreate table so repeated runs are clean
c.execute("DROP TABLE IF EXISTS attacks")

c.execute("""
CREATE TABLE attacks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    packet_size INTEGER,
    duration INTEGER,
    severity TEXT NOT NULL,
    timestamp TEXT NOT NULL
)
""")

# sample dummy data (packet_size & duration used by the model)
dummy_data = [
    ("192.168.0.1", 120, 1, "High", "2025-09-15 10:00:00"),
    ("192.168.0.2", 200, 2, "Medium", "2025-09-15 11:00:00"),
    ("10.0.0.5",   300, 2, "Low", "2025-09-15 12:30:00"),
    ("192.168.0.1",150, 1, "High", "2025-09-16 09:15:00"),
    ("10.0.0.8",   400, 3, "Medium", "2025-09-16 10:45:00"),
    ("172.16.0.9", 250, 2, "Low", "2025-09-17 08:10:00"),
    ("10.0.0.5",   600, 4, "Low", "2025-09-17 12:20:00")
]

c.executemany(
    "INSERT INTO attacks (source, packet_size, duration, severity, timestamp) VALUES (?, ?, ?, ?, ?)",
    dummy_data
)

conn.commit()
conn.close()
print("✅ Database initialized with sample data in attacks.db")

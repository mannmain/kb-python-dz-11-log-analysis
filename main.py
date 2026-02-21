import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

raw = pd.read_json("botsv1.json")

df = pd.json_normalize(raw["result"])

print("Всего записей:", len(df))

# WinEventLog
df["EventCode_num"] = pd.to_numeric(df["EventCode"], errors="coerce")

suspicious_ids = [4624, 4625, 4672, 4688, 4689, 4703, 4720, 4728]

win = df[df["EventCode_num"].isin(suspicious_ids)]

top_win = (
    win["EventCode_num"]
    .value_counts()
    .head(10)
    .reset_index()
)
top_win.columns = ["EventID", "Count"]

plt.figure(figsize=(10,5))
sns.barplot(data=top_win, x="EventID", y="Count")
plt.title("Top-10 событий безопасности Windows")
plt.savefig('suspicious_top_10_WinEventLog.png')
plt.show()

# DNS
dns = df[
    df["eventtype"].astype(str).str.contains("dns", case=False, na=False)
].copy()

print("Всего DNS:", len(dns))

# === Подозрительные по тегам ===
dns["eventtype_str"] = dns["eventtype"].astype(str)

dns_suspicious = dns[
    dns["eventtype_str"].str.contains("suspicious|beacon", case=False, na=False)
].copy()

# === Эвристики доменов ===
dns["query_len"] = dns["QueryName"].str.len()
dns["dot_count"] = dns["QueryName"].str.count(r"\.")

dns_anomaly = dns[
    (dns["query_len"] > 25) |
    (dns["dot_count"] > 3)
]

# объединяем всё подозрительное
dns_all_suspicious = pd.concat([dns_suspicious, dns_anomaly]).drop_duplicates(subset=["event_id"])

print("Подозрительных DNS:", len(dns_all_suspicious))

# === Топ доменов ===
top_dns = (
    dns_all_suspicious["QueryName"]
    .value_counts()
    .head(10)
    .reset_index()
)
top_dns.columns = ["Domain", "Count"]

print(top_dns)

# === График ===
plt.figure(figsize=(10,5))
sns.barplot(data=top_dns, x="Count", y="Domain")
plt.title("Подозрительные DNS домены")
plt.savefig('suspicious_dns.png')
plt.show()

print("Всего DNS записей:", len(dns))
print("Подозрительных DNS:", len(dns_suspicious))
import argparse
sqlite3 = __import__('sqlite3')


def detect_signals(db_path):
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    # Ensure alerts table exists
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            timestamp_utc TEXT,
            coin TEXT,
            signal_type TEXT,
            ann_funding REAL,
            delta_funding REAL,
            mark_px REAL,
            oi_usd REAL,
            PRIMARY KEY (timestamp_utc, coin, signal_type)
        )
    """)
    conn.commit()

    # Get the latest two distinct timestamps per coin to compare latest vs immediately preceding
    # We use window functions to rank timestamps descending per coin
    query = """
        WITH ranked AS (
            SELECT 
                timestamp_utc,
                coin,
                ann_funding,
                mark_px,
                oi_usd,
                ROW_NUMBER() OVER (PARTITION BY coin ORDER BY timestamp_utc DESC) as rn
            FROM funding_snapshots
        ),
        compared AS (
            SELECT 
                curr.timestamp_utc,
                curr.coin,
                curr.ann_funding,
                curr.mark_px,
                curr.oi_usd,
                prev.ann_funding as prev_ann_funding,
                prev.mark_px as prev_mark_px,
                (curr.ann_funding - COALESCE(prev.ann_funding, curr.ann_funding)) as delta_funding
            FROM ranked curr
            LEFT JOIN ranked prev ON curr.coin = prev.coin AND prev.rn = curr.rn + 1
            WHERE curr.rn = 1
        )
        SELECT 
            timestamp_utc,
            coin,
            ann_funding,
            delta_funding,
            mark_px,
            oi_usd,
            prev_ann_funding,
            prev_mark_px
        FROM compared
    """

    cursor.execute(query)
    rows = cursor.fetchall()
    conn.close()

    alerts = []
    for row in rows:
        timestamp_utc, coin, ann_funding, delta_funding, mark_px, oi_usd, prev_ann_funding, prev_mark_px = row
        
        # Condition 1: abs(ann_funding) >= 50.0 ("EXTREME_FUNDING")
        if abs(ann_funding) >= 50.0:
            alerts.append((timestamp_utc, coin, "EXTREME_FUNDING", ann_funding, delta_funding, mark_px, oi_usd))

        # Condition 2: abs(ann_funding - prev_ann_funding) >= 25.0 ("FUNDING_SPIKE")
        if prev_ann_funding is not None and abs(ann_funding - prev_ann_funding) >= 25.0:
            alerts.append((timestamp_utc, coin, "FUNDING_SPIKE", ann_funding, delta_funding, mark_px, oi_usd))

        # Condition 3: ann_funding <= -50.0 and mark_px > prev_mark_px ("SHORT_SQUEEZE_SETUP")
        if ann_funding <= -50.0 and prev_mark_px is not None and mark_px > prev_mark_px:
            alerts.append((timestamp_utc, coin, "SHORT_SQUEEZE_SETUP", ann_funding, delta_funding, mark_px, oi_usd))

    return alerts


def save_alerts(db_path, alerts):
    if not alerts:
        return
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.executemany("""
        INSERT OR IGNORE INTO alerts (
            timestamp_utc, coin, signal_type, ann_funding, delta_funding, mark_px, oi_usd
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
    """, alerts)
    conn.commit()
    conn.close()


def main():
    parser = argparse.ArgumentParser(description="HL Funding Signal Engine")
    parser.add_argument("--db", default="hl_funding.db", help="Path to SQLite database")
    parser.add_argument("--limit", type=int, default=10, help="Limit the number of alerts printed to the terminal")
    args = parser.parse_args()

    db_path = args.db
    alerts = detect_signals(db_path)
    save_alerts(db_path, alerts)

    print(f"Detected and saved {len(alerts)} alerts.")
    if alerts:
        print("\n" + "=" * 115)
        header = f"{'TIMESTAMP (UTC)':<20} | {'COIN':<8} | {'SIGNAL TYPE':<22} | {'ANN FUND':<10} | {'DELTA':<8} | {'MARK PX':<10} | {'OI USD':<12}"
        print(header)
        print("=" * 115)
        
        limited_alerts = alerts[:args.limit]
        for a in limited_alerts:
            ts, coin, sig, ann_f, delta_f, px, oi = a
            print(f"{ts:<20} | {coin:<8} | {sig:<22} | {ann_f:<10.2f} | {delta_f:<8.2f} | {px:<10.4f} | {oi:<12.2f}")
        
        if len(alerts) > args.limit:
            print(f"... and {len(alerts) - args.limit} more alerts (use --limit N to show more)")

        print("=" * 115)

        # Summary count by signal type
        counts = {}
        for a in alerts:
            sig = a[2]
            counts[sig] = counts.get(sig, 0) + 1
        
        print("\nSummary Count:")
        for sig, count in counts.items():
            print(f"  - {sig}: {count}")


if __name__ == "__main__":
    main()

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


def evaluate_outcomes(db_path, signal_type_filter=None):
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    # Query alerts and join with funding_snapshots at +1h (+3600s), +4h (+14400s), and +24h (+86400s)
    # using closest timestamp within a +/-15 minute (900 seconds) window via strftime('%s', ...)
    base_query = """
        SELECT 
            a.timestamp_utc,
            a.coin,
            a.signal_type,
            a.mark_px,
            (
                SELECT p.mark_px FROM funding_snapshots p
                WHERE p.coin = a.coin
                  AND abs(strftime('%s', p.timestamp_utc) - (strftime('%s', a.timestamp_utc) + 3600)) <= 900
                ORDER BY abs(strftime('%s', p.timestamp_utc) - (strftime('%s', a.timestamp_utc) + 3600)) ASC
                LIMIT 1
            ) AS px_1h,
            (
                SELECT p.mark_px FROM funding_snapshots p
                WHERE p.coin = a.coin
                  AND abs(strftime('%s', p.timestamp_utc) - (strftime('%s', a.timestamp_utc) + 14400)) <= 900
                ORDER BY abs(strftime('%s', p.timestamp_utc) - (strftime('%s', a.timestamp_utc) + 14400)) ASC
                LIMIT 1
            ) AS px_4h,
            (
                SELECT p.mark_px FROM funding_snapshots p
                WHERE p.coin = a.coin
                  AND abs(strftime('%s', p.timestamp_utc) - (strftime('%s', a.timestamp_utc) + 86400)) <= 900
                ORDER BY abs(strftime('%s', p.timestamp_utc) - (strftime('%s', a.timestamp_utc) + 86400)) ASC
                LIMIT 1
            ) AS px_24h
        FROM alerts a
    """

    if signal_type_filter:
        base_query += " WHERE a.signal_type = ?"
        cursor.execute(base_query, (signal_type_filter,))
    else:
        cursor.execute(base_query)

    rows = cursor.fetchall()
    conn.close()

    results = []
    for row in rows:
        ts, coin, signal_type, entry_px, px_1h, px_4h, px_24h = row
        
        ret_1h = ((px_1h - entry_px) / entry_px * 100.0) if px_1h is not None else None
        ret_4h = ((px_4h - entry_px) / entry_px * 100.0) if px_4h is not None else None
        ret_24h = ((px_24h - entry_px) / entry_px * 100.0) if px_24h is not None else None

        results.append({
            "timestamp_utc": ts,
            "coin": coin,
            "signal_type": signal_type,
            "entry_px": entry_px,
            "ret_1h": ret_1h,
            "ret_4h": ret_4h,
            "ret_24h": ret_24h
        })

    # Group and aggregate by signal_type
    summary = {}
    for r in results:
        sig = r["signal_type"]
        if sig not in summary:
            summary[sig] = {
                "count": 0,
                "sum_1h": 0.0, "count_1h": 0,
                "sum_4h": 0.0, "count_4h": 0,
                "sum_24h": 0.0, "count_24h": 0
            }
        
        summary[sig]["count"] += 1
        if r["ret_1h"] is not None:
            summary[sig]["sum_1h"] += r["ret_1h"]
            summary[sig]["count_1h"] += 1
        if r["ret_4h"] is not None:
            summary[sig]["sum_4h"] += r["ret_4h"]
            summary[sig]["count_4h"] += 1
        if r["ret_24h"] is not None:
            summary[sig]["sum_24h"] += r["ret_24h"]
            summary[sig]["count_24h"] += 1

    print("\n" + "=" * 80)
    print(f"BACKTEST SUMMARY REPORT {f'(Filter: {signal_type_filter})' if signal_type_filter else ''}")
    print("=" * 80)
    header = f"{'SIGNAL TYPE':<22} | {'COUNT':<6} | {'AVG +1H (%)':<12} | {'AVG +4H (%)':<12} | {'AVG +24H (%)':<12}"
    print(header)
    print("-" * 80)

    for sig, data in summary.items():
        cnt = data["count"]
        avg_1h = (data["sum_1h"] / data["count_1h"]) if data["count_1h"] > 0 else float('nan')
        avg_4h = (data["sum_4h"] / data["count_4h"]) if data["count_4h"] > 0 else float('nan')
        avg_24h = (data["sum_24h"] / data["count_24h"]) if data["count_24h"] > 0 else float('nan')

        avg_1h_str = f"{avg_1h:+.2f}%" if data["count_1h"] > 0 else "N/A"
        avg_4h_str = f"{avg_4h:+.2f}%" if data["count_4h"] > 0 else "N/A"
        avg_24h_str = f"{avg_24h:+.2f}%" if data["count_24h"] > 0 else "N/A"

        print(f"{sig:<22} | {cnt:<6} | {avg_1h_str:<12} | {avg_4h_str:<12} | {avg_24h_str:<12}")

    print("=" * 80)


def main():
    parser = argparse.ArgumentParser(description="HL Funding Signal Backtest Engine")
    parser.add_argument("--db", default="hl_funding.db", help="Path to SQLite database")
    parser.add_argument("--signal-type", default=None, help="Optional signal type filter for backtesting")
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
        for a in alerts:
            ts, coin, sig, ann_f, delta_f, px, oi = a
            print(f"{ts:<20} | {coin:<8} | {sig:<22} | {ann_f:<10.2f} | {delta_f:<8.2f} | {px:<10.4f} | {oi:<12.2f}")
        print("=" * 115)

        # Summary count by signal type
        counts = {}
        for a in alerts:
            sig = a[2]
            counts[sig] = counts.get(sig, 0) + 1
        
        print("\nSummary Count:")
        for sig, count in counts.items():
            print(f"  - {sig}: {count}")

        # Run evaluation pass with optional filter cleanly without re-running detect_signals
        evaluate_outcomes(db_path, signal_type_filter=args.signal_type)


if __name__ == "__main__":
    main()

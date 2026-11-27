from datetime import datetime


def write_report(rows, filename="security_scan_report.txt"):
    with open(filename, "w", encoding="utf-8") as f:
        f.write("==============================================\n")
        f.write("   SECURICHECK - CREDENTIAL & LINK SCAN REPORT\n")
        f.write("==============================================\n")
        f.write(f"Created On: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Total Records: {len(rows)}\n")
        f.write("----------------------------------------------\n\n")

        if not rows:
            f.write("No scan records available.\n")
            return

        for r in rows:
            rec_id, checked_at, t_type, t_val, risk, score, details = r
            f.write(f"#{rec_id} | [{risk}] {t_type} | Score: {score} | Time: {checked_at}\n")
            f.write(f"Target : {t_val}\n")
            f.write(f"Reasons: {details}\n\n")
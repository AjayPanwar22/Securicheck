from analyzer import SecurityChecker
from database import ScanDatabase
from report_writer import write_report


def print_result(res):
    print("\n--- Scan Output ---")
    print(f"Type       : {res.target_type}")
    print(f"Target     : {res.target_value}")
    print(f"Risk Level : {res.risk_level}")
    if res.target_type == "PASSWORD":
        print(f"Strength   : {res.score}/100")
    else:
        print(f"Risk Score : {res.score}/100")
    print("Notes      :")
    for item in res.reasons:
        print(f"  - {item}")


def show_menu():
    print("\n======================================")
    print("      SecuriCheck CLI Analyzer        ")
    print("======================================")
    print("1. Check Password Strength")
    print("2. Check Single Phishing / Link URL")
    print("3. Scan URLs from a Text File")
    print("4. View Saved Scan History")
    print("5. Export Report to .txt File")
    print("6. Exit")


def run_app():
    checker = SecurityChecker()
    db = ScanDatabase("securicheck.db")

    while True:
        show_menu()
        choice = input("Choose an option (1-6): ").strip()

        if choice == "1":
            pwd = input("Enter password to test: ")
            if not pwd:
                print("[Warning] Password cannot be empty.")
                continue
            res = checker.check_password(pwd)
            print_result(res)
            db.save_result(res)
            print("[Saved] Result stored in securicheck.db")

        elif choice == "2":
            url = input("Enter URL/link to check: ").strip()
            if not url:
                print("[Warning] URL cannot be empty.")
                continue
            res = checker.check_url(url)
            print_result(res)
            db.save_result(res)
            print("[Saved] Result stored in securicheck.db")

        elif choice == "3":
            file_path = input("Enter file path (e.g., sample_urls.txt): ").strip()
            if not file_path:
                print("[Warning] File path cannot be empty.")
                continue
            try:
                with open(file_path, "r", encoding="utf-8") as f:
                    lines = [line.strip() for line in f if line.strip()]
            except FileNotFoundError:
                print(f"[Error] File not found: {file_path}")
                continue
            except OSError as err:
                print(f"[Error] Could not read file: {err}")
                continue

            if not lines:
                print("[Info] File has no URLs.")
                continue

            for u in lines:
                res = checker.check_url(u)
                print_result(res)
                db.save_result(res)
            print(f"\n[Done] Checked {len(lines)} URL(s) and saved to database.")

        elif choice == "4":
            rows = db.get_all_results()
            if not rows:
                print("[Info] No saved scans yet.")
            else:
                print("\n--- Saved Scan History ---")
                for r in rows:
                    rec_id, checked_at, t_type, t_val, risk, score, details = r
                    print(
                        f"#{rec_id} | {checked_at} | {t_type} | {t_val} | "
                        f"Risk: {risk} ({score}) | {details}"
                    )

        elif choice == "5":
            out_file = input("Enter report filename [security_scan_report.txt]: ").strip()
            if not out_file:
                out_file = "security_scan_report.txt"
            rows = db.get_all_results()
            try:
                write_report(rows, out_file)
                print(f"[Success] Report saved to '{out_file}'.")
            except OSError as err:
                print(f"[Error] Could not write report: {err}")

        elif choice == "6":
            print("Closing SecuriCheck. Goodbye!")
            break

        else:
            print("[Warning] Please enter a number from 1 to 6.")


# ---------------------------------------------------------------------------
# REAL-TIME LOG / LINK FILE CREATOR (Commented out for normal runs)
# Uncomment this block if you want to generate a live file of test links
# on the fly (e.g., live_links.txt) and then scan it in the CLI.
# ---------------------------------------------------------------------------
# import time
# from datetime import datetime
#
# def create_realtime_link_file(filename="live_links.txt", count=4, wait_sec=1):
#     test_links = [
#         "https://www.wikipedia.org",
#         "http://secure-update-account.xyz/login",
#         "http://10.0.0.25/verify-user",
#         "http://bank-login-free-gift.click/claim",
#     ]
#     print(f"Creating real-time test file '{filename}'...")
#     with open(filename, "w", encoding="utf-8") as f:
#         for i in range(count):
#             link = test_links[i % len(test_links)]
#             f.write(link + "\n")
#             f.flush()
#             stamp = datetime.now().strftime("%H:%M:%S")
#             print(f"[{stamp}] Wrote link: {link}")
#             time.sleep(wait_sec)
#     print("Real-time file ready.")
#
# if __name__ == "__main__":
#     create_realtime_link_file("live_links.txt", count=4, wait_sec=1)
#     run_app()
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    run_app()
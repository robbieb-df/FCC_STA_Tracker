"""
FCC STA Tracker
Monitors Special Temporary Authorization applications for:
  - D-Fend Solutions
  - Sentrycs
"""

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
from playwright.sync_api import sync_playwright, TimeoutError
import os
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import re
from bs4 import BeautifulSoup
import time
import ssl


# ============================================================
# CONFIG
# ============================================================

APPLICANTS = [
    "D-Fend Solutions",
    "Sentrycs",
]

SEARCH_URL = "https://apps.fcc.gov/oetcf/els/reports/GenericSearch.cfm"
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 465
GMAIL_ADDRESS = os.getenv("GMAIL_ADDRESS", "")
GMAIL_APP_PASSWORD = os.getenv("GMAIL_APP_PASSWORD", "")

# Per-applicant recipient lists (comma-separated in the secrets)
_recipients_dfend = os.getenv("ALERT_RECIPIENTS_DFEND", "")
_recipients_sentrycs = os.getenv("ALERT_RECIPIENTS_SENTRYCS", "")

RECIPIENTS = {
    "D-Fend Solutions": [r.strip() for r in _recipients_dfend.split(",") if r.strip()],
    "Sentrycs": [r.strip() for r in _recipients_sentrycs.split(",") if r.strip()],
}

# These two globals are set per-applicant inside process_applicant()
APPLICANT_NAME = "D-Fend Solutions"
DB_PATH = Path("sta_tracker.db")


# ============================================================
# DATABASE
# ============================================================

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS applications (
            file_number           TEXT PRIMARY KEY,
            applicant             TEXT,
            status                TEXT,
            call_sign             TEXT,
            receipt_date          TEXT,
            grant_date            TEXT,
            sta_start_date        TEXT,
            sta_expiration_date   TEXT,
            city                  TEXT,
            state                 TEXT,
            application_seq       TEXT,
            purpose_of_operation  TEXT,
            last_seen             TEXT,
            first_seen            TEXT,
            raw_data              TEXT
        )
    """)

    # Safely add any missing columns (works even if the table already exists)
    for col in (
        "city", "state", "application_seq",
        "sta_start_date", "sta_expiration_date",
        "purpose_of_operation"
    ):
        try:
            cur.execute(f"ALTER TABLE applications ADD COLUMN {col} TEXT")
        except sqlite3.OperationalError:
            pass

    cur.execute("""
        CREATE TABLE IF NOT EXISTS run_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_time TEXT,
            records_found INTEGER,
            notes TEXT
        )
    """)

    conn.commit()
    conn.close()
    print(f"Database ready: {DB_PATH.absolute()}")


def load_previous_state() -> dict:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("""
            SELECT * FROM applications
            ORDER BY 
                CASE 
                    WHEN receipt_date = '' OR receipt_date IS NULL THEN '0000-00-00'
                    ELSE substr(receipt_date, 7, 4) || '-' || substr(receipt_date, 1, 2) || '-' || substr(receipt_date, 4, 2)
                END DESC
        """).fetchall()
    conn.close()
    return {row["file_number"]: dict(row) for row in rows}


def save_state(records: list[dict]):
    now = datetime.now(timezone.utc).isoformat()
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    saved_count = 0
    failed = []

    for rec in records:
        file_number = rec.get("file_number")
        if not file_number:
            continue

        try:
            cur.execute("SELECT first_seen FROM applications WHERE file_number = ?", (file_number,))
            existing = cur.fetchone()
            first_seen = existing[0] if existing else now

            cur.execute("""
                INSERT INTO applications (
                    file_number, applicant, status, call_sign,
                    receipt_date, grant_date, sta_start_date, sta_expiration_date,
                    city, state, application_seq, purpose_of_operation,
                    last_seen, first_seen, raw_data
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_number) DO UPDATE SET
                    status = excluded.status,
                    call_sign = excluded.call_sign,
                    receipt_date = excluded.receipt_date,
                    grant_date = excluded.grant_date,
                    sta_start_date = excluded.sta_start_date,
                    sta_expiration_date = excluded.sta_expiration_date,
                    city = CASE WHEN excluded.city IS NOT NULL AND excluded.city <> ''
                            THEN excluded.city
                            ELSE applications.city
                        END,
                    state = CASE WHEN excluded.state IS NOT NULL AND excluded.state <> ''
                             THEN excluded.state
                             ELSE applications.state
                        END,
                    application_seq = excluded.application_seq,
                    purpose_of_operation = CASE
                        WHEN excluded.purpose_of_operation IS NOT NULL AND excluded.purpose_of_operation <> ''
                        THEN excluded.purpose_of_operation
                        ELSE applications.purpose_of_operation
                    END,
                    last_seen = excluded.last_seen,
                    raw_data = excluded.raw_data
            """, (
                file_number,
                rec.get("applicant", APPLICANT_NAME),
                rec.get("status", "Unknown"),
                rec.get("call_sign", ""),
                rec.get("receipt_date", ""),
                rec.get("grant_date", ""),
                rec.get("sta_start_date", ""),
                rec.get("sta_expiration_date", ""),
                rec.get("city", ""),
                rec.get("state", ""),
                rec.get("application_seq", ""),
                rec.get("purpose_of_operation", ""),
                now,
                first_seen,
                json.dumps(rec),
            ))
            saved_count += 1

        except Exception as e:
            failed.append((file_number, str(e)))
            print(f"  ✗ FAILED to save {file_number}: {e}")

    conn.commit()
    conn.close()

    print(f"Saved {saved_count} records.")
    if failed:
        print(f"WARNING: {len(failed)} records failed to save:")
        for fn, err in failed:
            print(f"   {fn}: {err}")


def goto_with_retry(page, url, label, attempts=3):
    """Retry FCC navigation when the page times out."""

    for attempt in range(1, attempts + 1):
        try:
            print(
                f"Opening {label} "
                f"(attempt {attempt}/{attempts})..."
            )

            return page.goto(
                url,
                wait_until="domcontentloaded",
                timeout=90000
            )

        except TimeoutError:
            if attempt == attempts:
                print(f"Failed to open {label} after {attempts} attempts.")
                raise

            delay = attempt * 10
            print(
                f"Navigation timed out. "
                f"Retrying in {delay} seconds..."
            )

            time.sleep(delay)

# ============================================================
# FETCH WITH PLAYWRIGHT
# ============================================================

def fetch_stas(applicant: str = APPLICANT_NAME) -> list[dict]:
    print(f"Launching browser and searching for '{applicant}'...")
    records = []

    with sync_playwright() as p:
        # Use installed Google Chrome rather than bundled Chromium.
        # This is the configuration that successfully loaded the FCC page.
        browser = p.chromium.launch(
            channel="chrome",
            headless=False
        )

        context = browser.new_context()
        page = context.new_page()

        try:
            # ------------------------------------------------
            # STEP 1: Open FCC ELS landing page
            # ------------------------------------------------

            print("1. Opening FCC ELS landing page...")

            landing_response = goto_with_retry(
                page,
                "https://www.fcc.gov/els",
                "FCC ELS landing page"
            )

            print(
                "   Landing page HTTP status:",
                landing_response.status if landing_response else "No response"
            )
            print("   Landing page title:", page.title())

            # ------------------------------------------------
            # STEP 2: Open Generic Search
            # ------------------------------------------------

            print("2. Opening FCC Generic Search page...")

            response = goto_with_retry(
                page,
                SEARCH_URL,
                "FCC Generic Search page"
            )

            print(
                "   HTTP status:",
                response.status if response else "No response"
            )
            print("   Final URL:", page.url)
            print("   Page title:", page.title())

            # Check for HTTP-level access restrictions.
            if response and response.status == 403:
                raise RuntimeError(
                    "FCC returned HTTP 403 Access Denied."
                )

            if response and response.status >= 400:
                raise RuntimeError(
                    f"FCC returned HTTP {response.status}."
                )

            if "Access Denied" in page.title():
                raise RuntimeError(
                    "FCC returned an Access Denied page."
                )

            # ------------------------------------------------
            # STEP 3: Inspect page content
            # ------------------------------------------------

            content = page.locator("body").inner_text()

            print("   Page content:")
            print(content[:1500])

            # Save the search page for diagnostic purposes.
            Path("fcc_search_page.html").write_text(
                page.content(),
                encoding="utf-8"
            )

            print("   Saved fcc_search_page.html")

            # ------------------------------------------------
            # STEP 4: Inspect all input fields
            # ------------------------------------------------

            print("3. Inspecting FCC search form fields...")

            inputs = page.locator("input").evaluate_all("""
                elements => elements.map(el => ({
                    name: el.name,
                    id: el.id,
                    type: el.type,
                    value: el.value
                }))
            """)

            for field in inputs:
                print("   Input:", field)

            # ------------------------------------------------
            # STEP 5: Verify Applicant Name field
            # ------------------------------------------------

            search_field = page.locator(
                'input[name="name_licensee"]'
            )

            field_count = search_field.count()

            print("   Applicant field count:", field_count)

            if field_count == 0:
                raise RuntimeError(
                    "Applicant Name field was not found. "
                    "Check fcc_search_page.html and the printed "
                    "input-field names."
                )

            search_field.fill(applicant)

            print(f"   Entered applicant name: {applicant}")

            # ------------------------------------------------
            # STEP 6: Select STA search criteria
            # ------------------------------------------------

            print("4. Selecting STA search criteria...")

            sta = page.locator(
                'input[name="special_temporary_authority"]'
            )

            if sta.count() == 0:
                raise RuntimeError(
                    "STA checkbox was not found."
                )

            if not sta.is_checked():
                sta.check()

            all_status = page.locator(
                'input[name="all"]'
            )

            if all_status.count() > 0 and all_status.is_checked():
                all_status.uncheck()

            for status_name in ("granted", "pending", "dismissed"):
                status_locator = page.locator(
                    f'input[name="{status_name}"]'
                )

                if status_locator.count() == 0:
                    raise RuntimeError(
                        f"Status checkbox '{status_name}' was not found."
                    )

                if not status_locator.is_checked():
                    status_locator.check()

            records_field = page.locator(
                'input[name="show_records"]'
            )

            if records_field.count() > 0:
                records_field.fill("100")

            # ------------------------------------------------
            # STEP 7: Submit search
            # ------------------------------------------------

            print(
                "5. Submitting search "
                "(Granted + Pending + Dismissed, 100 records)..."
            )

            submit_button = page.locator(
                'input[type="submit"][value="Start Search"]'
            )

            if submit_button.count() == 0:
                raise RuntimeError(
                    "Start Search button was not found."
                )

            with page.expect_navigation(
                wait_until="domcontentloaded",
                timeout=90000
            ):
                submit_button.click()

            print("   Results page loaded.")
            print("   Results URL:", page.url)
            print("   Results title:", page.title())

            # ------------------------------------------------
            # STEP 8: Inspect search results
            # ------------------------------------------------

            html = page.content()

            Path("fcc_last_result.html").write_text(
                html,
                encoding="utf-8"
            )

            print("   Saved fcc_last_result.html")

            soup = BeautifulSoup(html, "html.parser")

            rows = soup.select(
                "tr.rowprimary, tr.rowalternate"
            )

            print(f"6. Found {len(rows)} data rows.")

            if not rows:
                print(
                    "   WARNING: No rows matched the expected "
                    "FCC result-table selectors."
                )

                print("   Available table row classes:")

                for tr in soup.find_all("tr"):
                    print(
                        "   ",
                        tr.get("class"),
                        tr.get_text(" ", strip=True)[:200]
                    )

            # ------------------------------------------------
            # STEP 9: Parse records
            # ------------------------------------------------

            for row in rows:

                cells = [
                    td.get_text(" ", strip=True)
                    for td in row.find_all("td")
                ]

                file_number = None

                for cell in cells:
                    match = re.search(
                        r"\d{4}-EX-[A-Z]{2}-\d{4}",
                        cell
                    )

                    if match:
                        file_number = match.group(0)
                        break

                if not file_number:
                    for a in row.find_all("a", href=True):
                        match = re.search(
                            r"id_file_num=([^&]+)",
                            a["href"]
                        )

                        if match:
                            file_number = match.group(1)
                            break

                if not file_number:
                    continue

                status = "Unknown"

                for cell in reversed(cells):

                    cell_lower = cell.lower()

                    if cell_lower in (
                        "pending",
                        "granted",
                        "denied/dismissed",
                        "expired",
                        "grant expired due to new license",
                        "dismissed"
                    ):
                        status = cell
                        break

                    if "pending" in cell_lower:
                        status = "Pending"
                        break

                    if (
                        "granted" in cell_lower
                        and "expired" not in cell_lower
                    ):
                        status = "Granted"
                        break

                dates = re.findall(
                    r"\d{2}/\d{2}/\d{4}",
                    " ".join(cells)
                )

                receipt_date = dates[0] if dates else ""

                status_date = (
                    dates[-1]
                    if len(dates) > 1
                    else (dates[0] if dates else "")
                )

                application_seq = ""

                for a in row.find_all("a", href=True):

                    match = re.search(
                        r"application_seq=(\d+)",
                        a["href"]
                    )

                    if match:
                        application_seq = match.group(1)
                        break

                record = {
                    "file_number": file_number,
                    "status": status,
                    "applicant": applicant,
                    "call_sign": "",
                    "receipt_date": receipt_date,
                    "grant_date": (
                        status_date
                        if status.lower() == "granted"
                        else ""
                    ),
                    "sta_start_date": "",
                    "sta_expiration_date": "",
                    "city": "",
                    "state": "",
                    "application_seq": application_seq,
                    "purpose_of_operation": "",
                    "raw_row": " | ".join(cells[:12]),
                }

                records.append(record)

            print(
                f"7. Successfully parsed {len(records)} records."
            )

        except Exception as e:

            print(
                f"Error during browser automation: {e}"
            )

            try:
                Path("fcc_error_page.html").write_text(
                    page.content(),
                    encoding="utf-8"
                )
                print("Saved fcc_error_page.html")

            except Exception:
                pass

            raise

        finally:
            browser.close()

    return records


def fetch_sta_details(application_seq: str) -> dict:
    """
    Fetch City, State, Operation Start/End Dates, and Purpose of Operation
    from the STA detail page.
    """

    result = {
        "city": "",
        "state": "",
        "sta_start_date": "",
        "sta_expiration_date": "",
        "purpose_of_operation": "",
    }

    if not application_seq:
        return result

    url = (
        f"https://apps.fcc.gov/oetcf/els/reports/STA_Print.cfm"
        f"?mode=initial&application_seq={application_seq}&RequestTimeout=1000"
    )

    try:
        with sync_playwright() as p:

            browser = p.chromium.launch(
                channel="chrome",
                headless=False
            )

            context = browser.new_context()
            page = context.new_page()

            try:
                response = page.goto(
                    url,
                    wait_until="domcontentloaded",
                    timeout=45000
                )

                if response and response.status >= 400:
                    raise RuntimeError(
                        f"STA detail page returned HTTP {response.status}"
                    )

                if "Access Denied" in page.title():
                    raise RuntimeError(
                        "FCC returned an Access Denied page."
                    )

                # ----- Station Location (City / State) -----

                fieldset_loc = page.locator(
                    'fieldset[title="Station Location"]'
                )

                if fieldset_loc.count() > 0:

                    cells = fieldset_loc.locator(
                        "td"
                    ).all_inner_texts()

                    cleaned = [
                        " ".join(c.split()).strip()
                        for c in cells
                    ]

                    if len(cleaned) >= 3:

                        candidate_city = cleaned[1]
                        candidate_state = cleaned[2]

                        coord_or_freq = (
                            r"(\d+\.\d+|GHz|MHz|°|North\s+\d|"
                            r"South\s+\d|East\s+\d|West\s+\d|"
                            r"Within\s+\d|NAD\s*83)"
                        )

                        if candidate_city and not re.search(
                            coord_or_freq,
                            candidate_city,
                            re.IGNORECASE
                        ):
                            result["city"] = candidate_city

                        if candidate_state and not re.search(
                            coord_or_freq,
                            candidate_state,
                            re.IGNORECASE
                        ):
                            result["state"] = candidate_state

                # ----- Operation Period (Start / End dates) -----

                fieldset_period = page.locator(
                    'fieldset:has(legend:has-text("Requested Period of Operation"))'
                )

                if fieldset_period.count() > 0:

                    rows = fieldset_period.locator("tr")

                    for i in range(rows.count()):

                        cells = rows.nth(i).locator(
                            "td"
                        ).all_inner_texts()

                        cells = [
                            " ".join(c.split()).strip()
                            for c in cells
                        ]

                        if len(cells) >= 2:

                            label = cells[0].lower()
                            value = cells[1]

                            if "operation start date" in label:
                                result["sta_start_date"] = value

                            elif "operation end date" in label:
                                result["sta_expiration_date"] = value

                # ----- Purpose of Operation -----

                fieldset_purpose = page.locator(
                    'fieldset[title="Purpose of Operation"]'
                )

                if fieldset_purpose.count() > 0:

                    raw = fieldset_purpose.inner_text()

                    purpose = re.sub(
                        r"Purpose of Operation\s*|Please explain the purpose of operation:\s*",
                        "",
                        raw,
                        flags=re.IGNORECASE
                    ).strip()

                    result["purpose_of_operation"] = purpose

            finally:
                browser.close()

    except Exception as e:

        print(
            f"   → Error fetching STA details for {application_seq}: {e}"
        )

    return result


# ============================================================
# CHANGE DETECTION + EMAIL
# ============================================================

def detect_changes(old: dict, new_records: list[dict]) -> list[tuple]:
    """
    Detect new applications and Pending → Granted transitions.
    """
    alerts = []
    new_dict = {r["file_number"]: r for r in new_records if r.get("file_number")}

    for fn, rec in new_dict.items():
        if fn not in old:
            alerts.append(("new", rec))
        else:
            old_status = (old[fn].get("status") or "").lower()
            new_status = (rec.get("status") or "").lower()
            if old_status == "pending" and new_status == "granted":
                alerts.append(("granted", rec))

    return alerts



def send_email(subject: str, body: str, recipients: list[str] | None = None) -> bool:
    if recipients is None:
        recipients = []

    if not recipients:
        print("No recipients configured – email not sent.")
        return False

    if not GMAIL_ADDRESS or not GMAIL_APP_PASSWORD:
        print("GMAIL_ADDRESS or GMAIL_APP_PASSWORD is missing – email not sent.")
        return False

    msg = MIMEMultipart()
    msg["From"] = GMAIL_ADDRESS
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain"))

    for attempt in range(1, 4):
        stage = "opening SMTP connection"

        try:
            print(f"Sending email (attempt {attempt}/3)...")
            print(f"SMTP target: {SMTP_SERVER}:{SMTP_PORT}")

            with smtplib.SMTP_SSL(
                    SMTP_SERVER,
                    SMTP_PORT,
                    timeout=30,
                    context=ssl.create_default_context()
            ) as server:
                server.login(GMAIL_ADDRESS, GMAIL_APP_PASSWORD)
                server.send_message(msg)

            print(f"Email sent → {subject}")
            return True

        except smtplib.SMTPAuthenticationError as e:
            print(f"Gmail authentication failed: {e}")
            return False

        except Exception as e:
            print(f"Email attempt {attempt}/3 failed during {stage}: {e}")

            if attempt < 3:
                delay = attempt * 5
                print(f"Retrying in {delay} seconds...")
                time.sleep(delay)

    print("Email delivery failed after 3 attempts.")
    return False

def parse_date(date_str: str):
    """Parse MM/DD/YYYY → datetime object. Returns None if invalid."""
    if not date_str or date_str.strip() in ("", "N/A"):
        return None
    try:
        return datetime.strptime(date_str.strip(), "%m/%d/%Y")
    except ValueError:
        return None


def build_weekly_summary() -> str:
    """Build the weekly summary email body from the database (D-Fend only)."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM applications").fetchall()
    conn.close()

    today = datetime.now(timezone.utc).date()
    one_week_ago = today - timedelta(days=7)
    three_months_from_now = today + timedelta(days=90)

    submitted_last_week = []
    still_pending = []
    granted_last_week = []
    expiring_soon = []

    for row in rows:
        file_number = row["file_number"]
        status = (row["status"] or "").strip()
        city = row["city"] or "N/A"
        state = row["state"] or "N/A"
        receipt = parse_date(row["receipt_date"])
        grant = parse_date(row["grant_date"])
        expiration = parse_date(row["sta_expiration_date"])

        location = f"{city}, {state}"

        if receipt and one_week_ago <= receipt.date() <= today:
            submitted_last_week.append(
                f"  • {file_number} submitted on {row['receipt_date']} for {location}"
            )

        if status.lower() == "pending" and receipt:
            days_pending = (today - receipt.date()).days
            still_pending.append(
                (days_pending, f"  • {file_number} submitted on {row['receipt_date']} for {location} ({days_pending} days since submission)")
            )

        if grant and one_week_ago <= grant.date() <= today:
            days_to_grant = (grant.date() - receipt.date()).days if receipt else "?"
            granted_last_week.append(
                f"  • {file_number} granted on {row['grant_date']}, {days_to_grant} days after submission, for {location} beginning on {row['sta_start_date']}"
            )

        if expiration and today <= expiration.date() <= three_months_from_now:
            days_until = (expiration.date() - today).days
            expiring_soon.append(
                (days_until, f"  • {file_number} expiring on {row['sta_expiration_date']} for {location} ({days_until} days until expiration)")
            )

    still_pending.sort(key=lambda x: x[0], reverse=True)
    expiring_soon.sort(key=lambda x: x[0])

    lines = []
    lines.append("FCC STA Weekly Summary – D-Fend Solutions")
    lines.append("=" * 50)
    lines.append("")

    lines.append(f"STA applications submitted last week: {len(submitted_last_week)}")
    lines.extend(submitted_last_week if submitted_last_week else ["  (none)"])
    lines.append("")

    lines.append(f"STA applications still pending: {len(still_pending)}")
    lines.extend([item[1] for item in still_pending] if still_pending else ["  (none)"])
    lines.append("")

    lines.append(f"STA licenses granted last week: {len(granted_last_week)}")
    lines.extend(granted_last_week if granted_last_week else ["  (none)"])
    lines.append("")

    lines.append(f"STA licenses expiring in the next 3 months: {len(expiring_soon)}")
    lines.extend([item[1] for item in expiring_soon] if expiring_soon else ["  (none)"])
    lines.append("")

    lines.append(f"Report generated: {today.strftime('%Y-%m-%d')}")
    return "\n".join(lines)


def send_weekly_summary_if_monday():
    """Send the weekly summary only on Mondays (D-Fend Solutions only)."""
    now = datetime.now(timezone.utc)

    if now.weekday() == 1:  # Monday
        summary = build_weekly_summary()
        recipients = RECIPIENTS.get("D-Fend Solutions", [])
        sent = send_email(
            subject="FCC STA Weekly Summary – D-Fend Solutions",
            body=summary,
            recipients=recipients,
        )
        if sent:
            print("Weekly summary email sent.")
        else:
            print("Weekly summary email failed to send.")
    else:
        print(f"Not Monday (weekday={now.weekday()}) – skipping weekly summary.")


# ============================================================
# MAIN PROCESSING
# ============================================================

def process_applicant(applicant: str):
    global APPLICANT_NAME, DB_PATH

    # Keep original DB name for D-Fend so history is preserved
    if applicant == "D-Fend Solutions":
        DB_PATH = Path("sta_tracker.db")
    else:
        safe = applicant.lower().replace(" ", "_").replace("-", "_")
        DB_PATH = Path(f"sta_tracker_{safe}.db")

    APPLICANT_NAME = applicant

    print(f"\n---------- Processing: {applicant} ----------")
    print(f"Using database: {DB_PATH}")

    init_db()

    previous = load_previous_state()
    print(f"Loaded {len(previous)} previously known applications.")

    current_records = fetch_stas(applicant)

    # Enrich records with details
    for rec in current_records:
        status_lower = (rec.get("status") or "").lower()
        app_seq = rec.get("application_seq")

        if not app_seq:
            continue
        if status_lower not in ("pending", "granted", "denied/dismissed", "dismissed"):
            continue

        existing = previous.get(rec["file_number"], {})

        needs_location = not existing.get("city") and not existing.get("state")
        needs_dates = not existing.get("sta_start_date") and not existing.get("sta_expiration_date")
        needs_purpose = not existing.get("purpose_of_operation")

        if needs_location or needs_dates or needs_purpose:
            print(f"   Fetching details for seq={app_seq}...")
            details = fetch_sta_details(app_seq)

            rec["city"] = details["city"] or existing.get("city", "")
            rec["state"] = details["state"] or existing.get("state", "")
            rec["sta_start_date"] = details["sta_start_date"] or existing.get("sta_start_date", "")
            rec["sta_expiration_date"] = details["sta_expiration_date"] or existing.get("sta_expiration_date", "")
            rec["purpose_of_operation"] = details["purpose_of_operation"] or existing.get("purpose_of_operation", "")
        else:
            rec["city"] = existing.get("city", "")
            rec["state"] = existing.get("state", "")
            rec["sta_start_date"] = existing.get("sta_start_date", "")
            rec["sta_expiration_date"] = existing.get("sta_expiration_date", "")
            rec["purpose_of_operation"] = existing.get("purpose_of_operation", "")

        print(
            f"   File Number: '{rec['file_number']}' | "
            f"Location: '{rec['city']}', '{rec['state']}' | "
            f"Submitted: '{rec['receipt_date']}' | "
            f"Status: '{rec['status']}' | "
            f"Start: '{rec['sta_start_date']}' | "
            f"End: '{rec['sta_expiration_date']}'"
        )
        if rec.get("purpose_of_operation"):
            print(f"      Purpose: {rec['purpose_of_operation'][:120]}...")

    if not current_records:
        print("No records returned.")
        conn = sqlite3.connect(DB_PATH)
        conn.execute(
            "INSERT INTO run_log (run_time, records_found, notes) VALUES (?, ?, ?)",
            (datetime.now(timezone.utc).isoformat(), 0, "No records")
        )
        conn.commit()
        conn.close()
        return

    alerts = detect_changes(previous, current_records)
    recipients = RECIPIENTS.get(applicant, [])

    for event_type, rec in alerts:
        file_number = rec.get("file_number", "Unknown")
        status = rec.get("status", "Unknown")
        city = rec.get("city") or "N/A"
        state = rec.get("state") or "N/A"
        receipt = rec.get("receipt_date") or "N/A"
        grant_date = rec.get("grant_date") or "N/A"
        app_seq = rec.get("application_seq") or ""
        purpose = rec.get("purpose_of_operation") or "N/A"

        if app_seq:
            detail_link = (
                f"https://apps.fcc.gov/oetcf/els/reports/STA_Print.cfm"
                f"?mode=initial&application_seq={app_seq}&RequestTimeout=1000"
            )
        else:
            detail_link = "https://apps.fcc.gov/oetcf/els/reports/GenericSearch.cfm"

        # Alert policy:
        #   D-Fend Solutions → new + granted
        #   Sentrycs        → new only
        if applicant != "D-Fend Solutions" and event_type != "new":
            continue

        if event_type == "granted":
            subject = f"STA GRANTED: {file_number}"
            body = f"""A Special Temporary Authorization has been GRANTED.

File Number: {file_number}
Status: {status}
Applicant: {applicant}
City: {city}
State: {state}
Receipt Date: {receipt}
Grant Date: {grant_date}
Start Date: {rec.get('sta_start_date', '')}
Expiration Date: {rec.get('sta_expiration_date', '')}

Purpose of Operation:
{purpose}

Direct link to STA details:
{detail_link}
"""
            send_email(subject, body, recipients=recipients)

        elif event_type == "new":
            subject = f"New STA filed: {file_number}"
            body = f"""A new STA application has been detected.

File Number: {file_number}
Status: {status}
Applicant: {applicant}
City: {city}
State: {state}
Receipt Date: {receipt}

Purpose of Operation:
{purpose}

Direct link to STA details:
{detail_link}
"""
            send_email(subject, body, recipients=recipients)

    save_state(current_records)

    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO run_log (run_time, records_found, notes) VALUES (?, ?, ?)",
        (datetime.now(timezone.utc).isoformat(), len(current_records), f"{len(alerts)} alerts")
    )
    conn.commit()
    conn.close()

    # Weekly summary only for D-Fend Solutions (and only on Mondays)
    if applicant == "D-Fend Solutions":
        send_weekly_summary_if_monday()

    print(f"Finished {applicant}: {len(alerts)} alert(s).")


def main():
    print(f"\n=== FCC STA Checker started at {datetime.now()} ===\n")

    for applicant in APPLICANTS:
        process_applicant(applicant)

    print(f"\n=== All applicants finished ===\n")


if __name__ == "__main__":
    main()
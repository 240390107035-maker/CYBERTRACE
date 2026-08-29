from flask import Flask, render_template, request, redirect, url_for, send_file
import json
import os
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet

app = Flask(__name__)

BASE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DATA_DIR = os.path.join(BASE, "data")
REPORT_DIR = os.path.join(BASE, "reports")

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(REPORT_DIR, exist_ok=True)

CASE_FILE = os.path.join(DATA_DIR, "cases.json")


def load_cases():
    if not os.path.exists(CASE_FILE):
        return []

    try:
        with open(CASE_FILE, "r") as file:
            return json.load(file)
    except:
        return []


def save_cases(cases):
    with open(CASE_FILE, "w") as file:
        json.dump(cases, file, indent=4)


def analyze_case(case):
    score = 0
    reasons = []

    incident = case["incident_type"].lower()
    description = case["description"].lower()

    if "brute" in incident:
        score += 30
        reasons.append("Brute-force related incident")

    if "fraud" in incident:
        score += 35
        reasons.append("Fraud-related incident")

    if "phishing" in incident:
        score += 30
        reasons.append("Phishing-related incident")

    if "malware" in incident:
        score += 35
        reasons.append("Malware-related incident")

    if "unauthorized" in incident:
        score += 30
        reasons.append("Unauthorized access incident")

    if case["ip"]:
        score += 10
        reasons.append("Source IP recorded")

    if case["iocs"]:
        score += 15
        reasons.append("IOC associated with case")

    if case["evidence"]:
        score += 10
        reasons.append("Evidence recorded")

    suspicious_words = [
        "multiple",
        "failed",
        "suspicious",
        "unauthorized",
        "unusual"
    ]

    matches = sum(
        1 for word in suspicious_words
        if word in description
    )

    score += min(matches * 5, 20)

    score = min(score, 100)

    if score >= 75:
        severity = "CRITICAL"
    elif score >= 50:
        severity = "HIGH"
    elif score >= 25:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return score, severity, reasons


@app.route("/")
def dashboard():

    cases = load_cases()

    critical = sum(
        1 for c in cases if c["severity"] == "CRITICAL"
    )

    high = sum(
        1 for c in cases if c["severity"] == "HIGH"
    )

    open_cases = sum(
        1 for c in cases if c["status"] != "CLOSED"
    )

    return render_template(
        "dashboard.html",
        cases=cases,
        total=len(cases),
        critical=critical,
        high=high,
        open_cases=open_cases
    )


@app.route("/new-case", methods=["GET", "POST"])
def new_case():

    if request.method == "POST":

        cases = load_cases()

        case_id = request.form["case_id"].strip()

        case = {
            "case_id": case_id,
            "title": request.form["title"],
            "incident_type": request.form["incident_type"],
            "date_time": request.form["date_time"],
            "user": request.form["user"],
            "ip": request.form["ip"],
            "description": request.form["description"],
            "evidence": request.form["evidence"],
            "iocs": request.form["iocs"],
            "findings": request.form["findings"],
            "status": "NEW",
            "analyst": "Security Analyst",
            "created_at": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        }

        score, severity, reasons = analyze_case(case)

        case["risk_score"] = score
        case["severity"] = severity
        case["analysis_reasons"] = reasons

        cases.append(case)
        save_cases(cases)

        return redirect(
            url_for(
                "case_details",
                case_id=case_id
            )
        )

    return render_template("new_case.html")


@app.route("/case/<case_id>")
def case_details(case_id):

    cases = load_cases()

    case = next(
        (
            c for c in cases
            if c["case_id"] == case_id
        ),
        None
    )

    if case is None:
        return "Case not found", 404

    return render_template(
        "case.html",
        case=case
    )


@app.route("/report/<case_id>")
def generate_report(case_id):

    cases = load_cases()

    case = next(
        (
            c for c in cases
            if c["case_id"] == case_id
        ),
        None
    )

    if case is None:
        return "Case not found", 404

    pdf_path = os.path.join(
        REPORT_DIR,
        f"{case_id}_report.pdf"
    )

    styles = getSampleStyleSheet()

    document = SimpleDocTemplate(
        pdf_path,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    story = []

    story.append(
        Paragraph(
            "CYBERTRACE",
            styles["Title"]
        )
    )

    story.append(
        Paragraph(
            "Security Incident Investigation Report",
            styles["Heading2"]
        )
    )

    story.append(Spacer(1, 20))

    data = [
        ["Case ID", case["case_id"]],
        ["Title", case["title"]],
        ["Incident Type", case["incident_type"]],
        ["Date & Time", case["date_time"]],
        ["User", case["user"]],
        ["Source IP", case["ip"]],
        ["Severity", case["severity"]],
        ["Risk Score", f'{case["risk_score"]}/100'],
        ["Status", case["status"]],
        ["Analyst", case["analyst"]]
    ]

    table = Table(
        data,
        colWidths=[140, 350]
    )

    table.setStyle(
        TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("BACKGROUND", (0, 0), (0, -1), colors.lightgrey),
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 7)
        ])
    )

    story.append(table)

    story.append(Spacer(1, 20))

    story.append(
        Paragraph(
            "Incident Description",
            styles["Heading2"]
        )
    )

    story.append(
        Paragraph(
            case["description"],
            styles["BodyText"]
        )
    )

    story.append(Spacer(1, 15))

    story.append(
        Paragraph(
            "Automated Risk Analysis",
            styles["Heading2"]
        )
    )

    for reason in case["analysis_reasons"]:
        story.append(
            Paragraph(
                "• " + reason,
                styles["BodyText"]
            )
        )

    story.append(Spacer(1, 15))

    story.append(
        Paragraph(
            "IOC Information",
            styles["Heading2"]
        )
    )

    story.append(
        Paragraph(
            case["iocs"] or "No IOC recorded.",
            styles["BodyText"]
        )
    )

    story.append(Spacer(1, 15))

    story.append(
        Paragraph(
            "Evidence",
            styles["Heading2"]
        )
    )

    story.append(
        Paragraph(
            case["evidence"] or "No evidence recorded.",
            styles["BodyText"]
        )
    )

    story.append(Spacer(1, 15))

    story.append(
        Paragraph(
            "Investigation Findings",
            styles["Heading2"]
        )
    )

    story.append(
        Paragraph(
            case["findings"] or "No findings recorded.",
            styles["BodyText"]
        )
    )

    story.append(Spacer(1, 25))

    story.append(
        Paragraph(
            "Recommended Action: Review the incident, "
            "validate the associated evidence and indicators, "
            "and follow the organization's incident-response "
            "procedure.",
            styles["BodyText"]
        )
    )

    story.append(Spacer(1, 20))

    story.append(
        Paragraph(
            "Generated by CYBERTRACE",
            styles["BodyText"]
        )
    )

    document.build(story)

    return send_file(
        pdf_path,
        as_attachment=True
    )


if __name__ == "__main__":
    app.run(debug=True)
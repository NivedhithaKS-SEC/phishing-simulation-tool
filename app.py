# ============================================================
# Phishing Simulation & Awareness Tool — Flask Backend
# Nivedhitha KS | Cybersecurity Portfolio
# Generates phishing email templates for security awareness
# training. Shows red flags, risk scoring, and defence tips.
# ============================================================

from flask import Flask, render_template, jsonify, request
import datetime
import os

app = Flask(__name__)

# ── Phishing Template Library ─────────────────────────────────

TEMPLATES = [
    {
        "id": "T001",
        "category": "IT Fraud",
        "technique": "Urgency + Authority",
        "difficulty": "EASY",
        "from_display": "IT Security Team",
        "from_email": "itsupport@companyname-helpdesk.net",
        "to": "employee@targetcompany.com",
        "subject": "URGENT: Your account will be disabled in 24 hours — Action required",
        "body": """Dear Employee,

Our security systems have detected unusual activity on your account.

To prevent your account from being SUSPENDED, you must verify your credentials immediately using the link below:

[ VERIFY MY ACCOUNT NOW → http://company-accounts-verify.xyz/login ]

Failure to verify within 24 HOURS will result in permanent account lockout.

— IT Security Operations
Corporate IT Department
Help Desk: +91-800-XXX-XXXX""",
        "red_flags": [
            {"flag": "Sender domain mismatch", "detail": "From: itsupport@companyname-helpdesk.net — not your company's actual domain. Real IT teams send from @yourcompany.com."},
            {"flag": "Artificial urgency", "detail": "'URGENT', '24 HOURS', 'SUSPENDED' — urgency is the most common phishing manipulation tactic. Real IT teams give reasonable notice."},
            {"flag": "Suspicious link domain", "detail": "company-accounts-verify.xyz — .xyz is a high-risk TLD. The word 'verify' in the URL is a classic phishing pattern."},
            {"flag": "Vague threat", "detail": "'Unusual activity detected' with no specifics — used to create panic without giving the victim time to verify the claim."},
            {"flag": "Generic greeting", "detail": "'Dear Employee' instead of your actual name — bulk phishing emails rarely personalise the greeting."},
        ],
        "risk_score": 85,
        "technique_detail": "This template exploits two psychological triggers: Authority (IT Department) and Urgency (24-hour deadline). Combined, these bypass rational thinking — the victim acts before verifying.",
        "real_world_example": "This pattern was used in the 2022 Uber breach — an attacker sent fake IT support messages via WhatsApp to a contractor, eventually obtaining VPN credentials.",
        "defence_tips": [
            "Always verify IT requests by calling the IT helpdesk directly — not the number in the email",
            "Hover over links — the real URL appears in the browser status bar",
            "Real IT teams never demand password verification by email",
            "Check sender domain: support@company.com ≠ support@company-helpdesk.net"
        ]
    },
    {
        "id": "T002",
        "category": "CEO Fraud (BEC)",
        "technique": "Impersonation + Confidentiality",
        "difficulty": "HARD",
        "from_display": "Rajesh Kumar (CEO)",
        "from_email": "rajesh.kumar@company-corp.co",
        "to": "finance@targetcompany.com",
        "subject": "Confidential — Wire transfer needed today",
        "body": """Hi,

I'm in a board meeting and can't take calls. I need you to process an urgent wire transfer of ₹45,00,000 to a new vendor before close of business today.

This is time-sensitive and must be handled confidentially — do not discuss with others until the transfer is complete.

Vendor details:
Bank: HDFC Bank
Account: XXXXXXXXXX
IFSC: HDFC0001234
Beneficiary: Global Tech Solutions Pvt Ltd

Please confirm once done. I'll explain everything after the meeting.

Regards,
Rajesh Kumar
CEO""",
        "red_flags": [
            {"flag": "Domain lookalike", "detail": "company-corp.co vs company.com — .co is commonly used to spoof .com domains. One character difference, easy to miss."},
            {"flag": "Confidentiality demand", "detail": "'Do not discuss with others' — designed to prevent the employee from verifying the request through normal channels."},
            {"flag": "Unavailability excuse", "detail": "'In a board meeting, can't take calls' — prevents the victim from calling to verify. Always verify large transfers by phone."},
            {"flag": "Extreme urgency", "detail": "'Before close of business today' — creates pressure to skip verification procedures."},
            {"flag": "Unusual request channel", "detail": "CEOs don't authorise wire transfers via email. Large transfers require multi-person approval workflows."},
        ],
        "risk_score": 72,
        "technique_detail": "Business Email Compromise (BEC) is the most financially damaging cybercrime — FBI reports $2.7 billion lost in 2022. It targets finance teams by impersonating executives. The confidentiality demand is the critical element — it isolates the victim.",
        "real_world_example": "In 2019, Toyota Boshoku lost $37 million to a BEC attack using this exact pattern — fake executive email requesting urgent wire transfer to a new account.",
        "defence_tips": [
            "Implement dual-control for all wire transfers above a threshold — two people must approve",
            "Call back the executive on a KNOWN number (not from the email) to verify all financial requests",
            "Train finance teams specifically on BEC — they are the primary target",
            "Enable DMARC on your domain to prevent email spoofing"
        ]
    },
    {
        "id": "T003",
        "category": "HR Data Harvest",
        "technique": "Legitimacy + Trust",
        "difficulty": "MEDIUM",
        "from_display": "HR Team — Annual Update",
        "from_email": "hr.update@hrportal-employee.com",
        "to": "employee@targetcompany.com",
        "subject": "Action Required: Update your salary and bank details for FY2026",
        "body": """Dear Team Member,

As part of our annual employee data verification process, all staff must update their details in our HR portal by March 31st.

Please update the following information:
✓ Current bank account details (for salary transfer)
✓ PAN number
✓ Aadhaar number
✓ Emergency contact

UPDATE MY DETAILS → http://hrportal-employeeupdate.com/login/verify

NOTE: Employees who do not complete this by the deadline will experience a delay in their March salary.

Warm regards,
Human Resources Department""",
        "red_flags": [
            {"flag": "Requests Aadhaar/PAN", "detail": "Your real HR system already has this data. Any system asking you to re-enter PAN/Aadhaar via email link is a red flag."},
            {"flag": "Fake HR portal domain", "detail": "hrportal-employeeupdate.com — not your company's domain. Real HR portals are always on your company domain or a known HRMS like Darwinbox, Keka."},
            {"flag": "Financial threat", "detail": "'Delay in salary' — financial threats are highly effective because they trigger immediate anxiety and compliance."},
            {"flag": "Data fishing scope", "detail": "Bank account + PAN + Aadhaar together = complete identity theft package. Real annual reviews don't collect all of this at once via email."},
            {"flag": "March 31st deadline", "detail": "Attackers time HR phishing around real HR events — financial year end, appraisal season, payroll cycles — to seem more credible."},
        ],
        "risk_score": 68,
        "technique_detail": "HR phishing exploits trust in internal processes. The salary delay threat is particularly effective in India. This type of attack harvests PII (Personally Identifiable Information) for identity theft or account takeover.",
        "real_world_example": "In 2021, multiple Indian IT companies reported HR data phishing campaigns timed around the financial year end — same pattern, different company names.",
        "defence_tips": [
            "Bookmark your real HR portal URL and only access it directly — never via email links",
            "Your HR system already has your Aadhaar/PAN — it will never ask you to re-enter via email",
            "Check the URL carefully before entering any credentials",
            "Report suspicious HR emails to your actual HR department immediately"
        ]
    },
    {
        "id": "T004",
        "category": "Delivery / Parcel Scam",
        "technique": "Curiosity + Low-stakes ask",
        "difficulty": "EASY",
        "from_display": "DHL Express India",
        "from_email": "tracking@dhl-india-delivery.net",
        "to": "victim@email.com",
        "subject": "Your parcel is waiting — delivery failed, reschedule now",
        "body": """DHL Express — Delivery Notification

Your parcel (Tracking: JD014600012345678) could not be delivered.

Reason: Incorrect address / No one home

To reschedule your delivery, a small customs fee of ₹25 is required.

RESCHEDULE DELIVERY → http://dhl-india-rescheduling.net/pay?id=JD014600

This link expires in 48 hours. After expiry, your parcel will be returned to sender.

DHL Express Customer Service
India Operations""",
        "red_flags": [
            {"flag": "Fake DHL domain", "detail": "dhl-india-delivery.net — real DHL India uses dhl.com or dhl.co.in. Any variation is a spoof."},
            {"flag": "Small fee request", "detail": "₹25 customs fee — the low amount lowers the victim's guard. But the real goal is capturing your card details, not ₹25."},
            {"flag": "Urgency + expiry", "detail": "'Link expires in 48 hours' — classic pressure tactic. Real courier companies don't expire reschedule options this quickly."},
            {"flag": "Vague tracking ID", "detail": "Real DHL tracking IDs can be verified on dhl.com. Always verify the tracking number on the official website before clicking any link."},
            {"flag": "Payment via link", "detail": "Legitimate customs fees are paid at the door to the delivery agent, not via a website link sent in an email."},
        ],
        "risk_score": 60,
        "technique_detail": "Parcel scams exploit curiosity — people always expect packages and the ₹25 fee feels trivially small. The real goal is card skimming: the fake payment page captures full card details, CVV, and sometimes OTP.",
        "real_world_example": "This exact scam peaked in India during 2022–2023 festive season. Thousands of card details were harvested via fake DHL/FedEx pages. RBI issued a public advisory.",
        "defence_tips": [
            "Track packages ONLY on official courier websites — dhl.com, fedex.com, indiapost.gov.in",
            "Legitimate couriers never charge customs fees via online payment links sent by email",
            "If unsure, call the courier company on their official number",
            "A ₹25 fee is a lure — card skimmers capture your full card details"
        ]
    },
    {
        "id": "T005",
        "category": "Cloud/SaaS Credential Theft",
        "technique": "Brand Impersonation",
        "difficulty": "MEDIUM",
        "from_display": "Microsoft 365 Security",
        "from_email": "security-alert@microsoft365-notifications.com",
        "to": "user@company.com",
        "subject": "Sign-in attempt blocked — verify your identity",
        "body": """Microsoft 365 Security Alert

We blocked a sign-in attempt to your account from an unrecognised device.

Location: Moscow, Russia
Device: Windows 11 / Chrome
Time: Today, 03:41 AM IST

If this was you, no action needed.
If this was NOT you, secure your account immediately:

SECURE MY ACCOUNT → https://microsoft365-account-verify.com/secure

If you do not verify within 1 hour, your account will be locked as a security precaution.

Microsoft Security Team""",
        "red_flags": [
            {"flag": "Fake Microsoft domain", "detail": "microsoft365-notifications.com — Microsoft sends all security emails from @microsoft.com or @accountprotection.microsoft.com. Never from a hyphenated variant."},
            {"flag": "Fear-based framing", "detail": "Moscow, Russia + 3 AM — chosen to maximise fear response. Attackers pick scary locations and odd hours deliberately."},
            {"flag": "1-hour deadline", "detail": "Extreme time pressure designed to prevent you from thinking clearly or verifying through other channels."},
            {"flag": "Verify link domain", "detail": "microsoft365-account-verify.com — the word 'verify' + a lookalike domain = credential harvesting page designed to look exactly like Microsoft's login."},
            {"flag": "Real Microsoft sign-in alerts", "detail": "Actual Microsoft security alerts link to microsoft.com, don't demand immediate action under 1-hour threats, and include your actual account email."},
        ],
        "risk_score": 78,
        "technique_detail": "Microsoft impersonation is the most common brand spoofed in phishing globally (Check Point 2023). The fake 'suspicious login from Russia' hook triggers fear and the 1-hour window bypasses rational verification.",
        "real_world_example": "The 2023 Microsoft breach involved a Chinese threat actor (Storm-0558) who gained access via forged authentication tokens — preceded by exactly this type of credential-harvesting campaign.",
        "defence_tips": [
            "Enable MFA on all Microsoft 365 accounts — renders credential theft useless",
            "Access Microsoft security settings by typing account.microsoft.com directly — never via email links",
            "Microsoft's legitimate domain for security alerts is @microsoft.com or @accountprotection.microsoft.com",
            "Use Microsoft Authenticator app for MFA — more secure than SMS codes"
        ]
    }
]

TECHNIQUES_GUIDE = [
    {"name": "Urgency & Scarcity", "description": "Creates time pressure so victims act before thinking. '24 hours', 'expires today', 'immediate action required'.", "effectiveness": 92},
    {"name": "Authority Impersonation", "description": "Impersonates IT, HR, CEO, banks, or government. People comply with authority figures automatically.", "effectiveness": 88},
    {"name": "Fear & Threat", "description": "Account suspended, legal action, salary delayed. Fear triggers compliance and bypasses rational evaluation.", "effectiveness": 85},
    {"name": "Curiosity", "description": "'Your parcel is waiting', 'Someone shared a file with you'. Exploits natural curiosity about unexpected items.", "effectiveness": 71},
    {"name": "Social Proof", "description": "'All employees must complete this', 'Your team has already submitted'. People follow perceived group behaviour.", "effectiveness": 68},
    {"name": "Reciprocity", "description": "Fake prize, reward, or benefit offered first to create obligation. 'You've won ₹10,000 — click to claim'.", "effectiveness": 62},
]

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/templates')
def get_templates():
    return jsonify(TEMPLATES)

@app.route('/api/template/<template_id>')
def get_template(template_id):
    t = next((t for t in TEMPLATES if t["id"] == template_id), None)
    if not t:
        return jsonify({"error": "Not found"}), 404
    return jsonify(t)

@app.route('/api/techniques')
def get_techniques():
    return jsonify(TECHNIQUES_GUIDE)

@app.route('/api/summary')
def get_summary():
    return jsonify({
        "total_templates": len(TEMPLATES),
        "techniques_covered": len(TECHNIQUES_GUIDE),
        "categories": list(set(t["category"] for t in TEMPLATES)),
        "avg_risk_score": round(sum(t["risk_score"] for t in TEMPLATES) / len(TEMPLATES)),
    })

if __name__ == '__main__':
    # Dynamically get the port from Render's environment
    port = int(os.environ.get("PORT", 5000))

    print("\n" + "="*55)
    print("  PHISHING SIMULATION & AWARENESS TOOL")
    print(f"  Service starting on port: {port}")
    print("="*55 + "\n")

    # Use the 'port' variable instead of hardcoded 5000
    app.run(debug=False, host='0.0.0.0', port=port)

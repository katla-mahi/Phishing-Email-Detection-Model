"""
dataset.py
-----------
Generates a synthetic phishing / legitimate email dataset for training and
evaluation.

Why synthetic: this is a self-contained internship project meant to run
anywhere with no external downloads. For a real assignment or production
model, swap this out for a real, labeled corpus — e.g. the Enron email
corpus (legitimate) combined with a public phishing corpus such as
Nazario's phishing corpus or a Kaggle "Phishing Email Detection" dataset.
Anywhere `generate_dataset()` is called below, you can instead do
`pd.read_csv("your_real_dataset.csv")` as long as it has `text` and
`label` columns (label = "phishing" or "legit").

The generator builds emails from templates with randomized details
(names, companies, amounts, links) so no two generated emails are
byte-identical, which avoids trivial memorization during training.
"""

from __future__ import annotations
import random
import pandas as pd

random.seed(42)

FIRST_NAMES = ["Alex", "Jordan", "Priya", "Miguel", "Sam", "Elena", "Chen",
               "Fatima", "Liam", "Nora", "Owen", "Aisha"]
COMPANIES_LEGIT = ["GitHub", "Slack", "Notion", "Zoom", "Figma", "Dropbox",
                    "LinkedIn", "Amazon", "Spotify", "Asana"]
COMPANIES_SPOOFED = ["PayPal", "Chase Bank", "Microsoft 365", "Apple ID",
                      "Wells Fargo", "Netflix", "Bank of America", "Amazon",
                      "IRS", "Google Workspace"]

LEGIT_DOMAINS = ["github.com", "slack.com", "notion.so", "zoom.us",
                  "figma.com", "dropbox.com", "linkedin.com", "amazon.com",
                  "spotify.com", "asana.com", "company-internal.com"]

SUSPICIOUS_DOMAINS = [
    "paypa1-secure.com", "192.168.44.12", "chase-verify-account.info",
    "microsoft0nline.xyz", "apple-id-locked.top", "wellsfargo-alert.club",
    "netflix-billing.gq", "bofa-security.tk", "irs-refund-now.info",
    "bit.ly/3xK9zQ", "tinyurl.com/verify-now", "secure-login-update.xyz",
]

URGENT_PHRASES = [
    "Your account will be suspended within 24 hours",
    "Immediate action required to avoid permanent closure",
    "We detected unusual activity on your account",
    "This is your final notice before account termination",
    "Your payment could not be processed — verify now",
    "Unauthorized login attempt detected from a new device",
    "Your package could not be delivered — confirm your address",
    "You have won a reward — claim before it expires",
]

LEGIT_SUBJECTS = [
    "Your weekly summary is ready",
    "Meeting notes from today's sync",
    "Invoice #{n} for your recent purchase",
    "Reminder: project review tomorrow at {t}",
    "New comment on your document",
    "Your order has shipped",
    "Welcome back — here's what you missed",
    "Calendar invite: 1:1 with {name}",
]


def _rand_amount():
    return f"${random.randint(15, 900)}.{random.randint(0,99):02d}"


def _make_phishing_email() -> str:
    name = random.choice(FIRST_NAMES)
    company = random.choice(COMPANIES_SPOOFED)
    domain = random.choice(SUSPICIOUS_DOMAINS)
    phrase = random.choice(URGENT_PHRASES)
    amount = _rand_amount()
    link_text = random.choice(["Verify Account", "Click Here", "Confirm Now",
                                "Update Payment Info", "Secure My Account"])

    greeting = random.choice(["Dear Customer,", "Dear Valued User,",
                               "Dear Account Holder,", "Hello,"])
    body_variants = [
        f"{greeting}\n\n"
        f"This is an automated alert from {company} Security Team.\n"
        f"{phrase}. A charge of {amount} was flagged on your account.\n\n"
        f"To avoid suspension, please [{link_text}](http://{domain}/login) "
        f"within 24 hours and confirm your identity.\n\n"
        f"Failure to verify will result in permanent account closure!!!\n\n"
        f"{company} Support Team",

        f"{greeting}\n\n"
        f"Congratulations! You have been selected to receive a refund of {amount} "
        f"from {company}. Due to a processing error, we need you to confirm your "
        f"banking details immediately.\n\n"
        f"[{link_text}](http://{domain}/claim)\n\n"
        f"This offer expires in 12 hours. Act now to avoid missing out!",

        f"{greeting}\n\n"
        f"We could not verify your recent login from a new device. "
        f"{phrase}.\n\n"
        f"Please click below to restore access immediately:\n"
        f"[{link_text}](http://{domain}/restore)\n\n"
        f"If you do not respond within 24 hours your account will be locked permanently.",
    ]
    subject = f"URGENT: {phrase}"
    sender = f"{company.lower().replace(' ', '')}-support@{domain}"
    return f"From: {sender}\nSubject: {subject}\n\n{random.choice(body_variants)}"


def _make_legit_email() -> str:
    name = random.choice(FIRST_NAMES)
    other = random.choice([n for n in FIRST_NAMES if n != name])
    company = random.choice(COMPANIES_LEGIT)
    domain = random.choice(LEGIT_DOMAINS)
    subject = random.choice(LEGIT_SUBJECTS).format(
        n=random.randint(1000, 9999), t=f"{random.randint(9,17)}:00", name=other
    )

    body_variants = [
        f"Hi {name},\n\n"
        f"Just a heads up — your {company} workspace has a new update ready. "
        f"You can review the changes at your convenience here: "
        f"[View Update](https://{domain}/updates)\n\n"
        f"Let me know if you have any questions.\n\nBest,\nThe {company} Team",

        f"Hi {name},\n\n"
        f"Here are the notes from today's meeting with {other}. We agreed on next "
        f"steps and will follow up by end of week. Full doc is linked here: "
        f"[Meeting Notes](https://{domain}/docs/notes-4471)\n\n"
        f"Thanks,\n{other}",

        f"Hi {name},\n\n"
        f"Your recent order has shipped and should arrive in 3-5 business days. "
        f"Track it here: [Track Order](https://{domain}/orders/track)\n\n"
        f"Thanks for shopping with us,\n{company} Customer Care",

        f"Hi {name},\n\n"
        f"Reminder that our project review is scheduled for tomorrow. "
        f"Agenda and dial-in link are on the calendar invite. "
        f"See you then,\n{other}",
    ]
    sender = f"{other.lower()}@{domain}" if random.random() < 0.5 else f"no-reply@{domain}"
    return f"From: {sender}\nSubject: {subject}\n\n{random.choice(body_variants)}"


def _make_hard_legit_email() -> str:
    """Legitimate transactional emails that use language overlapping with
    phishing (payment failed, verify your email, update card) — included
    so the model can't just learn 'urgency words = phishing'."""
    name = random.choice(FIRST_NAMES)
    company = random.choice(COMPANIES_LEGIT)
    domain = random.choice(LEGIT_DOMAINS)
    amount = _rand_amount()
    variants = [
        f"Hi {name},\n\nYour recent payment of {amount} could not be processed because "
        f"your card on file has expired. Please update your payment method to avoid "
        f"any interruption to your subscription: [Update Payment Method](https://{domain}/billing)\n\n"
        f"Thanks,\n{company} Billing",

        f"Hi {name},\n\nPlease verify your email address to finish setting up your "
        f"{company} account: [Verify Email](https://{domain}/verify-email)\n\n"
        f"If you didn't create this account, you can ignore this message.\n\n{company} Team",

        f"Hi {name},\n\nYour {company} subscription renews tomorrow at {amount}. "
        f"No action is needed unless you'd like to make changes: "
        f"[Manage Subscription](https://{domain}/account/billing)\n\nThanks,\n{company}",
    ]
    subject = random.choice([
        "Action needed: update your payment method",
        "Please verify your email address",
        "Your subscription renews tomorrow",
    ])
    sender = f"billing@{domain}"
    return f"From: {sender}\nSubject: {subject}\n\n{random.choice(variants)}"


def _make_hard_phishing_email() -> str:
    """Subtler phishing: business-email-compromise / invoice-fraud style —
    no urgent-sounding keywords, no generic greeting, no exclamation marks,
    a plausible-sounding name. Relies on a lookalike domain and an unusual
    request rather than obvious scare tactics."""
    name = random.choice(FIRST_NAMES)
    boss_name = random.choice([n for n in FIRST_NAMES if n != name])
    fake_domain = random.choice([
        "company-finance-team.com", "vendor-payments-inc.com",
        "acme-corp.net", "globalsupplies-billing.com",
    ])
    amount = _rand_amount()
    variants = [
        f"Hi {name},\n\nAre you at your desk? I need you to process a payment to a new "
        f"vendor before end of day, I'm in back-to-back meetings and can't call. "
        f"I'll send the bank details separately. Let me know once you're free.\n\n{boss_name}",

        f"Hi {name},\n\nCan you send over the wire transfer details for the "
        f"{amount} vendor invoice we discussed? Please use the updated account "
        f"info I sent last week, the old one is closed.\n\nThanks,\n{boss_name}",

        f"Hi {name},\n\nAttached is the updated invoice from our supplier, total "
        f"{amount}. Please process it today so we don't incur a late fee. "
        f"Reply here if you have any issues.\n\n{boss_name}",
    ]
    subject = random.choice([
        "Quick request", "Following up on the vendor invoice", "Payment needed today",
    ])
    sender = f"{boss_name.lower()}@{fake_domain}"
    return f"From: {sender}\nSubject: {subject}\n\n{random.choice(variants)}"


def generate_dataset(n_per_class: int = 350, hard_fraction: float = 0.3) -> pd.DataFrame:
    """`hard_fraction` controls what share of each class is drawn from the
    harder, overlapping templates above rather than the obvious ones. This
    keeps the classification task from being trivially easy — real phishing
    detection is not 100% separable, and a model (or a report) claiming
    otherwise on real-world data should raise suspicion."""
    n_hard = int(n_per_class * hard_fraction)
    n_easy = n_per_class - n_hard
    rows = []
    for _ in range(n_easy):
        rows.append({"text": _make_phishing_email(), "label": "phishing"})
        rows.append({"text": _make_legit_email(), "label": "legit"})
    for _ in range(n_hard):
        rows.append({"text": _make_hard_phishing_email(), "label": "phishing"})
        rows.append({"text": _make_hard_legit_email(), "label": "legit"})
    df = pd.DataFrame(rows).sample(frac=1, random_state=42).reset_index(drop=True)
    return df


if __name__ == "__main__":
    df = generate_dataset()
    df.to_csv("emails.csv", index=False)
    print(f"Wrote {len(df)} emails to emails.csv")
    print(df["label"].value_counts())
    print("\nSample phishing email:\n", df[df.label == "phishing"].iloc[0]["text"])
    print("\nSample legit email:\n", df[df.label == "legit"].iloc[0]["text"])

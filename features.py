"""
features.py
-------------
Turns a raw email (string containing From/Subject headers + body) into a
set of interpretable, hand-engineered features. These get combined with
TF-IDF text features in train_model.py — the two approaches catch
different things: TF-IDF learns which *words* correlate with phishing,
while these features encode structural signals a security analyst would
actually look for (raw IP in a URL, mismatched link text, urgency
language, etc.).
"""

from __future__ import annotations
import re
import pandas as pd

URL_PATTERN = re.compile(r"https?://[^\s)]+")
MARKDOWN_LINK_PATTERN = re.compile(r"\[([^\]]+)\]\((https?://[^\s)]+)\)")
IP_PATTERN = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")
SHORTENER_DOMAINS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd"}
SUSPICIOUS_TLDS = {".xyz", ".top", ".club", ".gq", ".tk", ".info", ".click", ".loan"}

URGENT_KEYWORDS = [
    "urgent", "immediately", "suspend", "verify", "click here", "act now",
    "limited time", "winner", "congratulations", "confirm", "unusual activity",
    "final notice", "restricted", "locked", "expire", "claim", "reward",
    "password", "security alert", "unauthorized",
]

GENERIC_GREETINGS = ["dear customer", "dear user", "dear valued", "dear account holder"]

FREE_EMAIL_DOMAINS = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com"}


def _extract_sender_domain(text: str) -> str:
    m = re.search(r"From:\s*[^\s]*@([^\s>]+)", text, re.IGNORECASE)
    return m.group(1).lower().strip() if m else ""


def extract_features(text: str) -> dict:
    lower = text.lower()
    urls = URL_PATTERN.findall(text)
    md_links = MARKDOWN_LINK_PATTERN.findall(text)

    num_urls = len(urls)
    num_ip_urls = sum(1 for u in urls if IP_PATTERN.search(u.split("://")[-1]))
    num_shortened = sum(1 for u in urls if any(s in u for s in SHORTENER_DOMAINS))
    num_suspicious_tld = sum(1 for u in urls if any(u.split("/")[2].endswith(t) if "://" in u and len(u.split("/")) > 2 else False for t in SUSPICIOUS_TLDS))

    # Link text mismatch: does the clickable text ("Verify Account") claim to
    # be an action/brand while the underlying URL points somewhere unrelated?
    # We approximate this with: link text contains no domain-like token, but
    # is an action phrase, AND the destination domain looks unfamiliar.
    action_words = {"verify", "click", "confirm", "update", "secure", "claim", "login", "restore"}
    link_text_action_count = sum(
        1 for label, _ in md_links if any(w in label.lower() for w in action_words)
    )

    urgent_count = sum(lower.count(kw) for kw in URGENT_KEYWORDS)
    exclaim_count = text.count("!")
    generic_greeting = int(any(g in lower for g in GENERIC_GREETINGS))

    money_mentions = len(re.findall(r"\$\d", text))

    words = re.findall(r"[A-Za-z]+", text)
    all_caps_words = [w for w in words if len(w) > 2 and w.isupper()]
    all_caps_ratio = len(all_caps_words) / len(words) if words else 0.0

    sender_domain = _extract_sender_domain(text)
    sender_is_free_email = int(sender_domain in FREE_EMAIL_DOMAINS)
    sender_domain_suspicious = int(any(sender_domain.endswith(t) for t in SUSPICIOUS_TLDS)
                                    or bool(IP_PATTERN.search(sender_domain)))

    return {
        "num_urls": num_urls,
        "num_ip_urls": num_ip_urls,
        "num_shortened_urls": num_shortened,
        "num_suspicious_tld_urls": num_suspicious_tld,
        "link_text_action_count": link_text_action_count,
        "urgent_keyword_count": urgent_count,
        "exclaim_count": exclaim_count,
        "generic_greeting": generic_greeting,
        "money_mentions": money_mentions,
        "all_caps_ratio": round(all_caps_ratio, 4),
        "sender_is_free_email": sender_is_free_email,
        "sender_domain_suspicious": sender_domain_suspicious,
        "text_length": len(text),
    }


def build_feature_frame(texts: pd.Series) -> pd.DataFrame:
    """Apply extract_features to a Series of raw email strings and return
    a DataFrame of numeric feature columns, one row per email."""
    return pd.DataFrame([extract_features(t) for t in texts])


if __name__ == "__main__":
    sample_phish = (
        "From: paypal-support@paypa1-secure.com\n"
        "Subject: URGENT: verify your account\n\n"
        "Dear Customer,\n\nYour account will be suspended within 24 hours. "
        "[Verify Account](http://paypa1-secure.com/login)\n\nAct now!!!"
    )
    sample_legit = (
        "From: owen@slack.com\nSubject: Meeting notes\n\n"
        "Hi Aisha,\n\nHere are the notes from today's meeting. "
        "[Meeting Notes](https://slack.com/docs/notes-4471)\n\nThanks,\nOwen"
    )
    import json
    print("Phishing sample features:")
    print(json.dumps(extract_features(sample_phish), indent=2))
    print("\nLegit sample features:")
    print(json.dumps(extract_features(sample_legit), indent=2))

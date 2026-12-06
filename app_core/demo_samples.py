"""Fictional-domain demo samples for URL, Email, and Message scanners."""

from __future__ import annotations

DEMO_SAMPLES = {
    "url": [
        {
            "label": "Phishing URL (Credential Lure)",
            "expected": "Phishing",
            "value": "http://198.51.100.42/secure-login/verify-account-billing.xyz?session=88412&auth=confirm",
        },
        {
            "label": "Phishing URL (Subdomain Obfuscation)",
            "expected": "Phishing",
            "value": "https://account-security.verify-portal.login-update.top/signin/confirm-password",
        },
        {
            "label": "Legitimate URL (Documentation)",
            "expected": "Legitimate",
            "value": "https://docs.example/guides/getting-started/overview",
        },
        {
            "label": "Legitimate URL (Status Portal)",
            "expected": "Legitimate",
            "value": "https://status.cloud-service.test/incidents/2026",
        },
    ],
    "email": [
        {
            "label": "Phishing Email (Account Suspension)",
            "expected": "Phishing",
            "value": (
                "URGENT SECURITY ALERT: Your billing account has been suspended due to "
                "unauthorized activity. Click here immediately to verify your password "
                "and confirm your account at http://verify-billing.invalid/login within 24 hours."
            ),
        },
        {
            "label": "Phishing Email (Wire Transfer Invoice)",
            "expected": "Phishing",
            "value": (
                "Important: Overdue invoice #94821 requires immediate wire transfer today. "
                "Confirm your payment details at http://198.51.100.77/invoice-portal "
                "to avoid service termination."
            ),
        },
        {
            "label": "Legitimate Email (Team Standup Notes)",
            "expected": "Legitimate",
            "value": (
                "Hi team, here are the notes from today's sprint planning meeting. "
                "We will review the release checklist on Thursday afternoon. "
                "Let me know if you have any questions about the schedule."
            ),
        },
        {
            "label": "Legitimate Email (Order Receipt)",
            "expected": "Legitimate",
            "value": (
                "Thank you for your order #4419. Your package is scheduled to arrive "
                "on Tuesday. You can view your receipt in your account history on portal.example."
            ),
        },
    ],
    "message": [
        {
            "label": "Phishing Message (SMS Delivery Scam)",
            "expected": "Phishing",
            "value": (
                "URGENT: Your parcel is held at customs. Confirm your address and pay "
                "the $2.99 fee immediately at http://parcel-redelivery.invalid/claim"
            ),
        },
        {
            "label": "Phishing Message (Bank Alert Lure)",
            "expected": "Phishing",
            "value": (
                "Security Alert: Unauthorized login detected. Verify your account password "
                "now at http://auth-check.test/verify to prevent suspension."
            ),
        },
        {
            "label": "Legitimate Message (Appointment Reminder)",
            "expected": "Legitimate",
            "value": (
                "Reminder: Your dental appointment with Dr. Patel is tomorrow at 10:30 AM. "
                "Reply YES to confirm or call our front desk if you need to reschedule."
            ),
        },
        {
            "label": "Legitimate Message (Project Update)",
            "expected": "Legitimate",
            "value": (
                "Hey, I pushed the updated documentation draft to the shared folder. "
                "Take a look whenever you have a spare ten minutes."
            ),
        },
    ],
}

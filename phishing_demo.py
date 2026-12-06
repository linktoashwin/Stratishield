from phishing_detector import (
    PhishingDetector,
)


# ---------------------------------------------------------
# Controlled Training Data
# ---------------------------------------------------------

TRAINING_DATA = [

    # -----------------------------------------------------
    # Legitimate Emails
    # -----------------------------------------------------

    {
        "sender":
            "it@company.com",

        "subject":
            "Laptop maintenance",

        "body":
            "Your laptop maintenance "
            "appointment is scheduled "
            "for Thursday.",

        "urls":
            [],

        "label":
            "legitimate",
    },


    {
        "sender":
            "manager@company.com",

        "subject":
            "Weekly team meeting",

        "body":
            "Our team meeting will "
            "be held tomorrow at "
            "10 AM.",

        "urls":
            [],

        "label":
            "legitimate",
    },


    {
        "sender":
            "hr@company.com",

        "subject":
            "Holiday schedule",

        "body":
            "The office will be closed "
            "Thursday and Friday.",

        "urls":
            [],

        "label":
            "legitimate",
    },


    {
        "sender":
            "coworker@company.com",

        "subject":
            "Project update",

        "body":
            "The latest project files "
            "have been uploaded. "
            "We can review them "
            "during tomorrow's meeting.",

        "urls":
            [],

        "label":
            "legitimate",
    },


    {
        "sender":
            "events@company.com",

        "subject":
            "Company event reminder",

        "body":
            "This is a reminder that "
            "the company event begins "
            "Friday at 2 PM.",

        "urls":
            [],

        "label":
            "legitimate",
    },


    {
        "sender":
            "analytics@company.com",

        "subject":
            "Monthly report available",

        "body":
            "The monthly analytics "
            "report is available "
            "for review.",

        "urls":
            [],

        "label":
            "legitimate",
    },


    # -----------------------------------------------------
    # Phishing Emails
    # -----------------------------------------------------

    {
        "sender":
            "security-alert@example.net",

        "subject":
            "URGENT: Account suspended",

        "body":
            "Your account has been "
            "suspended. Verify your "
            "account immediately by "
            "entering your password.",

        "urls":
            [
                "http://192.168.1.25/login"
            ],

        "label":
            "phishing",
    },


    {
        "sender":
            "billing-alert@example.net",

        "subject":
            "Payment warning",

        "body":
            "Urgent payment required. "
            "Sign in immediately to "
            "prevent account suspension.",

        "urls":
            [
                "http://10.0.0.25/payment"
            ],

        "label":
            "phishing",
    },


    {
        "sender":
            "account-team@example.net",

        "subject":
            "Verify your account",

        "body":
            "Verify your account now. "
            "Your password is required "
            "to avoid suspension.",

        "urls":
            [
                "http://172.16.0.5/verify"
            ],

        "label":
            "phishing",
    },


    {
        "sender":
            "bank-notice@example.net",

        "subject":
            "URGENT bank warning",

        "body":
            "Your bank account will "
            "expire unless you sign in "
            "immediately and verify "
            "your credentials.",

        "urls":
            [
                "http://192.168.5.4/bank"
            ],

        "label":
            "phishing",
    },


    {
        "sender":
            "refund-team@example.net",

        "subject":
            "Refund waiting",

        "body":
            "A refund is waiting. "
            "Verify your account and "
            "enter your password "
            "immediately.",

        "urls":
            [
                "http://10.10.10.10/refund"
            ],

        "label":
            "phishing",
    },


    {
        "sender":
            "invoice-alert@example.net",

        "subject":
            "Urgent invoice problem",

        "body":
            "Your invoice payment failed. "
            "Act now and log in to "
            "update your billing "
            "information.",

        "urls":
            [
                "http://172.20.1.4/invoice"
            ],

        "label":
            "phishing",
    },
]


# ---------------------------------------------------------
# Create and Train Model
# ---------------------------------------------------------

detector = PhishingDetector()


print(
    "\nTraining phishing "
    "detection model..."
)


detector.train(
    TRAINING_DATA
)


print(
    "Training complete."
)


# ---------------------------------------------------------
# Test Email
# ---------------------------------------------------------

test_email = {

    "sender":
        "security@example-login.net",

    "subject":
        "URGENT: Verify your account",

    "body":
        "Your account will expire. "
        "Sign in immediately and "
        "verify your password.",

    "urls":
        [
            "http://192.168.100.20/login"
        ],
}


# ---------------------------------------------------------
# Analyze Email
# ---------------------------------------------------------

result = detector.analyze(
    test_email
)


# ---------------------------------------------------------
# Display Email
# ---------------------------------------------------------

print(
    "\nEMAIL BEING ANALYZED"
)

print(
    "-------------------------"
)


print(
    "Sender:",
    test_email["sender"],
)


print(
    "Subject:",
    test_email["subject"],
)


print(
    "Body:",
    test_email["body"],
)


print(
    "URLs:",
    test_email["urls"],
)


# ---------------------------------------------------------
# Display Detection Result
# ---------------------------------------------------------

print(
    "\nPHISHING DETECTION RESULT"
)

print(
    "-------------------------"
)


print(
    "Classification:",
    result["classification"]
)


print(
    "Confidence:",
    f"{result['confidence'] * 100:.1f}%"
)


# ---------------------------------------------------------
# Display Indicators
# ---------------------------------------------------------

print(
    "\nIndicators:"
)


if result["indicators"]:

    for indicator in result[
        "indicators"
    ]:

        print(
            "-",
            indicator,
        )

else:

    print(
        "- No major phishing "
        "indicators detected"
    )


# ---------------------------------------------------------
# Display Extracted Features
# ---------------------------------------------------------

print(
    "\nExtracted Features:"
)


for name, value in result[
    "features"
].items():

    print(
        f"- {name}: {value}"
    )


print()

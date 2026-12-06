import re
from urllib.parse import urlparse

from sklearn.linear_model import LogisticRegression


# ---------------------------------------------------------
# Feature Names
# ---------------------------------------------------------

FEATURE_NAMES = [
    "url_count",
    "ip_url",
    "urgency_words",
    "credential_words",
    "financial_words",
]


# ---------------------------------------------------------
# Word Lists
# ---------------------------------------------------------

URGENCY_WORDS = {
    "urgent",
    "immediately",
    "warning",
    "suspended",
    "suspension",
    "expire",
    "expired",
    "verify now",
    "act now",
}


CREDENTIAL_WORDS = {
    "password",
    "username",
    "login",
    "log in",
    "sign in",
    "verify your account",
    "credentials",
}


FINANCIAL_WORDS = {
    "bank",
    "payment",
    "invoice",
    "wire transfer",
    "credit card",
    "refund",
    "billing",
}


# ---------------------------------------------------------
# Helper Functions
# ---------------------------------------------------------

def count_terms(text, terms):
    text = text.lower()

    total = 0

    for term in terms:
        total += text.count(
            term.lower()
        )

    return total


def extract_urls(text):
    return re.findall(
        r"https?://[^\s]+",
        text,
    )


def url_uses_ip(url):
    try:
        hostname = urlparse(
            url
        ).hostname

        if not hostname:
            return 0

        parts = hostname.split(".")

        if len(parts) != 4:
            return 0

        for part in parts:

            if not part.isdigit():
                return 0

            number = int(part)

            if number < 0 or number > 255:
                return 0

        return 1

    except ValueError:
        return 0


# ---------------------------------------------------------
# Feature Extraction
# ---------------------------------------------------------

def extract_features(email):

    subject = str(
        email.get(
            "subject",
            "",
        )
    )

    body = str(
        email.get(
            "body",
            "",
        )
    )

    combined_text = (
        subject
        + " "
        + body
    ).lower()


    supplied_urls = email.get(
        "urls",
        [],
    )


    if not isinstance(
        supplied_urls,
        list,
    ):
        supplied_urls = []


    detected_urls = extract_urls(
        combined_text
    )


    # Combine supplied and detected URLs
    # while removing duplicates.
    urls = list(
        dict.fromkeys(
            supplied_urls
            + detected_urls
        )
    )


    url_count = len(
        urls
    )


    ip_url = int(
        any(
            url_uses_ip(url)
            for url in urls
        )
    )


    urgency_words = count_terms(
        combined_text,
        URGENCY_WORDS,
    )


    credential_words = count_terms(
        combined_text,
        CREDENTIAL_WORDS,
    )


    financial_words = count_terms(
        combined_text,
        FINANCIAL_WORDS,
    )


    features = [
        url_count,
        ip_url,
        urgency_words,
        credential_words,
        financial_words,
    ]


    return features


# ---------------------------------------------------------
# Explain Detected Indicators
# ---------------------------------------------------------

def explain_features(
    features
):

    indicators = []


    url_count = features[0]

    ip_url = features[1]

    urgency = features[2]

    credentials = features[3]

    financial = features[4]


    if url_count > 0:

        indicators.append(
            f"{url_count} URL(s) detected"
        )


    if ip_url:

        indicators.append(
            "URL uses an IP address"
        )


    if urgency > 0:

        indicators.append(
            "Urgent or threatening "
            "language detected"
        )


    if credentials > 0:

        indicators.append(
            "Credential-related "
            "language detected"
        )


    if financial > 0:

        indicators.append(
            "Financial language detected"
        )


    return indicators


# ---------------------------------------------------------
# Phishing Detection Model
# ---------------------------------------------------------

class PhishingDetector:

    def __init__(self):

        self.model = LogisticRegression(
            max_iter=1000,
            random_state=42,
        )

        self.trained = False


    # -----------------------------------------------------
    # Train Model
    # -----------------------------------------------------

    def train(
        self,
        training_samples,
    ):

        features = []

        labels = []


        for sample in training_samples:

            label = sample.get(
                "label"
            )


            if label not in (
                "phishing",
                "legitimate",
            ):

                continue


            sample_features = (
                extract_features(
                    sample
                )
            )


            features.append(
                sample_features
            )


            if label == "phishing":

                labels.append(
                    1
                )

            else:

                labels.append(
                    0
                )


        if len(features) < 2:

            raise ValueError(
                "Not enough training data."
            )


        if len(set(labels)) < 2:

            raise ValueError(
                "Training data must contain "
                "both phishing and "
                "legitimate examples."
            )


        self.model.fit(
            features,
            labels,
        )


        self.trained = True


    # -----------------------------------------------------
    # Analyze New Email
    # -----------------------------------------------------

    def analyze(
        self,
        email,
    ):

        if not self.trained:

            raise RuntimeError(
                "The model has not "
                "been trained."
            )


        if not isinstance(
            email,
            dict,
        ):

            return {
                "classification":
                    "unknown",

                "confidence":
                    0.0,

                "indicators":
                    [],

                "features":
                    {},

                "error":
                    "Email input must "
                    "be an object.",
            }


        subject = str(
            email.get(
                "subject",
                "",
            )
        ).strip()


        body = str(
            email.get(
                "body",
                "",
            )
        ).strip()


        if not subject and not body:

            return {
                "classification":
                    "unknown",

                "confidence":
                    0.0,

                "indicators":
                    [],

                "features":
                    {},

                "error":
                    "Email does not contain "
                    "a subject or body.",
            }


        features = extract_features(
            email
        )


        prediction = int(
            self.model.predict(
                [features]
            )[0]
        )


        probabilities = (
            self.model.predict_proba(
                [features]
            )[0]
        )


        confidence = float(
            probabilities[
                prediction
            ]
        )


        if prediction == 1:

            classification = (
                "phishing"
            )

        else:

            classification = (
                "legitimate"
            )


        result = {

            "classification":
                classification,

            "confidence":
                round(
                    confidence,
                    3,
                ),

            "indicators":
                explain_features(
                    features
                ),

            "features":
                dict(
                    zip(
                        FEATURE_NAMES,
                        features,
                    )
                ),
        }


        return result

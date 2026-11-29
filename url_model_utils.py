
from urllib.parse import urlsplit
import tldextract

# Use Public Suffix List without network fetch
extract_domain = tldextract.TLDExtract(suffix_list_urls=None)

# Reserved example domains
EXAMPLE_DOMAINS = (
    "example.com",
)

# Protected brands
PROTECTED_BRANDS = {
    "google": ("google.com",),
    "microsoft": ("microsoft.com", "live.com", "outlook.com"),
    "apple": ("apple.com",),
    "amazon": ("amazon.com",),
    "paypal": ("paypal.com",),
}

# Trusted domains
# Add only domains verified by their official owners.
TRUSTED_DOMAINS = (
    "openlibrary.org",
    "cetcell.mahacet.org",
    "google.com",
    "campus.newartscollege.ac.in",
)


def normalize_url(url):
    url = str(url).strip()

    if not url:
        return ""

    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlsplit(url)

        if parsed.scheme.lower() not in ("http", "https"):
            return ""

        host = (parsed.hostname or "").lower().rstrip(".")

        if not host:
            return ""

        # Validate port
        _ = parsed.port

        return url

    except (ValueError, TypeError):
        return ""


def get_host(url):
    normalized = normalize_url(url)

    if not normalized:
        return ""

    try:
        return (
            urlsplit(normalized).hostname or ""
        ).lower().rstrip(".")

    except ValueError:
        return ""


def make_host_column(urls):
    return [get_host(url) for url in urls]


def get_registered_domain(host):
    if not host:
        return ""

    extracted = extract_domain(host)

    if not extracted.domain or not extracted.suffix:
        return host

    return (
        f"{extracted.domain}.{extracted.suffix}"
    ).lower()


def _edit_distance_at_most_one(first, second):
    if first == second:
        return True

    if abs(len(first) - len(second)) > 1:
        return False

    i = 0
    j = 0
    edits = 0

    while i < len(first) and j < len(second):

        if first[i] == second[j]:
            i += 1
            j += 1
            continue

        edits += 1

        if edits > 1:
            return False

        if len(first) == len(second):
            i += 1
            j += 1

        elif len(first) > len(second):
            i += 1

        else:
            j += 1

    if i < len(first) or j < len(second):
        edits += 1

    return edits <= 1


def find_brand_impersonation(host):
    extracted = extract_domain(host)
    registered = get_registered_domain(host)

    if not registered:
        return None

    domain_label = extracted.domain.lower()
    subdomain = extracted.subdomain.lower()

    for brand, official_domains in PROTECTED_BRANDS.items():

        is_official_domain = any(
            registered == official
            or registered.endswith("." + official)
            for official in official_domains
        )

        if is_official_domain:
            continue

        labels = [
            label
            for label in (
                subdomain + "." + domain_label
            ).split(".")
            if label
        ]

        for label in labels:

            if label == brand:
                return brand

            if (
                len(label) >= 4
                and abs(len(label) - len(brand)) <= 1
                and _edit_distance_at_most_one(
                    label, brand
                )
            ):
                return brand

    return None


def is_trusted_domain(host):
    return any(
        host == domain
        or host.endswith("." + domain)
        for domain in TRUSTED_DOMAINS
    )


def classify_url(model, url):

    normalized = normalize_url(url)
    host = get_host(normalized)

    # Invalid URL
    if not normalized or not host:
        return {
            "result": "INVALID URL",
            "phishing_score": None,
            "legitimate_score": None,
            "model_result": None,
            "registered_domain": None,
            "reason": "The URL or hostname is invalid.",
        }

    registered_domain = get_registered_domain(host)

    # Reserved example domain
    if any(
        host == domain
        or host.endswith("." + domain)
        for domain in EXAMPLE_DOMAINS
    ):
        return {
            "result": "RESERVED EXAMPLE DOMAIN",
            "phishing_score": None,
            "legitimate_score": None,
            "model_result": None,
            "registered_domain": registered_domain,
            "reason": "Reserved example domain.",
        }

    # Check brand impersonation
    impersonated_brand = find_brand_impersonation(host)

    # Get machine-learning prediction
    probabilities = model.predict_proba([normalized])[0]
    classes = list(model.classes_)

    phishing = float(
        probabilities[classes.index(0)] * 100
    )

    legitimate = float(
        probabilities[classes.index(1)] * 100
    )

    # Model classification
    if phishing >= 80:
        model_result = "POTENTIALLY PHISHING"

    elif phishing <= 20:
        model_result = "LIKELY LEGITIMATE"

    else:
        model_result = "REVIEW NEEDED"

    # Final classification
    if impersonated_brand:

        result = "SUSPICIOUS BRAND IMPERSONATION"

        reason = (
            f"The hostname contains a name resembling "
            f"{impersonated_brand}, but the registered "
            f"domain is {registered_domain}."
        )

    elif is_trusted_domain(host):

        result = "TRUSTED DOMAIN (OVERRIDE)"

        reason = (
            "This domain is on the project's local "
            "trusted list. This is not a guarantee "
            "that every page or link is safe."
        )

    elif (
        host.endswith(".gov.in")
        or host.endswith(".nic.in")
    ):

        result = model_result

        reason = (
            "Government-style domain detected; "
            "identity not independently verified."
        )

    else:

        result = model_result

        reason = (
            "Result based on trained model. "
            "Prediction is not a guarantee "
            "of website safety."
        )

    # Return complete scan result
    return {
        "result": result,
        "phishing_score": round(phishing, 2),
        "legitimate_score": round(legitimate, 2),
        "model_result": model_result,
        "registered_domain": registered_domain,
        "reason": reason,
    }

"""Curated provider fingerprint catalog for dangling-record detection.

Each entry describes a hosting suffix (or glob) whose DNS targets are commonly
left dangling after a resource is deprovisioned. zonebound reports *takeover
candidates* — a target under one of these suffixes that the operator has not
declared as claimed. It never asserts a live, exploitable takeover: that
requires online ownership verification, which is intentionally out of scope.

The catalog is informed by the public "can-i-take-over-xyz" corpus. The
authoritative, continuously updated list lives at the provider; operators can
extend or disable entries through the inventory file.

Maintained by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from zonebound.model import ProviderEntry

CATALOG_REFERENCE = "https://github.com/EdOverflow/can-i-take-over-xyz"

_BASE: tuple[ProviderEntry, ...] = (
    ProviderEntry("github.io", "GitHub Pages", "pages", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("herokuapp.com", "Heroku", "paas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("herokudns.com", "Heroku DNS", "paas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("s3.amazonaws.com", "AWS S3", "storage", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry(
        "*.s3-website-*.amazonaws.com",
        "AWS S3 website",
        "storage",
        True,
        ("CNAME",),
        CATALOG_REFERENCE,
    ),
    ProviderEntry(
        "elasticbeanstalk.com",
        "AWS Elastic Beanstalk",
        "paas",
        True,
        ("CNAME",),
        CATALOG_REFERENCE,
    ),
    ProviderEntry("cloudfront.net", "AWS CloudFront", "cdn", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry(
        "azurewebsites.net", "Azure App Service", "paas", True, ("CNAME",), CATALOG_REFERENCE
    ),
    ProviderEntry("cloudapp.azure.com", "Azure VM", "cloud", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("cloudapp.net", "Azure (legacy)", "cloud", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry(
        "trafficmanager.net", "Azure Traffic Manager", "cdn", True, ("CNAME",), CATALOG_REFERENCE
    ),
    ProviderEntry(
        "blob.core.windows.net",
        "Azure Blob Storage",
        "storage",
        True,
        ("CNAME",),
        CATALOG_REFERENCE,
    ),
    ProviderEntry("azureedge.net", "Azure CDN", "cdn", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("sharepoint.com", "Microsoft 365", "saas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("fastly.net", "Fastly", "cdn", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("netlify.app", "Netlify", "pages", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("netlify.com", "Netlify", "pages", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("vercel.app", "Vercel", "pages", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("now.sh", "Vercel (legacy)", "pages", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("pages.dev", "Cloudflare Pages", "pages", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("workers.dev", "Cloudflare Workers", "paas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("surge.sh", "Surge", "pages", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("bitbucket.io", "Bitbucket Pages", "pages", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("ghost.io", "Ghost", "saas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("readme.io", "ReadMe", "saas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("readthedocs.io", "Read the Docs", "docs", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("readthedocs.org", "Read the Docs", "docs", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("statuspage.io", "Statuspage", "saas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("zendesk.com", "Zendesk", "saas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("freshdesk.com", "Freshdesk", "saas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("desk.com", "Salesforce Desk", "saas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("unbounce.com", "Unbounce", "saas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("wordpress.com", "WordPress.com", "saas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry(
        "pantheonsite.io", "Pantheon", "paas", True, ("CNAME",), CATALOG_REFERENCE
    ),
    ProviderEntry("wpengine.com", "WP Engine", "paas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("myshopify.com", "Shopify", "saas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("bigcartel.com", "Big Cartel", "saas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("tumblr.com", "Tumblr", "saas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("webflow.io", "Webflow", "saas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("carrd.co", "Carrd", "saas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("gitbook.io", "GitBook", "docs", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("helpscout.net", "Help Scout", "saas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("uservoice.com", "UserVoice", "saas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("agilecrm.com", "Agile CRM", "saas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("ngrok.io", "ngrok", "tunnel", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("ngrok-free.app", "ngrok", "tunnel", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry(
        "trycloudflare.com", "Cloudflare Tunnel", "tunnel", True, ("CNAME",), CATALOG_REFERENCE
    ),
    ProviderEntry(
        "firebaseapp.com", "Firebase Hosting", "pages", True, ("CNAME",), CATALOG_REFERENCE
    ),
    ProviderEntry("web.app", "Firebase Hosting", "pages", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("appspot.com", "Google App Engine", "paas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry(
        "storage.googleapis.com",
        "Google Cloud Storage",
        "storage",
        True,
        ("CNAME",),
        CATALOG_REFERENCE,
    ),
    ProviderEntry("fly.dev", "Fly.io", "paas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("onrender.com", "Render", "paas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("railway.app", "Railway", "paas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("glitch.me", "Glitch", "paas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("repl.co", "Replit", "paas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry("replit.app", "Replit", "paas", True, ("CNAME",), CATALOG_REFERENCE),
    ProviderEntry(
        "digitaloceanspaces.com",
        "DigitalOcean Spaces",
        "storage",
        True,
        ("CNAME",),
        CATALOG_REFERENCE,
    ),
    ProviderEntry(
        "linodeobjects.com", "Linode Object Storage", "storage", True, ("CNAME",), CATALOG_REFERENCE
    ),
    ProviderEntry(
        "backblazeb2.com", "Backblaze B2", "storage", True, ("CNAME",), CATALOG_REFERENCE
    ),
    ProviderEntry("mailgun.org", "Mailgun", "email", True, ("MX",), CATALOG_REFERENCE),
    ProviderEntry("sendgrid.net", "Twilio SendGrid", "email", True, ("MX",), CATALOG_REFERENCE),
    ProviderEntry("sparkpostmail.com", "SparkPost", "email", True, ("MX",), CATALOG_REFERENCE),
)


def catalog(
    disable: frozenset[str] | set[str] = frozenset(),
    extra: tuple[ProviderEntry, ...] | list[ProviderEntry] = (),
) -> list[ProviderEntry]:
    """Return the effective provider catalog, deterministically ordered.

    *disable* matches either the ``suffix`` or the ``provider`` name.
    """
    disabled = {value.lower() for value in disable}
    entries = [
        entry
        for entry in _BASE
        if entry.suffix.lower() not in disabled and entry.provider.lower() not in disabled
    ]
    entries.extend(extra)
    entries.sort(key=lambda entry: (entry.suffix, entry.provider, entry.category))
    return entries


def match_provider(
    target: str, providers: list[ProviderEntry], record_type: str
) -> ProviderEntry | None:
    """Return the most specific provider entry for *target*, if any."""
    best: ProviderEntry | None = None
    for entry in providers:
        if record_type not in entry.applies_to:
            continue
        if not entry.matches(target):
            continue
        if best is None:
            best = entry
            continue
        best_specificity = len(best.suffix.replace("*", ""))
        candidate_specificity = len(entry.suffix.replace("*", ""))
        if candidate_specificity > best_specificity:
            best = entry
    return best

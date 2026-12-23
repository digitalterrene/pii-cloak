"""Built-in zero-egress deterministic PII and contextual NER recognizers."""

from __future__ import annotations

import re

import phonenumbers

from pii_cloak.recognizers.base import EntityRecognizer, RegexRecognizer
from pii_cloak.recognizers.validators import (
    is_valid_credit_card,
    is_valid_iban,
    is_valid_south_african_id,
    looks_like_person_name,
    shannon_entropy,
)
from pii_cloak.types import DetectedEntity, EntityType

SENSITIVE_JSON_KEY_MAP: dict[str, EntityType] = {
    "email": EntityType.EMAIL,
    "emailaddress": EntityType.EMAIL,
    "workemail": EntityType.EMAIL,
    "personalemail": EntityType.EMAIL,
    "clientemail": EntityType.EMAIL,
    "sender": EntityType.EMAIL,
    "recipient": EntityType.EMAIL,
    "from": EntityType.EMAIL,
    "to": EntityType.EMAIL,
    "cc": EntityType.EMAIL,
    "bcc": EntityType.EMAIL,
    "phone": EntityType.PHONE,
    "phonenumber": EntityType.PHONE,
    "mobile": EntityType.PHONE,
    "telephone": EntityType.PHONE,
    "whatsapp": EntityType.PHONE,
    "firstname": EntityType.PERSON,
    "lastname": EntityType.PERSON,
    "middlename": EntityType.PERSON,
    "fullname": EntityType.PERSON,
    "legalname": EntityType.PERSON,
    "displayname": EntityType.PERSON,
    "contactname": EntityType.PERSON,
    "recruitername": EntityType.PERSON,
    "address": EntityType.ADDRESS,
    "streetaddress": EntityType.ADDRESS,
    "homeaddress": EntityType.ADDRESS,
    "physicaladdress": EntityType.ADDRESS,
    "dateofbirth": EntityType.DOB,
    "dob": EntityType.DOB,
    "birthdate": EntityType.DOB,
    "idnumber": EntityType.SA_ID,
    "identitynumber": EntityType.SA_ID,
    "idno": EntityType.SA_ID,
    "nationalid": EntityType.SA_ID,
    "said": EntityType.SA_ID,
    "taxnumber": EntityType.TAX_ID,
    "vatnumber": EntityType.TAX_ID,
    "payeref": EntityType.TAX_ID,
    "accountnumber": EntityType.BANK_ACCOUNT,
    "bankaccount": EntityType.BANK_ACCOUNT,
    "branchcode": EntityType.BANK_ACCOUNT,
    "passportnumber": EntityType.PASSPORT,
    "ssn": EntityType.SSN,
    "iban": EntityType.IBAN,
}

_DATE_LIKE_RE = re.compile(r"^\d{4}[-/.]\d{2}[-/.]\d{2}$")
_PERSON_TRIGGER_RE = re.compile(
    r"\b(?:my\s+name\s+is|i\s+am|i'm|call\s+me|contact\s+person(?:\s+is)?|"
    r"recruiter(?:\s+is)?|hiring\s+manager(?:\s+is)?|dear|regards,|sincerely,|best,)\s+",
    re.IGNORECASE,
)
_CAPITALIZED_NAME_RE = re.compile(r"^[A-Z][a-zA-Z'-]+(?:\s+[A-Z][a-zA-Z'-]+){1,2}\b")
_HONORIFIC_NAME_RE = re.compile(
    r"\b(?:Mr|Mrs|Ms|Miss|Dr|Prof)\.?\s+([A-Z][a-zA-Z'-]+(?:\s+[A-Z][a-zA-Z'-]+){0,2})\b"
)


class PhoneRecognizer:
    """Multi-region phone recognizer backed by Google's `phonenumbers` library."""

    name = "builtin.phone"
    supported_entities = (EntityType.PHONE,)

    def __init__(self, regions: tuple[str, ...] = ("ZA", "US", "GB")) -> None:
        self.regions = regions

    def detect(self, text: str) -> list[DetectedEntity]:
        found: dict[tuple[int, int], DetectedEntity] = {}
        for region in self.regions:
            for match in phonenumbers.PhoneNumberMatcher(text, region):
                raw = match.raw_string.strip()
                if _DATE_LIKE_RE.match(raw):
                    continue
                digits = re.sub(r"\D", "", raw)
                if not (9 <= len(digits) <= 15):
                    continue
                key = (match.start, match.end)
                if key not in found:
                    found[key] = DetectedEntity(
                        entity_type=EntityType.PHONE,
                        value=text[match.start : match.end],
                        start=match.start,
                        end=match.end,
                        confidence=0.90,
                        recognizer=self.name,
                        metadata={"region": region},
                    )
        return list(found.values())


class ContextualPersonRecognizer:
    """Lightweight zero-ML contextual NER for person names (triggers + honorifics).

    Note: This recognizer only triggers on fixed introduction phrases, salutations, and
    honorific prefixes (e.g. "My name is ...", "Dr. ..."). For free-form unstructured prose
    names without context triggers, enable the optional `[spacy]` or `[gliner]` NER extra.
    """

    name = "builtin.contextual_person"
    supported_entities = (EntityType.PERSON,)

    def detect(self, text: str) -> list[DetectedEntity]:
        results: list[DetectedEntity] = []

        # 1. Self-introduction & salutation triggers (case-sensitive name capture)
        for trig in _PERSON_TRIGGER_RE.finditer(text):
            start = trig.end()
            name_match = _CAPITALIZED_NAME_RE.match(text[start:])
            if name_match and looks_like_person_name(name_match.group(0)):
                value = name_match.group(0)
                results.append(
                    DetectedEntity(
                        entity_type=EntityType.PERSON,
                        value=value,
                        start=start,
                        end=start + len(value),
                        confidence=0.82,
                        recognizer=self.name,
                    )
                )

        # 2. Honorific-prefixed names (Mr., Dr., Prof., etc.)
        for match in _HONORIFIC_NAME_RE.finditer(text):
            value = match.group(1)
            if looks_like_person_name(value):
                start, end = match.span(1)
                results.append(
                    DetectedEntity(
                        entity_type=EntityType.PERSON,
                        value=value,
                        start=start,
                        end=end,
                        confidence=0.86,
                        recognizer=self.name,
                    )
                )

        return results


def _is_high_entropy_secret(value: str) -> bool:
    return shannon_entropy(value) >= 3.2


def build_builtin_recognizers(
    *,
    phone_regions: tuple[str, ...] = ("ZA", "US", "GB"),
) -> list[EntityRecognizer]:
    """Builds the default suite of 12+ zero-ML, zero-egress recognizers."""
    return [
        # 1. API Secrets, cloud keys & JWTs
        RegexRecognizer(
            name="builtin.api_secret",
            entity_type=EntityType.API_SECRET,
            pattern=(
                r"\b(?:sk-(?:proj-|ant-)?[a-zA-Z0-9_-]{16,}|"
                r"AIza[0-9A-Za-z_-]{30,}|"
                r"gh[pousr]_[a-zA-Z0-9]{30,}|"
                r"AKIA[0-9A-Z]{16}|"
                r"xox[baprs]-[a-zA-Z0-9-]{16,}|"
                r"eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})\b"
            ),
            confidence=0.99,
            validator=_is_high_entropy_secret,
        ),
        # 2. Email addresses
        RegexRecognizer(
            name="builtin.email",
            entity_type=EntityType.EMAIL,
            pattern=r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}\b",
            confidence=0.99,
        ),
        # 3. Credit Card numbers (Luhn + IIN verified)
        RegexRecognizer(
            name="builtin.credit_card",
            entity_type=EntityType.CREDIT_CARD,
            pattern=r"\b(?:\d[ -]?){13,19}\b",
            confidence=0.95,
            validator=is_valid_credit_card,
        ),
        # 4. IBANs (ISO 7064 MOD-97 verified)
        RegexRecognizer(
            name="builtin.iban",
            entity_type=EntityType.IBAN,
            pattern=r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b",
            confidence=0.94,
            validator=is_valid_iban,
        ),
        # 5. South African 13-digit ID numbers
        RegexRecognizer(
            name="builtin.sa_id",
            entity_type=EntityType.SA_ID,
            pattern=r"\b\d{13}\b",
            confidence=0.96,
            validator=is_valid_south_african_id,
        ),
        # 6. US SSNs
        RegexRecognizer(
            name="builtin.ssn",
            entity_type=EntityType.SSN,
            pattern=r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b",
            confidence=0.95,
        ),
        # 7. Context-anchored Passport numbers
        RegexRecognizer(
            name="builtin.passport",
            entity_type=EntityType.PASSPORT,
            pattern=r"\bpassport(?:\s+(?:no\.?|num(?:ber)?|#))?\s*[:#-]?\s*([A-Z0-9]{6,12})\b",
            flags=re.IGNORECASE,
            capture_group=1,
            confidence=0.90,
            validator=lambda v: any(ch.isdigit() for ch in v),
        ),
        # 8. Context-anchored Dates of Birth
        RegexRecognizer(
            name="builtin.dob",
            entity_type=EntityType.DOB,
            pattern=(
                r"\b(?:dob|date\s+of\s+birth|birth\s*date|born(?:\s+on)?)\s*[:#-]?\s*"
                r"(\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/]\d{2,4}|"
                r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2},?\s+\d{4})\b"
            ),
            flags=re.IGNORECASE,
            capture_group=1,
            confidence=0.92,
        ),
        # 9. International & regional phone numbers
        PhoneRecognizer(regions=phone_regions),
        # 10. IPv4 addresses
        RegexRecognizer(
            name="builtin.ipv4",
            entity_type=EntityType.IP_ADDRESS,
            pattern=(
                r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
                r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
            ),
            confidence=0.85,
        ),
        # 11. Street & PO Box addresses
        RegexRecognizer(
            name="builtin.address",
            entity_type=EntityType.ADDRESS,
            pattern=(
                r"\b(?:\d{1,5}\s+[A-Z][a-zA-Z0-9.'-]+(?:\s+[A-Z][a-zA-Z0-9.'-]+){0,3}\s+"
                r"(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Boulevard|Blvd\.?|Drive|Dr\.?|"
                r"Lane|Ln\.?|Way|Close|Crescent|Cres\.?|Court|Ct\.?|Place|Pl\.?|Terrace|"
                r"Parkway|Pkwy\.?)(?:,\s*(?:Apt\.?|Suite|Ste\.?|Unit|#)\s*[A-Za-z0-9-]+)?|"
                r"P\.?O\.?\s*Box\s+\d{1,6})\b"
            ),
            confidence=0.84,
        ),
        # 12. Context-anchored SA tax / SARS / VAT / PAYE reference numbers
        RegexRecognizer(
            name="builtin.sa_tax_ref",
            entity_type=EntityType.TAX_ID,
            pattern=(
                r"\b(?:tax(?:\s+(?:no\.?|num(?:ber)?|ref(?:erence)?))?|"
                r"sars(?:\s+(?:no\.?|num(?:ber)?|ref(?:erence)?))?|"
                r"vat(?:\s+(?:no\.?|num(?:ber)?|reg(?:istration)?))?|"
                r"paye(?:\s+(?:no\.?|num(?:ber)?|ref(?:erence)?))?)"
                r"\s*[:#-]?\s*([0-9/]{8,14})\b"
            ),
            flags=re.IGNORECASE,
            capture_group=1,
            confidence=0.90,
            validator=lambda v: sum(ch.isdigit() for ch in v) >= 8,
        ),
        # 13. Context-anchored bank account numbers
        RegexRecognizer(
            name="builtin.bank_account",
            entity_type=EntityType.BANK_ACCOUNT,
            pattern=(
                r"\b(?:bank\s+)?account(?:\s+(?:no\.?|num(?:ber)?|#))?"
                r"\s*[:#-]?\s*(\d{7,16})\b"
            ),
            flags=re.IGNORECASE,
            capture_group=1,
            confidence=0.88,
        ),
        # 14. Lightweight contextual NER for person names
        ContextualPersonRecognizer(),
    ]

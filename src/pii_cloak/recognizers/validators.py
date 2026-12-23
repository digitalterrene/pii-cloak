"""Cryptographic, checksum, and linguistic validators for high-precision PII detection."""

from __future__ import annotations

import datetime
import math
import re
from collections import Counter

_DIGITS_ONLY_RE = re.compile(r"^\d+$")
_SA_ID_RE = re.compile(r"^\d{13}$")
_CAPITALIZED_WORD_RE = re.compile(r"^[A-Z][a-zA-Z'-]+$")

PERSON_STOP_WORDS: frozenset[str] = frozenset(
    {
        "a", "an", "the", "i", "me", "my", "we", "our", "you", "your", "he", "she",
        "they", "it", "this", "that", "here", "there", "looking", "trying", "working",
        "building", "helping", "writing", "applying", "available", "interested",
        "ready", "happy", "glad", "sorry", "sure", "okay", "fine", "great", "good",
        "senior", "junior", "lead", "staff", "principal", "engineer", "developer",
        "designer", "manager", "director", "founder", "ceo", "cto", "recruiter",
        "team", "support", "hello", "everyone", "all", "profile", "resume",
        "authentic", "authenticprofile", "monday", "tuesday", "wednesday",
        "thursday", "friday", "saturday", "sunday", "january", "february", "march",
        "april", "may", "june", "july", "august", "september", "october", "november",
        "december", "south", "africa", "united", "states", "kingdom", "cape", "town",
        "johannesburg", "pretoria", "london", "new", "york", "san", "francisco",
    }
)


def passes_luhn(digits_only: str) -> bool:
    """Validates a digit string using the ISO/IEC 7812 Luhn checksum algorithm."""
    if not _DIGITS_ONLY_RE.match(digits_only):
        return False
    total = 0
    should_double = False
    for ch in reversed(digits_only):
        digit = ord(ch) - 48
        if should_double:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
        should_double = not should_double
    return total % 10 == 0


def is_valid_south_african_id(raw: str) -> bool:
    """Validates a 13-digit South African ID number (real YYMMDD date + citizenship + Luhn)."""
    if not _SA_ID_RE.match(raw):
        return False
    yy = int(raw[0:2])
    month = int(raw[2:4])
    day = int(raw[4:6])
    citizenship = raw[10]
    if citizenship not in ("0", "1"):
        return False
    # Accept if YYMMDD is a valid calendar date in either the 1900s or 2000s
    # (rejects impossible dates such as 990230 or 000431).
    valid_date = False
    for century in (1900, 2000):
        try:
            datetime.date(century + yy, month, day)
            valid_date = True
            break
        except ValueError:
            continue
    if not valid_date:
        return False
    return passes_luhn(raw)


def is_valid_credit_card(raw: str) -> bool:
    """Validates major payment card numbers (13-19 digits, IIN prefix, Luhn, non-SA-ID)."""
    digits = re.sub(r"\D", "", raw)
    if len(digits) < 13 or len(digits) > 19:
        return False
    if digits[0] not in ("2", "3", "4", "5", "6"):
        return False
    if len(digits) == 13 and is_valid_south_african_id(digits):
        return False
    return passes_luhn(digits)


def is_valid_iban(raw: str) -> bool:
    """Validates an IBAN using length bounds and ISO 7064 MOD-97-10 checksum."""
    compact = re.sub(r"\s+", "", raw).upper()
    if len(compact) < 15 or len(compact) > 34:
        return False
    if not compact[:2].isalpha() or not compact[2:4].isdigit():
        return False
    rearranged = compact[4:] + compact[:4]
    numeric_parts: list[str] = []
    for ch in rearranged:
        if ch.isdigit():
            numeric_parts.append(ch)
        elif ch.isalpha():
            numeric_parts.append(str(ord(ch) - 55))
        else:
            return False
    return int("".join(numeric_parts)) % 97 == 1


def shannon_entropy(value: str) -> float:
    """Computes Shannon entropy (bits per character) for secret/token verification."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def looks_like_person_name(candidate: str) -> bool:
    """Heuristic filter rejecting stop words, titles, and non-name tokens."""
    words = candidate.strip().split()
    if not (1 <= len(words) <= 4):
        return False
    for word in words:
        clean = word.strip("'\"-")
        if not (2 <= len(clean) <= 28):
            return False
        if not _CAPITALIZED_WORD_RE.match(clean):
            return False
        if clean.lower() in PERSON_STOP_WORDS:
            return False
    return True

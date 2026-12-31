"""One phone number written in many ways (IDN-13). Pure code.

Two people are only said to share a number when it is the same one from the country code on. A
number without that code is completed with the country the person says to be in. When neither is
there, only the digits that were typed can be compared, and only with others like that: 0171 234567
is one number in Berlin and another one in Vienna.

Only a complete number says something about a person: 555-0142 is somebody else's in every city.
How long a complete one is depends on the country. When it cannot be told, there is nothing to
compare: a sign that is missed is better than one that is wrong. The same goes for a number with an
extension.
"""

import re
from collections.abc import Collection

_NORTH_AMERICA = {
    "US", "CA", "AG", "AI", "AS", "BB", "BM", "BS", "DM", "DO", "GD", "GU", "JM", "KN", "KY",
    "LC", "MP", "MS", "PR", "SX", "TC", "TT", "VC", "VG", "VI",
}  # fmt: skip
_CODES = {
    country: code
    for code, countries in {
        "7": "RU KZ", "20": "EG", "27": "ZA", "30": "GR", "31": "NL", "32": "BE", "33": "FR",
        "34": "ES", "36": "HU", "39": "IT VA", "40": "RO", "41": "CH", "43": "AT",
        "44": "GB GG JE IM", "45": "DK", "46": "SE", "47": "NO SJ", "48": "PL", "49": "DE",
        "51": "PE", "52": "MX", "53": "CU", "54": "AR", "55": "BR", "56": "CL", "57": "CO",
        "58": "VE", "60": "MY", "61": "AU CX CC", "62": "ID", "63": "PH", "64": "NZ", "65": "SG",
        "66": "TH", "81": "JP", "82": "KR", "84": "VN", "86": "CN", "90": "TR", "91": "IN",
        "92": "PK", "93": "AF", "94": "LK", "95": "MM", "98": "IR", "211": "SS", "212": "MA EH",
        "213": "DZ", "216": "TN", "218": "LY", "220": "GM", "221": "SN", "222": "MR", "223": "ML",
        "224": "GN", "225": "CI", "226": "BF", "227": "NE", "228": "TG", "229": "BJ", "230": "MU",
        "231": "LR", "232": "SL", "233": "GH", "234": "NG", "235": "TD", "236": "CF", "237": "CM",
        "238": "CV", "239": "ST", "240": "GQ", "241": "GA", "242": "CG", "243": "CD", "244": "AO",
        "245": "GW", "246": "IO", "248": "SC", "249": "SD", "250": "RW", "251": "ET", "252": "SO",
        "253": "DJ", "254": "KE", "255": "TZ", "256": "UG", "257": "BI", "258": "MZ", "260": "ZM",
        "261": "MG", "262": "RE YT", "263": "ZW", "264": "NA", "265": "MW", "266": "LS",
        "267": "BW", "268": "SZ", "269": "KM", "290": "SH", "291": "ER", "297": "AW", "298": "FO",
        "299": "GL", "350": "GI", "351": "PT", "352": "LU", "353": "IE", "354": "IS", "355": "AL",
        "356": "MT", "357": "CY", "358": "FI AX", "359": "BG", "370": "LT", "371": "LV",
        "372": "EE", "373": "MD", "374": "AM", "375": "BY", "376": "AD", "377": "MC", "378": "SM",
        "380": "UA", "381": "RS", "382": "ME", "385": "HR", "386": "SI", "387": "BA", "389": "MK",
        "420": "CZ", "421": "SK", "423": "LI", "500": "FK", "501": "BZ", "502": "GT", "503": "SV",
        "504": "HN", "505": "NI", "506": "CR", "507": "PA", "508": "PM", "509": "HT",
        "590": "GP BL MF", "591": "BO", "592": "GY", "593": "EC", "594": "GF", "595": "PY",
        "596": "MQ", "597": "SR", "598": "UY", "599": "CW BQ", "670": "TL", "672": "NF",
        "673": "BN", "674": "NR", "675": "PG", "676": "TO", "677": "SB", "678": "VU", "679": "FJ",
        "680": "PW", "681": "WF", "682": "CK", "683": "NU", "685": "WS", "686": "KI", "687": "NC",
        "688": "TV", "689": "PF", "690": "TK", "691": "FM", "692": "MH", "850": "KP", "852": "HK",
        "853": "MO", "855": "KH", "856": "LA", "880": "BD", "886": "TW", "960": "MV", "961": "LB",
        "962": "JO", "963": "SY", "964": "IQ", "965": "KW", "966": "SA", "967": "YE", "968": "OM",
        "970": "PS", "971": "AE", "972": "IL", "973": "BH", "974": "QA", "975": "BT", "976": "MN",
        "977": "NP", "992": "TJ", "993": "TM", "994": "AZ", "995": "GE", "996": "KG", "998": "UZ",
    }.items()
    for country in countries.split()
}  # fmt: skip
_KEEPS_THE_ZERO = {"IT", "VA", "SM", "CI", "CG", "GA", "BJ"}  # it is part of the number there

# How many digits a complete number has inside a country, without the zero in front. No length is
# listed that a local number (without its area code) can have there as well: in Taiwan some complete
# numbers have eight digits, but so has every local one in Taipei, so only nine is listed.
_LENGTHS: dict[str, tuple[int, ...]] = {
    country: lengths
    for lengths, countries in {
        (6,): "AD FO GL NC",
        (7,): "IS MV SC GM GY BN FJ AW BZ KM ST CV PW FM MH",
        (7, 8): "EE",
        (8,): "DK NO SJ SG HK MO LV LT MT CY TN QA KW BH OM CR SV GT HN NI PA BO HT TG NE ML BF MR "
        "MD AM SI MN UY",
        (8, 9): "BE HU HR BG RS TH PE EC AE IL JO",
        (8, 9, 10): "NZ",
        (9, 10): "GB GG JE IM FI AX KR JP MY VN EG PK",
        (9, 10, 11): "ID",
        (10,): "RU KZ GR IN TR MX AR CO VE PH BD IR NG CI BJ",
        (10, 11): "DE AT CN BR",
    }.items()
    for country in countries.split()
}
_USUAL = (9,)  # everywhere else: the most common one, and longer than any local number
# Area codes and numbers differ in length there. A zero in front says that the area code is written.
_ANY_LENGTH_AFTER_A_ZERO = {"DE", "AT", "GB", "SE", "FI", "IE"}
_BY_CODE: dict[str, list[str]] = {}
for _country, _code in _CODES.items():
    _BY_CODE.setdefault(_code, []).append(_country)
_LONGEST = 15  # digits, with the country code


def _filler(digits: str) -> bool:
    return len(set(digits[-7:])) == 1 or digits in "0123456789" * 3


def one_way(written: str, country: str | None) -> str | None:
    """The number in one way of writing it, or None when there is no complete one in it. `written`
    has no letters in other scripts left (NFKC); `country` is where the person says to be."""
    text = re.sub(r"\(\s*0\s*\)", "", written) if re.match(r"\s*(\+|00)", written) else written
    digits = re.sub(r"[\W_]+", "", text)
    if not re.fullmatch(r"[0-9]+", digits, re.ASCII) or _filler(digits):
        return None
    abroad = _with_code(digits, country, plus=text.strip().startswith("+"))
    if abroad is not None:
        return f"+{abroad}" if _is_full(abroad) else None
    if country in _NORTH_AMERICA:
        national = digits[1:] if len(digits) == 11 and digits[0] == "1" else digits
        return f"+1{national}" if len(national) == 10 else None
    if country is None or country not in _CODES:
        # Nobody can say where it is. No local number has ten digits, so at least it is complete.
        return f"{country or '?'} {digits}" if 10 <= len(digits) <= _LONGEST else None
    inside = _national(digits, country)
    code = _CODES[country]
    lost = digits[len(code) :] if digits.startswith(code) else ""  # a spreadsheet drops the plus
    if _complete(lost, country):
        return f"+{digits}" if inside is None else None  # it could be either
    return None if inside is None else f"+{code}{inside}"


def _with_code(digits: str, country: str | None, *, plus: bool) -> str | None:
    """The digits from the country code on, when it is written as one dials abroad."""
    if plus:
        return digits
    if digits.startswith("00"):
        return digits[2:]
    if country in _NORTH_AMERICA and digits.startswith("011"):
        return digits[3:]
    return None


def _is_full(digits: str) -> bool:
    """Is it long enough for its country? Somebody can write a country code and forget the area."""
    if digits.startswith("1"):
        return len(digits) == 11
    if len(digits) > _LONGEST:
        return False
    code = next((digits[:n] for n in (3, 2, 1) if digits[:n] in _BY_CODE), None)
    if code is None:
        return len(digits) >= 10
    shortest = min(min(_LENGTHS.get(c, _USUAL)) for c in _BY_CODE[code])
    return len(digits) - len(code) >= min(shortest, 8)


def _complete(national: str, country: str) -> bool:
    """`national` has no zero in front, except where that belongs to the number."""
    if country in ("IT", "VA", "SM"):  # 06 and the number, or a mobile that starts with 3
        if national.startswith("0"):
            return 8 <= len(national) <= 11
        return national.startswith("3") and len(national) in (9, 10)
    lengths: Collection[int] = _LENGTHS.get(country, _USUAL)
    return len(national) in lengths


def _national(digits: str, country: str) -> str | None:
    """The digits after the country code, or None when the number is not a complete one there."""
    if country in _KEEPS_THE_ZERO:
        return digits if _complete(digits, country) else None
    if country in ("RU", "KZ") and len(digits) == 11 and digits[0] == "8":
        return digits[1:]
    prefix = "06" if country == "HU" else "0"
    if not digits.startswith(prefix):
        return digits if _complete(digits, country) else None
    national = digits[len(prefix) :]
    if country in _ANY_LENGTH_AFTER_A_ZERO and 8 <= len(national) <= 12:
        return national
    return national if _complete(national, country) else None

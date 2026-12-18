"""Safe JUnit XML parser for pytest, Jest, JUnit/Maven, Gradle, Go, Cargo, and Playwright reports."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass

# Reject XML entity / DTD expansion (XXE & Billion Laughs defense)
_FORBIDDEN_XML_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


@dataclass(frozen=True)
class ParsedTestCase:
    test_id: str
    status: str  # passed | failed | error | skipped
    duration_seconds: float
    error_message: str = ""


def parse_junit_xml(xml_content: str) -> list[ParsedTestCase]:
    """Parse JUnit XML into structured test case results with strict XXE rejection."""
    if not xml_content or not xml_content.strip():
        raise ValueError("JUnit XML content is empty.")
    if _FORBIDDEN_XML_RE.search(xml_content):
        raise ValueError("Unsafe XML rejected: DOCTYPE and ENTITY declarations are not permitted.")

    try:
        root = ET.fromstring(xml_content.strip())
    except ET.ParseError as exc:
        raise ValueError(f"Invalid JUnit XML: {exc}") from exc

    cases: list[ParsedTestCase] = []
    # Support both <testsuites><testsuite><testcase/></testsuite></testsuites> and root <testsuite>
    for tc in root.iter("testcase"):
        classname = (tc.attrib.get("classname") or "").strip()
        name = (tc.attrib.get("name") or "").strip()
        if not name and not classname:
            continue
        test_id = f"{classname}::{name}" if classname and name else (name or classname)
        test_id = test_id[:320]

        try:
            duration = float(tc.attrib.get("time") or 0.0)
        except ValueError:
            duration = 0.0

        failure_el = tc.find("failure")
        error_el = tc.find("error")
        skipped_el = tc.find("skipped")

        if failure_el is not None:
            status = "failed"
            msg = (failure_el.attrib.get("message") or "") + "\n" + (failure_el.text or "")
        elif error_el is not None:
            status = "error"
            msg = (error_el.attrib.get("message") or "") + "\n" + (error_el.text or "")
        elif skipped_el is not None:
            status = "skipped"
            msg = skipped_el.attrib.get("message") or ""
        else:
            status = "passed"
            msg = ""

        cases.append(
            ParsedTestCase(
                test_id=test_id,
                status=status,
                duration_seconds=max(0.0, duration),
                error_message=msg.strip()[:2000],
            )
        )

    return cases

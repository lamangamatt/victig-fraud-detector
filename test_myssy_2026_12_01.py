#!/usr/bin/env python3
"""Regression tests for Myssy's 2026-12-01 'Detector Miss' W-2.

The sample (structurally broken W-2: missing borders, slanted box lines
forming triangular wedges, wrong OMB control number) scored only MEDIUM 60.
Two deterministic checks were added:
  1. _check_w2_omb_number   -- W-2 printing an OMB number other than 1545-0008
  2. _check_form_line_geometry -- vector form grid with slanted ruled lines

Run as a plain script: python3 test_myssy_2026_12_01.py
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from document_analyzer import DocumentAnalyzer

SAMPLE = "/Users/mattvisser/clawd/victig-fraud/myssy-2026-12-01/2025 W2.pdf"
CONTROL_NO_OMB = "/Users/mattvisser/clawd/victig-fraud-detector/test-samples/myssy_2023_W2_test.pdf"

GEOM = 'Misaligned Form Lines (Broken Form Grid)'
OMB = 'Wrong OMB Control Number for a W-2'

passed = failed = 0
def check(name, cond):
    global passed, failed
    if cond:
        passed += 1; print(f"  ok  {name}")
    else:
        failed += 1; print(f"  FAIL {name}")

def titles_for(path):
    a = DocumentAnalyzer()
    a.analyze(path, doc_type="W-2")
    return [f['title'] for f in a.flags], a

print("OMB-number unit checks (text-level)")
a = DocumentAnalyzer()
a._check_w2_omb_number("Form W-2 ... OMB No. 1545-0029 ... wages")
check("1545-0029 alone flags", any(f['title'] == OMB for f in a.flags))

a = DocumentAnalyzer()
a._check_w2_omb_number("Form W-2 ... OMB No. 1545-0008 ... wages")
check("1545-0008 alone does not flag", not any(f['title'] == OMB for f in a.flags))

a = DocumentAnalyzer()
a._check_w2_omb_number("OMB No. 1545-0008 ... second copy OMB No. 1545-0029")
check("correct number anywhere suppresses the flag", not any(f['title'] == OMB for f in a.flags))

a = DocumentAnalyzer()
a._check_w2_omb_number("Form W-2 Wage and Tax Statement 2025, no control number text")
check("no OMB text does not flag", not any(f['title'] == OMB for f in a.flags))

a = DocumentAnalyzer()
a._check_w2_omb_number("ref 1545-0029 appears without the OMB label")
check("bare number without 'OMB No.' label does not flag", not any(f['title'] == OMB for f in a.flags))

if os.path.exists(SAMPLE):
    print("Full-document checks on the 2026-12-01 sample")
    titles, a = titles_for(SAMPLE)
    check("sample fires geometry flag", GEOM in titles)
    check("sample fires OMB flag", OMB in titles)
    check("sample risk is HIGH", a._calculate_risk_level(a.risk_score) in ("HIGH", "CRITICAL") or a.risk_score >= 70)
    geom_flag = next(f for f in a.flags if f['title'] == GEOM)
    check("geometry flag is a reason, not a verdict",
          'fraud' not in geom_flag['description'].lower().replace('fraud indicator', '')
          and 'fake' not in geom_flag['description'].lower())
else:
    print(f"  skip: sample not found at {SAMPLE}")

if os.path.exists(CONTROL_NO_OMB):
    print("Negative control (legit-format archive W-2)")
    titles, _ = titles_for(CONTROL_NO_OMB)
    check("control does not fire geometry flag", GEOM not in titles)
    check("control does not fire OMB flag", OMB not in titles)
else:
    print(f"  skip: control not found at {CONTROL_NO_OMB}")

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)

"""
Document Analyzer v2.5
Enhanced fraud detection with AI vision analysis for employment AND education documents.

v2.5 Updates (August 10, 2026):
- Added Diploma, Transcript, and Professional License/Certification document types
- Diploma mill detection against documented US Dept of Ed / Oregon ODA lists
- Recognized US accreditor detection (regional and programmatic)
- Transcript GPA math validation against extracted courses
- Latin honors GPA threshold validation (cum laude, magna, summa)
- Legitimate education source recognition (Parchment, National Student
  Clearinghouse, MyCreds, Ellucian, Workday Student, etc.)
- Professional certification issuer recognition (AICPA, PMI, ISACA,
  state licensing bodies, medical boards, bar associations)
- Education-specific AI vision prompt (skips W-2/box-numbering noise)

v2.3 Updates (June 19, 2026 - based on Myssy Clayson's input):
- Added structural box-numbering checks (e.g., three "13" boxes without a/b/c suffixes)
- Added overlapping text / collision detection inside form fields
- AI vision prompt now explicitly validates official W-2/1099 box layout

v2.2 Updates (April 30, 2026):
- Added grayscale variance detection to catch "printed over template" fraud
- Detects inconsistent text darkness (multiple print passes)
- Detects bimodal darkness patterns (template overlay indicator)

v2.1 Updates (April 2026 - based on Myssy Clayson's input):
- Added future-dated document detection for W-2s and 1099s
- Added 87-prefix EIN flagging (high fraud risk)
- Added EIN geographic mismatch detection
- Enhanced invalid field value detection ("NOT NEEDED", etc.)
- Added Box 14 code validation
- Added employer name formatting checks
- Added 1099 bulk filing platform detection
- Added random account number pattern detection
"""

import os
import re
import base64
import json
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
from pathlib import Path
import hashlib
from collections import Counter

# PDF handling
try:
    import fitz  # PyMuPDF
    HAS_PYMUPDF = True
except ImportError:
    HAS_PYMUPDF = False

# Image handling
from PIL import Image, ImageFilter, ImageChops, ImageStat
import io
import numpy as np

# OCR
try:
    import pytesseract
    HAS_TESSERACT = True
except ImportError:
    HAS_TESSERACT = False

# AI Analysis
try:
    import anthropic
    HAS_ANTHROPIC = True
except ImportError:
    HAS_ANTHROPIC = False


class DocumentAnalyzer:
    """Enhanced document fraud detection with AI capabilities."""
    
    # Known legitimate payroll software.  Keys are LOWER-CASED substrings
    # matched against PDF creator/producer/software fields.  Include full
    # brand names in addition to the acronym: ADP outputs identify as
    # "Automatic Data Processing" in PDF metadata, not "ADP".
    LEGITIMATE_CREATORS = {
        'adp': 'ADP Payroll',
        'automatic data processing': 'ADP Payroll',
        'paychex': 'Paychex',
        'gusto': 'Gusto',
        'workday': 'Workday',
        'ultipro': 'UltiPro/UKG',
        'ceridian': 'Ceridian Dayforce',
        'dayforce': 'Ceridian Dayforce',
        'paylocity': 'Paylocity',
        'paycom': 'Paycom',
        'bamboohr': 'BambooHR',
        'namely': 'Namely',
        'zenefits': 'Zenefits',
        'quickbooks': 'QuickBooks',
        'sage': 'Sage',
        'oracle': 'Oracle HCM',
        'sap': 'SAP SuccessFactors',
        'kronos': 'Kronos/UKG',
        'adp workforce': 'ADP Workforce Now',
        'intuit': 'Intuit Payroll',
        'square': 'Square Payroll',
        'rippling': 'Rippling',
    }
    
    # Suspicious creation tools - weighted by risk
    # Scores reduced 2026-05-21 to reduce false positives from common legitimate scenarios
    SUSPICIOUS_CREATORS = {
        # Very high risk - headless browsers used by pay stub generator sites
        # (e.g. PayStubFast, ThePayStubs, StubCreator, Real Check Stubs).
        # No legitimate payroll system generates PDFs via a headless browser;
        # this is a near-definitive sign of a web-based pay stub generator.
        # 2026-12-07 (Myssy Clayson, file 2837543, Amber Anderson / PayStubFast).
        'headlesschrome': ('Headless Chrome (pay stub generator)', 55),
        'headless chrome': ('Headless Chrome (pay stub generator)', 55),
        'skia/pdf': ('Skia/PDF via Headless Browser', 45),   # Chrome/Chromium PDF engine
        'pdf vue': ('PDF Vue (pay stub generator platform)', 50),
        'paystub': ('Pay Stub Generator Software', 55),
        'stubcreator': ('StubCreator (pay stub generator)', 55),
        'thepaystubs': ('ThePayStubs (pay stub generator)', 55),
        'realcheckstubs': ('Real Check Stubs (pay stub generator)', 55),
        # High risk - image editors (these are genuinely suspicious)
        'photoshop': ('Adobe Photoshop', 45),
        'gimp': ('GIMP', 40),
        'illustrator': ('Adobe Illustrator', 40),
        'inkscape': ('Inkscape', 35),
        'affinity': ('Affinity', 35),
        'pixelmator': ('Pixelmator', 35),
        'paint.net': ('Paint.NET', 30),
        
        # Medium risk - document editors (reduced - HR legitimately uses these)
        'canva': ('Canva', 30),
        'microsoft word': ('Microsoft Word', 12),  # Reduced from 25 - HR uses Word
        'libreoffice': ('LibreOffice', 15),
        'openoffice': ('OpenOffice', 15),
        'pages': ('Apple Pages', 12),
        'google docs': ('Google Docs', 12),
        
        # PDF editors - medium-high risk
        'acrobat pro': ('Adobe Acrobat Pro', 20),  # Reduced - sometimes used legitimately
        'pdf editor': ('PDF Editor', 35),
        'foxit': ('Foxit PDF', 20),
        'nitro': ('Nitro PDF', 20),
        'smallpdf': ('SmallPDF', 30),
        'ilovepdf': ('iLovePDF', 30),
        'sejda': ('Sejda', 30),
        'pdf-xchange': ('PDF-XChange', 20),
        'pdfelement': ('PDFelement', 25),
        
        # Low/no risk - common legitimate tools
        'preview': ('macOS Preview', 5),  # Reduced from 15 - just scanning
        'microsoft print': ('Microsoft Print to PDF', 0),  # Reduced from 10 - completely normal
    }
    
    # Legitimate redaction tools - should not be penalized when redactions detected
    REDACTION_TOOLS = {
        'acrobat': 'Adobe Acrobat',
        'acrobat pro': 'Adobe Acrobat Pro',
        'preview': 'macOS Preview',
        'foxit': 'Foxit PDF',
        'pdf-xchange': 'PDF-XChange',
        'apple markup': 'iOS/iPadOS Markup',
        'markup': 'Markup Tool',
        'photos': 'Photos App',
        'snapseed': 'Snapseed',
        'picsart': 'PicsArt',
    }
    
    # Patterns that indicate intentional redaction
    REDACTION_PATTERNS = [
        r'xxx-xx-\d{4}',      # Redacted SSN (last 4 visible)
        r'\*{3}-\*{2}-\d{4}', # Redacted SSN with asterisks
        r'xxx-xx-xxxx',        # Fully redacted SSN
        r'\*{4,}',             # Multiple asterisks
        r'x{4,}',              # Multiple x's
        r'\[redacted\]',       # Explicit redaction marker
        r'\[removed\]',        # Removal marker
        r'account.*x{4}',      # Redacted account number
        r'x{4}\d{4}',          # Last 4 of account visible
    ]

    # EIN state prefix mapping (historical assignments)
    # Note: Online applications can get any prefix, but mismatches are still suspicious
    EIN_STATE_PREFIXES = {
        '01': ['AL'], '02': ['AL'], '03': ['FL'], '04': ['FL'], '05': ['FL'], '06': ['FL'],
        '10': ['GA'], '11': ['GA'], '12': ['GA'],
        '13': ['SC'], '14': ['SC'], '15': ['MS'], '16': ['MS'],
        '20': ['VA'], '21': ['VA'], '22': ['VA'], '23': ['WV'], '24': ['NC'], '25': ['NC'],
        '26': ['DE'], '27': ['MD'], '28': ['MD'], '29': ['DC'],
        '30': ['WI'], '31': ['WI'], '32': ['WI'], '33': ['IN'], '34': ['IN'], '35': ['KY'],
        '36': ['IL', 'IN'],  # Shared prefix
        '37': ['MI'], '38': ['MI'], '39': ['OH'], '40': ['OH'], '41': ['OH'],
        '42': ['TN'], '43': ['TN'], '44': ['OK'], '45': ['OK'],
        '46': ['KS'], '47': ['IA'], '48': ['MN'], '49': ['NE'],
        '50': ['ND'], '51': ['SD'], '52': ['MT'], '53': ['ID'], '54': ['WY'],
        '55': ['CO'], '56': ['CO'], '57': ['AZ'], '58': ['NM'], '59': ['UT'], '60': ['NV'],
        '61': ['CA'], '62': ['CA'], '63': ['CA'], '64': ['CA'], '65': ['CA'], '66': ['CA'],
        '67': ['OR'], '68': ['WA'], '69': ['AK'], '70': ['HI'],
        '71': ['AR'], '72': ['AR'], '73': ['LA'], '74': ['TX'], '75': ['TX'], '76': ['TX'],
        '77': ['MO'], '78': ['MO'],
        '80': ['NY'], '81': ['NY'], '82': ['NY'], '83': ['NY'], '84': ['NY'], '85': ['NY'],
        '86': ['NY'], '87': ['ONLINE'],  # IRS online applications - HIGH FRAUD RISK
        '88': ['ONLINE'],  # IRS online applications - HIGH FRAUD RISK
        '90': ['CT'], '91': ['RI'], '92': ['NJ'], '93': ['PA'], '94': ['PA'], '95': ['PA'],
        '98': ['MA'], '99': ['ME', 'VT', 'NH'],
    }
    
    # Known valid Box 14 codes (W-2)
    KNOWN_BOX14_CODES = {
        # Standard IRS codes
        'A', 'B', 'C', 'D', 'DD', 'E', 'EE', 'F', 'FF', 'G', 'GG', 'H', 'HH',
        'J', 'K', 'L', 'M', 'N', 'P', 'Q', 'R', 'S', 'T', 'V', 'W', 'Y', 'Z',
        'AA', 'BB', 'CC',
        # Common employer-reported items (text labels)
        'UNION', 'DUES', 'RETIRE', '401K', '401(K)', '403B', '457', 'PENSION',
        'MEDICAL', 'DENTAL', 'VISION', 'HSA', 'FSA', 'LIFE', 'LTD', 'STD',
        'HEALTH', 'INSURANCE', 'PARKING', 'TRANSIT', 'EDUC', 'TUITION',
        'ROTH', 'SIMPLE', 'SEP', 'ERISA',
    }

    # State/local Box 14 codes commonly seen on employer-issued W-2s.
    # 2026-09-02 (Myssy Clayson, file 2745525): the AI vision model misread
    # an ADP W-2 Box 14 "51.11 QOC" as "G1-1 GOC" and flagged it as
    # placeholder text. Widening the known-code list plus updating the AI
    # prompt and post-processing filter (see _looks_like_multi_copy_false_positive)
    # is the belt-and-suspenders backstop.
    KNOWN_BOX14_CODES = KNOWN_BOX14_CODES | {
        # New York (very common on ADP-issued NY W-2s)
        'QOC', 'NYPSL', 'NYPSL-E', 'NYSDI', 'NYSDI-E', 'NYPFL', 'NYPFL-E',
        'PFL', 'SDI', 'PSL', 'DBL',
        # California
        'CASDI', 'CASDI-E', 'CA-SDI', 'CAPFL',
        # New Jersey / Rhode Island / Washington / Massachusetts / Oregon
        'NJSDI', 'NJFLI', 'NJSUI', 'RISDI', 'RITDI', 'WAPFML', 'MAPFML',
        'ORPFML', 'ORSTT', 'ORSTTW',
        # Miscellaneous common employer codes
        'IMP', 'IMPLIFE', 'GTL', 'GTLI', 'MOVING', 'RELO', 'SICK',
        'PTO', 'HOLIDAY', 'BONUS', 'COMM', 'ESPP', 'RSU', 'CLERGY',
    }
    
    # AI-related indicators - highest risk
    AI_INDICATORS = [
        ('chatgpt', 50),
        ('openai', 45),
        ('anthropic', 45),
        ('midjourney', 50),
        ('dall-e', 50),
        ('stable diffusion', 50),
        ('ai generated', 50),
        ('generated by ai', 50),
    ]
    
    # Expected tax withholding ranges by income bracket (2024 US)
    TAX_BRACKETS = [
        (11600, 0.10, 0.15),    # 10% bracket - expect 5-15%
        (47150, 0.12, 0.20),    # 12% bracket - expect 10-20%
        (100525, 0.22, 0.28),   # 22% bracket - expect 18-28%
        (191950, 0.24, 0.32),   # 24% bracket - expect 20-32%
        (243725, 0.32, 0.38),   # 32% bracket - expect 28-38%
        (609350, 0.35, 0.42),   # 35% bracket - expect 32-42%
        (float('inf'), 0.37, 0.45),  # 37% bracket
    ]

    # ==========================================================
    # EDUCATION DOCUMENT VERIFICATION (v2.5)
    # ==========================================================
    # Support for diplomas, academic transcripts, and
    # professional licenses/certifications.

    # Legitimate education document exchange platforms and
    # student information systems. If a diploma or transcript
    # was produced by one of these, it is a strong positive signal.
    LEGITIMATE_EDUCATION_SOURCES = {
        'parchment': 'Parchment',
        'national student clearinghouse': 'National Student Clearinghouse',
        'studentclearinghouse': 'National Student Clearinghouse',
        'mycreds': 'MyCreds (ARUCC)',
        'credentials solutions': 'Credentials Solutions',
        'credentialsinc': 'Credentials Solutions',
        'scrip-safe': 'Scrip-Safe',
        'scripsafe': 'Scrip-Safe',
        'digitary': 'Digitary CORE',
        'ellucian': 'Ellucian (Banner/Colleague)',
        'banner': 'Ellucian Banner',
        'colleague': 'Ellucian Colleague',
        'workday student': 'Workday Student',
        'peoplesoft campus': 'PeopleSoft Campus Solutions',
        'jenzabar': 'Jenzabar',
        'campus nexus': 'Campus Nexus',
        'technolutions slate': 'Technolutions Slate',
        'blackbaud education': 'Blackbaud Education',
        'anthology': 'Anthology',
    }

    # Documented US diploma mills. Conservative list drawn from
    # US GAO reports (GAO-04-1096T), Oregon Office of Degree
    # Authorization unaccredited list, Michigan Dept of Education,
    # and academic-integrity research (Ezell & Bear, 2005).
    # NOTE: A hit here strongly implies fraud. Do not add real
    # institutions to this list without documentation.
    KNOWN_DIPLOMA_MILLS = {
        'almeda university',
        'almeda college',
        'ashwood university',
        'belford university',
        'belford high school',
        'columbia state university',
        'concordia college and university',
        'headway university',
        'hill university',
        'kensington university',
        'lasalle university (louisiana)',
        'nation university',
        'panworld global university',
        'preston university',
        'rochville university',
        'suffield college and university',
        'thornhill university',
        'trinity college and university',
        'warnborough university',
        'wexford university',
        'woodfield university',
        'canterbury university (usa)',
        'university degree program',
        'american university of london',
    }

    # US Department of Education recognized accreditors
    # (institutional and specialized). A document mentioning
    # one of these by name is a positive legitimacy signal.
    US_ACCREDITORS = {
        'middle states commission on higher education': 'MSCHE',
        'new england commission of higher education': 'NECHE',
        'higher learning commission': 'HLC',
        'northwest commission on colleges and universities': 'NWCCU',
        'southern association of colleges and schools': 'SACSCOC',
        'wasc senior college and university commission': 'WSCUC',
        'accrediting commission for community and junior colleges': 'ACCJC',
        'accrediting bureau of health education schools': 'ABHES',
        'accrediting council for continuing education and training': 'ACCET',
        'accreditation council for business schools and programs': 'ACBSP',
        'aacsb international': 'AACSB',
        'abet': 'ABET (Engineering/CS)',
        'liaison committee on medical education': 'LCME',
        'american bar association': 'ABA (Law)',
        'accreditation commission for education in nursing': 'ACEN',
        'commission on collegiate nursing education': 'CCNE',
        'commission on accreditation of allied health education programs': 'CAAHEP',
    }

    # Standard Latin honors thresholds on US 4.0 GPA scale.
    # Institutions vary but these are the most-cited minimums;
    # a claim below these is a validation signal, not proof.
    LATIN_HONORS_THRESHOLDS = {
        'summa cum laude': 3.90,
        'magna cum laude': 3.70,
        'cum laude': 3.50,
        'with highest honors': 3.75,
        'with high honors': 3.50,
        'with honors': 3.30,
    }

    # Standard US degree abbreviations (used to sanity-check
    # abbreviated degree names on diplomas).
    STANDARD_DEGREE_ABBREVIATIONS = {
        'aa', 'as', 'aas',
        'ba', 'bs', 'bba', 'bfa', 'bsn', 'beng', 'bsc', 'bsw',
        'ma', 'ms', 'mba', 'mfa', 'msn', 'meng', 'msc',
        'mph', 'msw', 'med',
        'phd', 'edd', 'psyd', 'dnp', 'dsc', 'dpt', 'dma',
        'jd', 'md', 'do', 'dds', 'dvm', 'pharmd',
        'llm', 'llb', 'sjd',
    }

    # Phrases strongly associated with diploma mills and
    # fabricated credentials.
    SUSPICIOUS_EDUCATION_PHRASES = [
        ('life experience degree', 45),
        ('based on life experience', 45),
        ('no attendance required', 40),
        ('no coursework required', 40),
        ('degree in one day', 50),
        ('instant degree', 50),
        ('purchased degree', 50),
        ('based on prior learning only', 35),
        ('non-traditional accreditation', 30),
        ('internationally accredited', 20),  # Vague claim, verify specific accreditor
        ('globally recognized (self)', 25),
        ('honorary doctorate', 15),  # Real, but rarely relevant to employment verification
    ]

    # Recognized professional certification / licensing bodies.
    LEGITIMATE_CERTIFICATION_ISSUERS = {
        'aicpa': 'AICPA (CPA)',
        'nasba': 'NASBA (CPA)',
        'ncees': 'NCEES (PE/FE Engineering)',
        'pmi': 'PMI (PMP/CAPM)',
        'axelos': 'AXELOS (ITIL/PRINCE2)',
        'comptia': 'CompTIA',
        'isc2': '(ISC)² (CISSP)',
        '(isc)²': '(ISC)²',
        'isaca': 'ISACA (CISA/CISM)',
        'sans': 'SANS/GIAC',
        'giac': 'GIAC',
        'aws certification': 'AWS Certification',
        'amazon web services': 'AWS Certification',
        'microsoft certified': 'Microsoft Certification',
        'cisco certified': 'Cisco Certification',
        'google cloud': 'Google Cloud Certification',
        'salesforce certified': 'Salesforce',
        'shrm': 'SHRM (HR)',
        'hrci': 'HRCI (HR)',
        'nabp': 'NABP (Pharmacy)',
        'ancc': 'ANCC (Nursing)',
        'aana': 'AANA (Anesthesia)',
        'nbcot': 'NBCOT (Occupational Therapy)',
        'apta': 'APTA (Physical Therapy)',
        'asha': 'ASHA (Speech-Language Pathology)',
        'american board of': 'American Board (medical specialty)',
        'state bar of': 'State Bar Association',
        'the florida bar': 'The Florida Bar',
        'state licensing board': 'State Licensing Board',
        'department of professional regulation': 'State Department of Professional Regulation',
    }

    # Standard letter-grade to grade-point mapping (4.0 scale)
    GRADE_POINT_MAP = {
        'A+': 4.0, 'A': 4.0, 'A-': 3.7,
        'B+': 3.3, 'B': 3.0, 'B-': 2.7,
        'C+': 2.3, 'C': 2.0, 'C-': 1.7,
        'D+': 1.3, 'D': 1.0, 'D-': 0.7,
        'F': 0.0, 'E': 0.0,
    }

    def __init__(self, use_ai: bool = True):
        self.flags: List[Dict] = []
        self.risk_score = 0
        self.use_ai = use_ai and HAS_ANTHROPIC and os.environ.get('ANTHROPIC_API_KEY')
        self.redactions_detected = False
        self.redaction_tool_used = None
        self._metadata: Dict = {}
        self.ai_client = anthropic.Anthropic() if self.use_ai else None
        
    def analyze(self, file_path: str, doc_type: str = "Pay Stub") -> Dict[str, Any]:
        """Main analysis entry point."""
        self.flags = []
        self.risk_score = 0
        self.redactions_detected = False
        self.redaction_tool_used = None
        self._metadata = {}
        # 2026-09-02: multi-copy ADP layout detection is set below once text
        # is available; keep a per-analyze default so stale state from a
        # previous run cannot leak in.
        self._is_multi_copy_layout = False
        # 2026-11-09 (Myssy Clayson, detector-issues batch): plain
        # single-copy photographed W-2s (phone photo, not folded, not an
        # ADP/Dayforce multi-copy print) were getting the same Box 12/13
        # structural misreads and bimodal-darkness flags as fabricated
        # documents, because neither existing carve-out (multi-copy layout,
        # folded/compressed single-copy) applies to a flat phone photo of a
        # single W-2. Detected via EXIF camera metadata, which a phone photo
        # always has and a scan/PDF/screenshot never does.
        self._is_photographed_doc = False
        
        results = {
            'file_path': file_path,
            'file_hash': self._compute_hash(file_path),
            'doc_type': doc_type,
            'analyzed_at': datetime.now().isoformat(),
            'metadata': {},
            'flags': [],
            'risk_score': 0,
            'risk_level': 'LOW',
            'extracted_data': {},
            'math_validation': None,
            'visual_analysis': None,
            'ai_analysis': None,
            'recommendations': [],
        }
        
        # Determine file type
        ext = Path(file_path).suffix.lower()
        
        if ext == '.pdf':
            results['metadata'] = self._analyze_pdf_metadata(file_path)
            text = self._extract_pdf_text(file_path)
            image = self._pdf_to_image(file_path)
            results['metadata']['file_type'] = 'PDF'
        else:
            results['metadata'] = self._analyze_image_metadata(file_path)
            text = self._ocr_image(file_path) if HAS_TESSERACT else ""
            image = Image.open(file_path)
            results['metadata']['file_type'] = 'Image'
            # 2026-11-09 (Myssy Clayson, detector-issues batch): a phone
            # photo always carries EXIF camera_make/camera_model; a scan,
            # screenshot, or app-exported image never does. Use this to
            # identify plain single-copy photographed W-2s so Box 12/13
            # structural checks and bimodal-darkness flags can be suppressed
            # the same way they already are for multi-copy ADP prints and
            # folded/compressed scans (see _has_legitimate_producer and the
            # multi-copy/folded-doc carve-outs below).
            if results['metadata'].get('camera_make') or results['metadata'].get('camera_model'):
                self._is_photographed_doc = True
        
        # Store metadata for downstream helper checks (producer-aware suppression
        # of visual/formatting flags that misfire on pre-printed IRS forms
        # overprinted with payroll data — Intuit, ADP, Paychex, etc.).
        self._metadata = results['metadata']
        
        # Store image for AI analysis
        self._current_image = image
        self._current_image_path = file_path
        
        # Early redaction detection - must run before creator tool check
        # This sets self.redactions_detected which affects how we score editing tools
        if text:
            self._detect_redactions(text)

        # 2026-09-02 (Myssy Clayson, file 2745525): detect multi-copy ADP
        # W-2 layouts (Copy B / Copy C / Copy 2 side-by-side with FOLD AND
        # DETACH HERE perforation lines) BEFORE AI vision runs, so the
        # AI-flag post-processor can suppress the known-false-positive
        # patterns (Box 12/13 structural claims, perforation-line "clipping",
        # "identical across copies" template-reuse claims, "text overlaid on
        # template"). Deterministic checks — font-size, ink-bimodal, math,
        # EIN, decimal formatting — still fire independently and will catch
        # actual forgeries.
        if doc_type == 'W-2' and text:
            self._is_multi_copy_layout = self._is_adp_multi_copy_layout(text)
        
        # Run all checks
        self._check_metadata_flags(results['metadata'])
        self._check_creation_date(results['metadata'], doc_type)
        self._check_creator_tool(results['metadata'])  # Now aware of redactions
        self._check_file_anomalies(file_path, results['metadata'])
        
        if text:
            results['extracted_data'] = self._extract_document_data(text, doc_type)
            self._check_text_anomalies(text, doc_type)  # Runs additional text checks
            
            # NEW: Validate EIN and employer info if extracted
            extracted = results['extracted_data']
            if extracted.get('ein'):
                self._check_ein_validity(
                    extracted.get('ein'),
                    extracted.get('employer_state'),
                    extracted.get('employer_name')
                )
            
            if doc_type == "Pay Stub":
                results['math_validation'] = self._validate_pay_stub_math(text, results['extracted_data'])
            elif doc_type == "W-2":
                results['math_validation'] = self._validate_w2_math(text, results['extracted_data'])
                # NEW 2026-07-03: W-2 forgery formatting checks (Myssy Clayson sample)
                self._check_w2_formatting(text, results['extracted_data'])
                # NEW 2026-12-02: form grid geometry (Myssy -- skewed/missing borders W-2)
                self._check_form_line_geometry(file_path)
            elif doc_type == "1099":
                # NEW: 1099 specific validation
                results['math_validation'] = self._validate_1099(text, results['extracted_data'])
            elif doc_type in ("Diploma", "Transcript", "Professional License/Certification", "Diploma/Transcript"):
                # v2.5: Education documents
                self._check_education_source(results['metadata'])
                if doc_type == "Transcript":
                    results['math_validation'] = self._validate_transcript(text, results['extracted_data'])
                elif doc_type == "Professional License/Certification":
                    results['math_validation'] = self._validate_certification(text, results['extracted_data'])
                else:
                    # "Diploma" and legacy "Diploma/Transcript" both fall through here
                    results['math_validation'] = self._validate_diploma(text, results['extracted_data'])
        
        # Visual/forensic analysis
        if image:
            results['visual_analysis'] = self._analyze_visual_forensics(image)
        
        # AI Analysis - the big guns
        if self.use_ai and image:
            results['ai_analysis'] = self._run_ai_vision_analysis(file_path, doc_type, text, results)
        
        # Generate recommendations
        results['recommendations'] = self._generate_recommendations(results)
        
        # Post-processing: if W-2 has content-level critical/warning flags, don't let
        # "Metadata Missing" stay as Info — upgrade it to Warning so it contributes
        # to the score honestly (2026-07-03, Myssy Clayson improvement)
        if results.get('doc_type') == 'W-2':
            self._upgrade_metadata_flag_if_content_flagged()

        # Post-processing (2026-08-13, Myssy Clayson improvement): compound
        # multiple info-level signals into a warning. Prevents pattern
        # documents from sneaking through as LOW when each hit was
        # individually weighted charitably. Applies to all doc types.
        self._compound_info_flags()

        # Compile results
        results['flags'] = self.flags
        results['risk_score'] = max(0, min(self.risk_score, 100))
        results['risk_level'] = self._calculate_risk_level(results['risk_score'])
        
        return results
    
    def _compute_hash(self, file_path: str) -> str:
        """Compute SHA-256 hash of file for tracking."""
        sha256 = hashlib.sha256()
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b''):
                sha256.update(chunk)
        return sha256.hexdigest()[:16]
    
    def _analyze_pdf_metadata(self, file_path: str) -> Dict:
        """Extract and analyze PDF metadata."""
        metadata = {
            'file_size': f"{os.path.getsize(file_path) / 1024:.1f} KB",
            'file_size_bytes': os.path.getsize(file_path),
        }
        
        if not HAS_PYMUPDF:
            return metadata
        
        try:
            doc = fitz.open(file_path)
            meta = doc.metadata
            
            metadata['pages'] = len(doc)
            metadata['creator'] = meta.get('creator', '')
            metadata['producer'] = meta.get('producer', '')
            metadata['author'] = meta.get('author', '')
            metadata['title'] = meta.get('title', '')
            metadata['subject'] = meta.get('subject', '')
            
            # Parse dates
            if meta.get('creationDate'):
                metadata['creation_date'] = self._parse_pdf_date(meta['creationDate'])
                metadata['creation_date_raw'] = meta['creationDate']
            
            if meta.get('modDate'):
                metadata['modification_date'] = self._parse_pdf_date(meta['modDate'])
                metadata['modification_date_raw'] = meta['modDate']
            
            # Check for incremental saves (sign of editing)
            metadata['has_incremental_saves'] = doc.is_repaired or doc.needs_pass
            
            # Check for embedded files/attachments
            metadata['has_attachments'] = len(doc.embfile_names()) > 0
            
            # Check for JavaScript (suspicious in a pay stub)
            has_js = False
            for page in doc:
                if page.get_text("dict").get("scripts"):
                    has_js = True
                    break
            metadata['has_javascript'] = has_js
            
            # Check for forms
            metadata['has_forms'] = doc.is_form_pdf
            
            # Get PDF version
            metadata['pdf_version'] = f"PDF {doc.metadata.get('format', 'Unknown')}"
            
            doc.close()
        except Exception as e:
            metadata['error'] = str(e)
        
        return metadata
    
    def _analyze_image_metadata(self, file_path: str) -> Dict:
        """Extract image metadata (EXIF, etc.)."""
        metadata = {
            'file_size': f"{os.path.getsize(file_path) / 1024:.1f} KB",
            'file_size_bytes': os.path.getsize(file_path),
        }
        
        try:
            img = Image.open(file_path)
            metadata['format'] = img.format
            metadata['size'] = f"{img.width}x{img.height}"
            metadata['width'] = img.width
            metadata['height'] = img.height
            metadata['mode'] = img.mode
            metadata['dpi'] = img.info.get('dpi', 'Unknown')
            
            # EXIF data
            exif = img._getexif() if hasattr(img, '_getexif') and img._getexif() else {}
            if exif:
                # Common EXIF tags
                tag_names = {
                    271: 'camera_make',
                    272: 'camera_model', 
                    305: 'software',
                    306: 'datetime',
                    36867: 'datetime_original',
                    37521: 'datetime_digitized',
                }
                for tag_id, name in tag_names.items():
                    if tag_id in exif:
                        metadata[name] = str(exif[tag_id])
                
                if 'software' in metadata:
                    metadata['creator'] = metadata['software']
                if 'datetime' in metadata:
                    metadata['creation_date'] = metadata['datetime']
            
            # Check for editing indicators
            metadata['has_exif'] = bool(exif)
            
        except Exception as e:
            metadata['error'] = str(e)
        
        return metadata
    
    def _parse_pdf_date(self, date_str: str) -> str:
        """Parse PDF date format (D:YYYYMMDDHHmmSS)."""
        try:
            if date_str.startswith('D:'):
                date_str = date_str[2:]
            date_str = re.sub(r"[+-]\d{2}'\d{2}'?$", '', date_str)
            date_str = date_str[:14]
            dt = datetime.strptime(date_str, '%Y%m%d%H%M%S')
            return dt.strftime('%Y-%m-%d %H:%M:%S')
        except:
            return date_str
    
    def _extract_pdf_text(self, file_path: str) -> str:
        """Extract text from PDF."""
        if not HAS_PYMUPDF:
            return ""
        
        try:
            doc = fitz.open(file_path)
            text = ""
            for page in doc:
                text += page.get_text()
            doc.close()
            return text
        except:
            return ""
    
    def _pdf_to_image(self, file_path: str, dpi: int = 200) -> Optional[Image.Image]:
        """Rasterize the most form-like page of a PDF for visual analysis.

        Previously this always used page 0. For multi-page submissions where a
        tax form is accompanied by a cover letter (the applicant "provided a
        W-2 with a letter"), page 0 is the letter and the actual W-2/1099 was
        never visually or AI-analyzed — so form-specific tells (font sizes,
        box structure, overlay ink on the values) were missed entirely.
        We now pick the page with the most form structure, falling back to
        page 0. Added 2026-08-18 based on Myssy Clayson feedback.
        """
        if not HAS_PYMUPDF:
            return None

        try:
            doc = fitz.open(file_path)
            try:
                idx = self._select_form_page(doc, dpi=110)
                page = doc[idx]
                mat = fitz.Matrix(dpi/72, dpi/72)
                pix = page.get_pixmap(matrix=mat)
                img = Image.frombytes("RGB", [pix.width, pix.height], pix.samples)
                self._rasterized_page_index = idx
                return img
            finally:
                doc.close()
        except Exception:
            return None

    def _select_form_page(self, doc, dpi: int = 110) -> int:
        """Pick the PDF page most likely to hold the tax form (W-2/1099/stub).

        Tax forms are a grid of boxes, so they contain many full-width
        horizontal rule lines and box borders; cover letters and instruction
        pages contain almost none. Score each page by:
          (a) `hlines + vlines` — rows/cols with >40% dark pixels. This is a
              coarse signal that also fires on dense body text, but keeps the
              detector working on fabricated forms whose "borders" are dashed
              or partial (Myssy Clayson 2026-08-18: fake W-2 whose rules
              weren't perfectly solid).
          (b) `long_row + long_col` — rows/cols containing a SOLID continuous
              run of dark pixels spanning more than half the page dimension.
              Only real form rules produce these; prose paragraphs cannot
              because letters have inter-glyph gaps. Weighted 5x because it
              is uniquely diagnostic of a form (Myssy Clayson 2026-08-21:
              7-page W-2 PDF whose Instructions-for-Employee page 5 tied
              the actual W-2 pages under the old coarse-only score, so the
              detector analyzed instructions instead of the W-2).

        Falls back to page 0 when no page is clearly form-like or on any
        error (preserves prior behavior for single-page docs).
        """
        try:
            if doc.page_count <= 1:
                return 0
            best_idx, best_score = 0, -1
            for i in range(doc.page_count):
                try:
                    pix = doc[i].get_pixmap(matrix=fitz.Matrix(dpi / 72, dpi / 72))
                    arr = np.array(
                        Image.frombytes("RGB", [pix.width, pix.height], pix.samples).convert("L"),
                        dtype=float,
                    )
                    H, W = arr.shape
                    dark = arr < 180
                    # Coarse: rows / columns that are mostly dark.
                    hlines = int((dark.mean(axis=1) > 0.4).sum())
                    vlines = int((dark.mean(axis=0) > 0.4).sum())
                    # Precise: max streak of consecutive dark pixels per row
                    # (and per column). A vectorised cumulative-max reset:
                    # streak[j] = streak[j-1] + 1 if dark else 0.
                    long_row = 0
                    long_col = 0
                    if H and W:
                        streak = np.zeros_like(dark, dtype=np.int32)
                        streak[:, 0] = dark[:, 0].astype(np.int32)
                        for j in range(1, W):
                            streak[:, j] = np.where(dark[:, j], streak[:, j - 1] + 1, 0)
                        long_row = int((streak.max(axis=1) > W * 0.5).sum())
                        streak = np.zeros_like(dark, dtype=np.int32)
                        streak[0, :] = dark[0, :].astype(np.int32)
                        for r in range(1, H):
                            streak[r, :] = np.where(dark[r, :], streak[r - 1, :] + 1, 0)
                        long_col = int((streak.max(axis=0) > H * 0.5).sum())
                    score = hlines + vlines + 5 * (long_row + long_col)
                    if score > best_score:
                        best_score, best_idx = score, i
                except Exception:
                    continue
            # Require a meaningful amount of form structure before overriding
            # page 0; otherwise keep the original first-page behavior.
            return best_idx if best_score >= 5 else 0
        except Exception:
            return 0
    
    def _ocr_image(self, file_path: str) -> str:
        """Run OCR on image."""
        if not HAS_TESSERACT:
            return ""
        
        try:
            img = Image.open(file_path)
            # Preprocess for better OCR
            if img.mode != 'RGB':
                img = img.convert('RGB')
            text = pytesseract.image_to_string(img)
            return text
        except:
            return ""
    
    def _check_metadata_flags(self, metadata: Dict):
        """Check metadata for suspicious indicators."""
        # Check if metadata is stripped
        creator = metadata.get('creator', '')
        producer = metadata.get('producer', '')
        
        if not creator and not producer:
            self._add_flag(
                'Metadata Missing',
                'Document metadata has been stripped or is missing. This is common with scanned documents but can also indicate tampering.',
                'info',
                10  # Reduced from 20 - too common with legitimate scans
            )
        
        # Check for JavaScript in PDF
        if metadata.get('has_javascript'):
            self._add_flag(
                'JavaScript Detected',
                'PDF contains JavaScript code. Legitimate pay stubs should not contain scripts.',
                'critical',
                35
            )
        
        # Check for unusual file size
        size_bytes = metadata.get('file_size_bytes', 0)
        if size_bytes < 5000:  # Less than 5KB
            self._add_flag(
                'Unusually Small File',
                f'File is only {size_bytes/1024:.1f}KB. This could indicate a digitally created document rather than a scan.',
                'info',
                8  # Reduced from 15 - small files can be legitimate
            )
        elif size_bytes > 10000000:  # More than 10MB
            self._add_flag(
                'Unusually Large File',
                f'File is {size_bytes/1024/1024:.1f}MB. This is unusually large for a single pay stub.',
                'info',
                5
            )
    
    def _check_creation_date(self, metadata: Dict, doc_type: str):
        """Check if creation date is suspicious - smart detection for portal downloads."""
        creation_date = metadata.get('creation_date')
        if not creation_date:
            return
        
        try:
            for fmt in ['%Y-%m-%d %H:%M:%S', '%Y:%m:%d %H:%M:%S', '%Y-%m-%d']:
                try:
                    created = datetime.strptime(creation_date.split()[0], fmt.split()[0])
                    break
                except:
                    continue
            else:
                return
            
            days_old = (datetime.now() - created).days
            hours_old = (datetime.now() - created).total_seconds() / 3600
            
            # Check modification date vs creation date FIRST - this is the real red flag
            mod_date = metadata.get('modification_date')
            was_modified = mod_date and mod_date != creation_date
            
            if was_modified:
                self._add_flag(
                    'Document Modified After Creation',
                    f'Created: {creation_date}, Modified: {mod_date}. The document was edited after initial creation. This is a significant fraud indicator.',
                    'critical',
                    30
                )
            
            # For recent creation dates, context matters:
            # - Pay stubs, bank statements are EXPECTED to be recently created (downloaded from portals)
            # - Modification after creation is the real red flag
            # - Only flag recent creation as suspicious if combined with other factors
            
            portal_download_types = ['Pay Stub', 'Bank Statement', 'W-2', 'Tax Document', '1099']
            is_portal_type = doc_type in portal_download_types
            
            if hours_old < 24:
                if is_portal_type and not was_modified:
                    # Normal for portal downloads - just informational
                    self._add_flag(
                        'Recently Downloaded',
                        f'Document was created within the last {int(hours_old)} hours. This is typical for documents downloaded from payroll or banking portals.',
                        'info',
                        0  # No risk score impact
                    )
                elif was_modified:
                    # Recently created AND modified - very suspicious
                    self._add_flag(
                        'Created and Modified Today',
                        f'Document was created AND modified within the last {int(hours_old)} hours. This suggests active editing.',
                        'critical',
                        25
                    )
                else:
                    # Unknown doc type, recently created - mild flag
                    self._add_flag(
                        'Created Today',
                        f'Document was created within the last {int(hours_old)} hours.',
                        'info',
                        5
                    )
            elif days_old < 7:
                if is_portal_type and not was_modified:
                    # Still normal for portal downloads
                    self._add_flag(
                        'Recently Created',
                        f'Document was created {days_old} days ago. Normal for documents downloaded from employer/bank portals.',
                        'info',
                        0
                    )
                elif not is_portal_type:
                    self._add_flag(
                        'Recently Created',
                        f'Document was created within the last week ({days_old} days ago).',
                        'info',
                        5
                    )
                
        except Exception:
            pass
    
    def _check_creator_tool(self, metadata: Dict):
        """Check if document was created with suspicious software.
        
        When redactions are detected, common redaction tools (Preview, Acrobat, etc.)
        are not penalized since candidates are often asked to redact sensitive info.
        """
        creator = (metadata.get('creator', '') or '').lower()
        producer = (metadata.get('producer', '') or '').lower()
        software = (metadata.get('software', '') or '').lower()
        
        combined = f"{creator} {producer} {software}"
        
        # Check for AI indicators first (highest risk) - always flag these
        for indicator, score in self.AI_INDICATORS:
            if indicator in combined:
                self._add_flag(
                    'AI Generation Detected',
                    f'Document metadata suggests AI-generated content: "{indicator}" found in creator info.',
                    'critical',
                    score
                )
                return
        
        # If redactions were detected, check if a legitimate redaction tool was used
        if self.redactions_detected:
            for tool_key, tool_name in self.REDACTION_TOOLS.items():
                if tool_key in combined:
                    self.redaction_tool_used = tool_name
                    self._add_flag(
                        f'Redaction Tool: {tool_name}',
                        f'Document was edited with {tool_name}, likely for redacting sensitive information as requested. '
                        'This is expected when candidates protect SSN, account numbers, or other PII.',
                        'info',
                        0  # No penalty when redaction tool + redactions detected
                    )
                    return
        
        # Check for suspicious editing tools
        # 2026-12-07: suppress headless-browser / Skia/PDF flags for legitimate
        # payroll-portal prints (Dayforce, ADP, etc. print via Chrome to PDF).
        # The title check reuses _has_legitimate_producer's title regex.
        title = (self._metadata or {}).get('title', '') or ''
        is_legit_portal_print = (
            self._has_legitimate_producer() or
            bool(self._PAYROLL_PORTAL_TITLE_RE.search(title.lower()))
        )
        for tool_key, (tool_name, score) in self.SUSPICIOUS_CREATORS.items():
            if tool_key not in combined:
                continue
            # Suppress the headless-browser flags when the document title or
            # creator field identifies a known payroll portal (Dayforce etc.)
            headless_keys = {'headlesschrome', 'headless chrome', 'skia/pdf'}
            if tool_key in headless_keys and is_legit_portal_print:
                self._add_flag(
                    'Portal-Printed Document',
                    f'Document was generated via a web browser (Headless Chrome / Skia/PDF), '
                    f'consistent with a staff member printing from a recognized payroll portal '
                    f'(e.g. Dayforce, ADP, Paychex). Not treating as a fraud signal.',
                    'info', 0
                )
                return
            if True:
                # Reduce penalty if redactions detected but tool not in whitelist
                if self.redactions_detected:
                    adjusted_score = max(5, score // 3)  # Reduce to 1/3, minimum 5
                    self._add_flag(
                        f'Editing Software: {tool_name}',
                        f'Document was edited with {tool_name}. Redactions were detected, '
                        'which may explain the use of editing software.',
                        'info',
                        adjusted_score
                    )
                else:
                    severity = 'critical' if score >= 30 else 'warning'
                    self._add_flag(
                        f'Suspicious Software: {tool_name}',
                        f'Document was created/edited with {tool_name}. Legitimate payroll documents come directly from payroll systems.',
                        severity,
                        score
                    )
                return
        
        # Check for legitimate payroll software (reduces risk)
        for legit_key, legit_name in self.LEGITIMATE_CREATORS.items():
            if legit_key in combined:
                self._add_flag(
                    f'Legitimate Source: {legit_name}',
                    f'Document appears to originate from {legit_name} payroll system.',
                    'info',
                    -25  # Increased bonus from -15 - legitimate sources should offset other flags
                )
                return

    def _has_legitimate_producer(self) -> bool:
        """True when PDF metadata identifies a known payroll system producer.

        Used by visual/formatting checks that expect a clean single-pass
        digital print but legitimately misfire on pre-printed IRS forms
        overprinted with payroll data (Intuit W-2s, ADP paystubs, etc.).
        Only checks producer/creator/software; does not read text.
        """
        meta = self._metadata or {}
        combined = ' '.join([
            (meta.get('creator') or '').lower(),
            (meta.get('producer') or '').lower(),
            (meta.get('software') or '').lower(),
        ])
        if any(key in combined for key in self.LEGITIMATE_CREATORS):
            return True
        # 2026-10-30 (Myssy Clayson, Lincoln Property / Dayforce W-2s): an
        # employee who prints a W-2 from the employer's payroll portal in a
        # web browser ("Print to PDF") produces a file whose creator/producer
        # is just "Chrome/Skia" or "Edge" -- the payroll system only shows up
        # in the PDF *title* (e.g. "Earnings - Dayforce"). Those prints are
        # pre-printed form + payroll data, so they legitimately show the same
        # two-level darkness as a native ADP/Intuit print. Match whole words
        # only so a stray substring ("adp" in "gadpet") cannot trigger this.
        title = (meta.get('title') or '').lower()
        return bool(title and self._PAYROLL_PORTAL_TITLE_RE.search(title))

    _PAYROLL_PORTAL_TITLE_RE = re.compile(
        r'\b(?:dayforce|ceridian|adp|paychex|paycom|paycor|paylocity|gusto|workday|'
        r'ukg|ultipro|rippling|isolved|trinet|justworks|quickbooks|intuit)\b'
    )

    def _check_file_anomalies(self, file_path: str, metadata: Dict):
        """Check for file-level anomalies."""
        ext = Path(file_path).suffix.lower()
        
        # Check file extension vs actual content
        if ext == '.pdf':
            with open(file_path, 'rb') as f:
                header = f.read(10)
                if not header.startswith(b'%PDF'):
                    self._add_flag(
                        'File Type Mismatch',
                        'File has .pdf extension but does not appear to be a valid PDF.',
                        'critical',
                        40
                    )
    
    def _detect_redactions(self, text: str, images: List = None) -> bool:
        """Detect if document contains intentional redactions.
        
        Candidates are often asked to redact SSN, account numbers, etc.
        This is legitimate and expected behavior.
        """
        text_lower = text.lower()
        redaction_found = False
        redaction_types = []
        
        # Check text patterns for redactions
        for pattern in self.REDACTION_PATTERNS:
            if re.search(pattern, text_lower):
                redaction_found = True
                # Identify what type of redaction
                if 'xxx-xx' in pattern or 'ssn' in pattern or '\*{3}-\*{2}' in pattern:
                    redaction_types.append('SSN')
                elif 'account' in pattern or 'x{4}\\d{4}' in pattern:
                    redaction_types.append('Account Number')
                else:
                    redaction_types.append('Sensitive Data')
        
        # Check for visual redaction indicators (black boxes) in images
        if images and not redaction_found:
            for img in images[:3]:  # Check first 3 pages
                if self._detect_visual_redactions(img):
                    redaction_found = True
                    redaction_types.append('Visual Redaction')
                    break
        
        if redaction_found:
            self.redactions_detected = True
            unique_types = list(set(redaction_types))
            self._add_flag(
                'Appropriate Redactions Detected',
                f'Document contains redacted sensitive information ({"/ ".join(unique_types)}). '
                'This is expected when candidates are asked to protect SSN, account numbers, or other PII.',
                'info',
                -5  # Small bonus - shows candidate followed instructions
            )
        
        # Check for SSN over-truncation (IRS allows only first 5 digits to be hidden)
        self._check_ssn_truncation(text)
        
        return redaction_found
    
    def _check_ssn_truncation(self, text: str):
        """Check for improperly truncated SSNs.
        
        Per IRS rules (Pub 1586), employers may truncate the first 5 digits of SSN,
        but the last 4 digits MUST remain visible.
        
        Scoring:
        - Fully hidden (XXX-XX-XXXX) or last 4 visible (XXX-XX-1234): OK, no penalty
        - 1, 2, or 3 digits visible: SUSPICIOUS - why partial? Likely manipulation
        """
        text_lower = text.lower()
        
        # Pattern for partial visibility (1-3 digits) - THIS IS SUSPICIOUS
        # Why would someone show only 1-3 digits? This is the fraud indicator.
        partial_visible = [
            (r'[x\*_]{3}-[x\*_]{2}-[x\*_]{3}\d{1}', 1),  # Only last 1 digit visible
            (r'[x\*_]{3}-[x\*_]{2}-[x\*_]{2}\d{2}', 2),  # Only last 2 digits visible
            (r'[x\*_]{3}-[x\*_]{2}-[x\*_]{1}\d{3}', 3),  # Only last 3 digits visible
        ]
        
        for pattern, visible_count in partial_visible:
            if re.search(pattern, text_lower):
                self._add_flag(
                    'SSN Partially Visible',
                    f'SSN shows only {visible_count} digit(s) instead of the standard 4. '
                    'This unusual format could indicate document manipulation. '
                    'Legitimate documents show either last 4 digits (IRS standard) or fully redact the SSN.',
                    'warning',
                    20  # Suspicious - why would someone show only 1-3 digits?
                )
                return
        
        # Fully redacted SSN - acceptable (candidate privacy choice)
        fully_redacted = [
            r'xxx-xx-xxxx',
            r'\*{3}-\*{2}-\*{4}',
            r'\*{9}',
            r'x{9}',
            r'___-__-____',
        ]
        
        for pattern in fully_redacted:
            if re.search(pattern, text_lower):
                self._add_flag(
                    'SSN Fully Redacted',
                    'SSN is completely redacted. This is acceptable for candidate privacy.',
                    'info',
                    0  # No penalty - legitimate privacy choice
                )
                return
        
        # 2026-09-23 (Myssy Clayson, file 2763330 LifeLabs): catch-all for
        # SSNs that don't match ANY expected pattern -- e.g. each copy shows
        # a different mask format, or a digit count that doesn't match a
        # real SSN (9 total digits). These fell through undetected before
        # because the checks above only match specific KNOWN-GOOD or
        # KNOWN-BAD patterns. Flag any SSN-labeled field whose digit/mask
        # count is inconsistent with 9 total characters, or whose format
        # differs between two copies of the same document, as suspicious.
        # 2026-10-02 (Myssy Clayson, file 2773999): the original catch-all
        # matched any digit-like text within 20 chars of "social security" --
        # including unrelated boilerplate mentions of "Social Security
        # Administration" etc, not just the actual labeled SSN field. That
        # produced a false "malformed" hit even when the real SSN elsewhere
        # on the document was correctly formatted. Tightened to require the
        # match sit immediately after a field-label colon/space (not up to
        # 20 chars of unrelated prose away), and to require a proper 3-group
        # dash/space-separated shape (not just any run of digit-like chars).
        # 2026-10-08 (Myssy Clayson, file 2763330 LifeLabs, SSN check stopped
        # firing after the 10/02 tightening): on W-2s the label
        # "Employee's social security number" is printed with the form's
        # "OMB No. 1545-0008" right next to it, so the OCR text has the OMB
        # number between the label and the SSN value. Allow that one known
        # piece of form text (only that) between label and value.
        ssn_candidates = re.findall(
            r'(?:ssn|social security(?:\s*number)?)\s*[:#]?\s*'
            r'(?:omb\s*no\.?\s*1545[-\s]?\d{4}\s*)?'
            r'([x\*\d]{1,3}[-\s][x\*\d]{1,2}[-\s][x\*\d]{1,4})',
            text_lower,
        )
        malformed = [c for c in ssn_candidates if len(re.sub(r'[-\s]', '', c)) != 9]
        if malformed:
            self._add_flag(
                'SSN Format Inconsistent or Malformed',
                f'Found {len(malformed)} SSN field(s) that do not total 9 characters '
                f'in the standard XXX-XX-XXXX format, or where the mask/digit pattern '
                f'is irregular (e.g. differs between copies of the same document, or is '
                f'missing a digit). Legitimate SSNs are always 9 characters total, '
                f'whether shown in full, truncated, or fully redacted. Verify manually.',
                'critical',
                35,
            )
        elif len(set(re.sub(r'[-\s]', '', c) for c in ssn_candidates)) > 1 and len(ssn_candidates) > 1:
            # Multiple SSN mentions (e.g. multiple copies of the same W-2)
            # showing DIFFERENT mask patterns for what should be the same
            # person's SSN.
            self._add_flag(
                'SSN Format Differs Between Copies',
                'Multiple SSN fields on this document show different masking/truncation '
                'patterns for what appears to be the same individual. Legitimate '
                'multi-copy documents (e.g. Copy B/C/2 of a W-2) mask the SSN '
                'identically on every copy. Verify manually.',
                'critical',
                30,
            )

        # Properly truncated SSN (last 4 visible) - follows IRS guidelines
        proper_truncation = r'[x\*_]{3}-[x\*_]{2}-\d{4}'
        if re.search(proper_truncation, text_lower):
            self._add_flag(
                'SSN Properly Truncated',
                'SSN is truncated per IRS guidelines (first 5 digits hidden, last 4 visible).',
                'info',
                0  # No penalty - follows standard format
            )
    
    def _detect_visual_redactions(self, image) -> bool:
        """Detect solid black-bar redaction marks in an image.

        Old behavior counted any row containing a 20+ pixel dark run and
        fired on the 5th row. That triggers on every printed heading, totals
        bar, or shaded table cell in a real paystub. This rewrite requires
        an actual 2D contiguous dark BLOCK (both wide AND tall AND mostly
        solid) — what a real black-bar redaction looks like.

        Fires only when a candidate block is:
          • >= 40 px wide  (SSN/account fields are wider than a character)
          • >= 12 px tall  (covers at least one line of text)
          • density > 0.75 solid dark inside the bounding box
          • aspect ratio wider than 1.5 (bars are wider than tall)
        """
        try:
            if isinstance(image, bytes):
                img = Image.open(io.BytesIO(image))
            elif isinstance(image, str):
                img = Image.open(image)
            else:
                img = image

            gray = img.convert('L')
            img_array = np.array(gray)
            dark_threshold = 30
            dark = img_array < dark_threshold

            # If the image is huge, downsample to keep this fast
            h, w = dark.shape
            scale = 1
            if max(h, w) > 2000:
                scale = 2
                dark = dark[::scale, ::scale]
                h, w = dark.shape

            # Try scipy connected-components first (preferred).
            try:
                from scipy import ndimage
                labeled, num = ndimage.label(dark)
                if num == 0:
                    return False
                bboxes = ndimage.find_objects(labeled)
                for i, bbox in enumerate(bboxes, start=1):
                    if bbox is None:
                        continue
                    r_slice, c_slice = bbox
                    height = (r_slice.stop - r_slice.start) * scale
                    width  = (c_slice.stop - c_slice.start) * scale
                    # Must be a wide, tall, wider-than-tall block
                    if height < 12 or width < 40:
                        continue
                    if width / max(height, 1) < 1.5:
                        continue
                    # And its bounding box must be mostly solid dark
                    region = dark[r_slice, c_slice]
                    density = float(region.sum()) / max(region.size, 1)
                    if density > 0.75:
                        return True
                return False
            except ImportError:
                pass

            # Fallback (no scipy): stricter version of the old row-run heuristic.
            # Require many consecutive rows at the SAME column position to
            # avoid firing on scattered dark text.
            min_run = 40
            band_start = None
            band_start_col = None
            band_length = 0
            for row_idx in range(h):
                row = dark[row_idx]
                # find longest run and its start
                run = 0
                best = 0
                best_start = -1
                start = -1
                for c_idx in range(w):
                    if row[c_idx]:
                        if run == 0:
                            start = c_idx
                        run += 1
                        if run > best:
                            best = run
                            best_start = start
                    else:
                        run = 0
                if best >= min_run:
                    if band_start is None:
                        band_start = row_idx
                        band_start_col = best_start
                        band_length = 1
                    elif abs(best_start - band_start_col) <= 5:
                        band_length += 1
                    else:
                        band_start = row_idx
                        band_start_col = best_start
                        band_length = 1
                    if band_length >= 12:
                        return True
                else:
                    band_start = None
                    band_length = 0

        except Exception:
            pass

        return False
    
    def _check_text_anomalies(self, text: str, doc_type: str):
        """Check extracted text for anomalies."""
        text_lower = text.lower()
        
        # 2026-10-16 (Myssy Clayson, file 2782626, Tandem Diabetes): a W-2/pay stub
        # built from someone else's document (name field changed but the original
        # name wasn't fully removed from every text layer) can carry TWO distinct
        # full person names repeated throughout the extracted text, at the same
        # address. The detector scored this LOW because every other signal (math,
        # EIN format, box structure) looked fine -- only the raw text layer showed
        # both "ABAKE SUNMOLA" and "ZAINAB SUNMOLA" at the identical address. This
        # is a strong, cheap, deterministic tell independent of visual analysis.
        self._check_multiple_employee_names(text, doc_type)
        
        # Note: Redaction detection now happens earlier in analyze() before creator tool check
        
        # Check for placeholder text that wasn't replaced
        # Note: xxx-xx-xxxx removed - that's a legitimate SSN redaction, not a placeholder
        placeholders = ['lorem ipsum', 'john doe', 'jane doe', 
                       '[company name]', '[employee name]', 'sample', 'example',
                       'test document', 'draft']
        for placeholder in placeholders:
            if placeholder in text_lower:
                self._add_flag(
                    'Placeholder Text Found',
                    f'Document contains placeholder text: "{placeholder}". This suggests a template that wasn\'t fully customized.',
                    'critical',
                    30
                )
                break
        
        # Check for invalid text in fields that should be numeric or blank
        # ENHANCED: Added more invalid values based on real fraud samples
        # 2026-10-06 (Myssy Clayson, files 2773999/2762043): "na" and "nd"
        # are too short -- they match as substrings inside unrelated words
        # (e.g. "data", "signature", "nd" inside ordinal numbers like "2nd"),
        # causing a recurring false positive verifiers could not replicate
        # visually ("I cannot find NA"). Dropped the bare 2-letter entries;
        # kept only the unambiguous multi-character/punctuated forms.
        invalid_field_values = ['n/a', 'not needed', 'not applicable', 'none', 'n.a.',
                                'see attached', 'refer to', 'tbd', 'pending', 'not required',
                                'exempt', 'waived', 'n/d']
        for invalid_val in invalid_field_values:
            # Look for these near dollar signs, box numbers, or common W2/pay stub fields
            # require a word boundary after the value so e.g. "tbd" doesn't
            # match as a prefix of some longer unrelated token.
            patterns = [
                rf'\$\s*{re.escape(invalid_val)}\b',
                rf'box\s*\d+[:\s]*{re.escape(invalid_val)}\b',
                rf'wages[:\s]*{re.escape(invalid_val)}\b',
                rf'tax[:\s]*{re.escape(invalid_val)}\b',
                rf'gross[:\s]*{re.escape(invalid_val)}\b',
                rf'net[:\s]*{re.escape(invalid_val)}\b',
                rf'withholding[:\s]*{re.escape(invalid_val)}\b',
                rf'state\s*(?:id|employer)[:\s]*{re.escape(invalid_val)}\b',  # NEW: State ID field
                rf'employer\s*(?:state)?\s*id[:\s]*{re.escape(invalid_val)}\b',  # NEW
            ]
            for pattern in patterns:
                if re.search(pattern, text_lower):
                    self._add_flag(
                        'Invalid Field Value',
                        f'Document contains "{invalid_val}" in a field that should be numeric or blank. Legitimate payroll systems use 0 or leave fields empty.',
                        'critical',
                        35
                    )
                    break
        
        # NEW: Check for future-dated tax documents (critical fraud indicator)
        current_year = datetime.now().year
        current_month = datetime.now().month
        
        if doc_type in ["W-2", "1099"]:
            # Find the document's actual tax year, not just any 4-digit
            # number that happens to fall in 20[2-9]X.
            #
            # 2026-09-28 (Myssy Clayson, file 2767274 CVS Caremark): a blind
            # `re.findall` over the whole document text picked up an
            # unrelated 4-digit number (e.g. a control/ID number or OCR
            # misread) and reported it as a "future tax year 2044" when the
            # document's actual, repeatedly-printed tax year was 2025.
            # The real tax year is printed multiple times on a W-2/1099
            # (box labels, copy headers, filing-instruction boilerplate);
            # a stray misread number appears once. Use the most-frequent
            # year as the document's tax year, breaking ties toward the
            # year closest to today so a single rare outlier can't hijack
            # the flag.
            years_found = re.findall(r'\b(20[2-9]\d)\b', text)
            if years_found:
                year_counts = Counter(years_found)
                max_count = max(year_counts.values())
                candidate_years = [int(y) for y, c in year_counts.items() if c == max_count]
                doc_year = min(candidate_years, key=lambda y: abs(y - current_year))
                # A W-2 or 1099 for the current year shouldn't exist until January of the next year
                # (or late December at earliest)
                if doc_year > current_year:
                    self._add_flag(
                        'Future-Dated Document',
                        f'Document references tax year {doc_year}, but current year is {current_year}. Future-dated tax documents are impossible and indicate fabrication.',
                        'critical',
                        50
                    )
                elif doc_year == current_year and current_month < 12:
                    # Current year W-2/1099 before December is suspicious
                    self._add_flag(
                        'Premature Tax Year',
                        f'Document shows tax year {doc_year}, but W-2s/1099s for the current year are typically not issued until year-end or early next year.',
                        'warning',
                        20
                    )
        
        # Check for missing or suspicious year formats on W-2s
        if doc_type == "W-2":
            # Look for tax year - should be prominently displayed
            year_pattern = r'(?:tax\s*year|form\s*w-?2)[:\s]*(\d{4}|\d{2})'
            year_match = re.search(year_pattern, text_lower)
            
            # Check if year is missing entirely
            valid_years = [str(y) for y in range(current_year - 5, current_year + 1)]
            has_valid_year = any(year in text for year in valid_years)
            
            # 2026-10-02 (Myssy Clayson, file 2771585, Jellysmack/Workday):
            # the year was present but rendered in a non-black color (red),
            # which this text-based check can miss depending on extraction,
            # and which should not be treated as suspicious on its own --
            # Workday and other modern HR systems routinely style the tax
            # year in a colored heading. Downgrade to informational when the
            # document is from a known legitimate HRIS/payroll producer.
            if not has_valid_year:
                legit_producer = self._has_legitimate_producer()
                if legit_producer or re.search(r'\bworkday\b', text_lower):
                    self._add_flag(
                        'Tax Year Not Machine-Readable',
                        'No tax year was found in the extracted text, but this document is '
                        'from a known legitimate payroll/HRIS producer (e.g. Workday). The '
                        'year may simply be styled in a color or font that extraction missed '
                        '-- not treating this as a fraud indicator on its own. Verify visually.',
                        'info',
                        0
                    )
                else:
                    self._add_flag(
                        'Missing Tax Year',
                        'W-2 does not contain a clearly visible tax year. This is required on all legitimate W-2 forms.',
                        'critical',
                        40
                    )
            
            # NEW: Check Box 14 codes for validity
            self._check_box14_codes(text)
        
        # Check for inconsistent date formats
        date_patterns = [
            r'\d{1,2}/\d{1,2}/\d{2,4}',  # MM/DD/YYYY
            r'\d{1,2}-\d{1,2}-\d{2,4}',  # MM-DD-YYYY
            r'\d{4}-\d{2}-\d{2}',         # YYYY-MM-DD
        ]
        found_formats = set()
        for pattern in date_patterns:
            if re.search(pattern, text):
                found_formats.add(pattern)
        
        if len(found_formats) > 1:
            self._add_flag(
                'Inconsistent Date Formats',
                'Document uses multiple date formats, which is unusual for system-generated documents.',
                'warning',
                15
            )
        
        # Check for suspicious phrases
        suspicious_phrases = [
            'proof of income', 'verification purposes', 'this is to certify',
            'generated for', 'created for verification'
        ]
        for phrase in suspicious_phrases:
            if phrase in text_lower:
                self._add_flag(
                    'Unusual Language',
                    f'Document contains phrase "{phrase}" which is uncommon in legitimate payroll documents.',
                    'warning',
                    10
                )
                break
    
    def _check_box14_codes(self, text: str):
        """Validate Box 14 codes on W-2 forms."""
        # Look for Box 14 entries
        box14_pattern = r'box\s*14[^\n]*?([A-Z0-9]{2,10})\s+[\d,\.]+'
        matches = re.findall(box14_pattern, text, re.I)
        
        for code in matches:
            code_upper = code.upper()
            # Check if it's a known valid code
            is_valid = (
                code_upper in self.KNOWN_BOX14_CODES or
                any(known in code_upper for known in self.KNOWN_BOX14_CODES)
            )
            
            # Check if it looks like a random alphanumeric string (fraud indicator)
            if not is_valid and len(code) >= 4:
                # Random codes often have mixed letters and numbers with no pattern
                has_vowels = any(c in code_upper for c in 'AEIOU')
                has_consonants = any(c in code_upper for c in 'BCDFGHJKLMNPQRSTVWXYZ')
                has_numbers = any(c.isdigit() for c in code)
                
                if has_numbers and has_consonants and len(code) >= 5:
                    self._add_flag(
                        'Suspicious Box 14 Code',
                        f'Box 14 contains code "{code}" which is not a recognized payroll code and appears randomly generated.',
                        'warning',
                        15
                    )
    
    def _check_multiple_employee_names(self, text: str, doc_type: str):
        """Flag when two or more distinct full person names appear repeated in the
        text layer alongside the same street address -- a strong indicator the
        document was built by editing someone else's W-2/pay stub and the name
        field was changed without fully removing the original name from every
        occurrence (overlapping/duplicate text layers). 2026-10-16, Myssy
        Clayson, file 2782626.
        """
        if doc_type not in ("W-2", "Pay Stub"):
            return
        # Find "FULL NAME" lines immediately followed by a street-address-looking line,
        # repeated as a block (this is how name+address blocks print on W-2s/pay stubs).
        # A name is 2-4 ALL-CAPS words (allows a middle name), e.g. "ZAINAB SUNMOLA".
        name_line = re.compile(r'^([A-Z][A-Z\'\-]+(?:\s+[A-Z][A-Z\'\-]+){1,3})$')
        addr_line = re.compile(r'^\d+\s+[A-Z0-9][A-Z0-9 ,.\'\-]+(?:DR|DRIVE|ST|STREET|AVE|AVENUE|RD|ROAD|LN|LANE|CT|COURT|WAY|BLVD|PARK|CIR|CIRCLE)\.?$', re.IGNORECASE)
        lines = [l.strip() for l in text.split('\n') if l.strip()]
        name_to_addresses = {}
        for i, line in enumerate(lines):
            m = name_line.match(line)
            if not m:
                continue
            name = m.group(1)
            # Skip the employer name itself (appears near a city/state/zip line without a leading number)
            if i + 1 < len(lines) and addr_line.match(lines[i + 1]):
                addr = lines[i + 1].upper()
                name_to_addresses.setdefault(name, set()).add(addr)
        if len(name_to_addresses) < 2:
            return
        # Only flag when 2+ distinct names share at least one address (or near-identical address,
        # e.g. "RED ROCKS PARK DRIVE" vs "RED ROCK PARK DRIVE" -- a common typo between occurrences
        # of the SAME altered document rather than two unrelated people).
        def _normalize(addr):
            return re.sub(r'\bROCKS\b', 'ROCK', re.sub(r'[^A-Z0-9 ]', '', addr))
        norm_map = {}
        for name, addrs in name_to_addresses.items():
            for a in addrs:
                norm_map.setdefault(_normalize(a), set()).add(name)
        shared = [(addr, names) for addr, names in norm_map.items() if len(names) >= 2]
        if shared:
            addr, names = shared[0]
            self._add_flag(
                'Multiple Employee Names Detected',
                f'This document\u2019s text contains {len(names)} different full names ({", ".join(sorted(names))}) at the same address. '
                f'This strongly suggests the document was created by editing a different person\u2019s W-2/pay stub and the '
                f'original name was not fully removed from every text layer. Verify the correct employee name directly with the applicant.',
                'critical',
                40
            )

    def _check_ein_validity(self, ein: str, employer_state: str = None, employer_name: str = None):
        """Validate EIN format and check for fraud indicators."""
        if not ein:
            return
        
        # Parse EIN prefix
        parts = ein.split('-')
        if len(parts) != 2:
            return
        
        prefix = parts[0]
        
        # Check for high-risk 87/88 prefix (IRS online applications)
        if prefix in ['87', '88']:
            self._add_flag(
                'High-Risk EIN Prefix',
                f'EIN {ein} uses the {prefix}- prefix, which is assigned via IRS online applications. This prefix is frequently associated with fraudulent EINs.',
                'warning',
                20
            )
        
        # Check geographic mismatch if we know the employer state
        if employer_state and prefix in self.EIN_STATE_PREFIXES:
            expected_states = self.EIN_STATE_PREFIXES[prefix]
            if 'ONLINE' not in expected_states:
                # Normalize state code
                state_upper = employer_state.upper().strip()
                state_abbrevs = {
                    'ALABAMA': 'AL', 'ALASKA': 'AK', 'ARIZONA': 'AZ', 'ARKANSAS': 'AR',
                    'CALIFORNIA': 'CA', 'COLORADO': 'CO', 'CONNECTICUT': 'CT', 'DELAWARE': 'DE',
                    'FLORIDA': 'FL', 'GEORGIA': 'GA', 'HAWAII': 'HI', 'IDAHO': 'ID',
                    'ILLINOIS': 'IL', 'INDIANA': 'IN', 'IOWA': 'IA', 'KANSAS': 'KS',
                    'KENTUCKY': 'KY', 'LOUISIANA': 'LA', 'MAINE': 'ME', 'MARYLAND': 'MD',
                    'MASSACHUSETTS': 'MA', 'MICHIGAN': 'MI', 'MINNESOTA': 'MN', 'MISSISSIPPI': 'MS',
                    'MISSOURI': 'MO', 'MONTANA': 'MT', 'NEBRASKA': 'NE', 'NEVADA': 'NV',
                    'NEW HAMPSHIRE': 'NH', 'NEW JERSEY': 'NJ', 'NEW MEXICO': 'NM', 'NEW YORK': 'NY',
                    'NORTH CAROLINA': 'NC', 'NORTH DAKOTA': 'ND', 'OHIO': 'OH', 'OKLAHOMA': 'OK',
                    'OREGON': 'OR', 'PENNSYLVANIA': 'PA', 'RHODE ISLAND': 'RI', 'SOUTH CAROLINA': 'SC',
                    'SOUTH DAKOTA': 'SD', 'TENNESSEE': 'TN', 'TEXAS': 'TX', 'UTAH': 'UT',
                    'VERMONT': 'VT', 'VIRGINIA': 'VA', 'WASHINGTON': 'WA', 'WEST VIRGINIA': 'WV',
                    'WISCONSIN': 'WI', 'WYOMING': 'WY', 'DISTRICT OF COLUMBIA': 'DC',
                }
                
                if state_upper in state_abbrevs:
                    state_upper = state_abbrevs[state_upper]
                elif len(state_upper) > 2:
                    state_upper = state_upper[:2]  # Try first two chars
                
                if state_upper not in expected_states:
                    self._add_flag(
                        'EIN Geographic Mismatch',
                        f'EIN prefix {prefix} is historically assigned to {expected_states}, but employer is in {employer_state}. While not impossible, this warrants verification.',
                        'warning',
                        15
                    )
        
        # Check for suspicious employer name formatting
        if employer_name:
            self._check_employer_name(employer_name)
    
    def _check_employer_name(self, employer_name: str):
        """Check employer/payer name for fraud indicators."""
        if not employer_name:
            return
        
        name_stripped = employer_name.strip()
        
        # Check for all lowercase (unprofessional, suggests hasty fabrication)
        if name_stripped and name_stripped == name_stripped.lower() and len(name_stripped) > 3:
            self._add_flag(
                'Improper Business Name Format',
                f'Payer/employer name "{name_stripped}" is entirely lowercase. Legitimate businesses use proper capitalization on tax documents.',
                'warning',
                10
            )
        
        # Check for potentially random/nonsense names
        # Look for strings with unusual consonant clusters or no vowels
        words = re.findall(r'[A-Za-z]{4,}', name_stripped)
        for word in words:
            word_lower = word.lower()
            vowels = sum(1 for c in word_lower if c in 'aeiou')
            consonants = len(word_lower) - vowels
            
            # Flag words with very few vowels relative to length (unusual for English)
            if len(word) >= 6 and vowels <= 1:
                self._add_flag(
                    'Unusual Employer Name',
                    f'Employer name contains "{word}" which does not appear to be a standard English word. Verify this business exists.',
                    'info',
                    10
                )
                break
    
    # -----------------------------------------------------------------------
    # W-2 FORGERY FORMATTING CHECKS (added 2026-07-03, Myssy Clayson sample)
    # -----------------------------------------------------------------------

    def _check_w2_formatting(self, text: str, data: Dict):
        """Run W-2-specific forgery formatting checks based on real fraud patterns.

        Added 2026-07-03 after Myssy Clayson forwarded a forged W-2 that scored
        only 10/100 because it passed all existing heuristics.  The forgery had:
          - Two W-2s printed on a single page
          - All monetary amounts written without cents (918 instead of 918.00)
          - Implausibly low wages ($360 and $918) with SS/Medicare withholding
          - Blank Box 15 employer state ID despite state wages/tax being present
        """
        self._check_w2_decimal_formatting(text, data)
        self._check_multiple_w2_on_page(text)
        self._check_low_wages_with_withholding(text, data)
        self._check_missing_box15_state_id(text, data)
        self._check_w2_omb_number(text)

    def _check_w2_omb_number(self, text: str):
        """Flag a W-2 whose printed OMB control number is not 1545-0008.

        Added 2026-12-02 after Myssy Clayson forwarded a structurally broken W-2
        (missing borders, skewed box lines) that printed "OMB No. 1545-0029" --
        the control number for Form 941, not Form W-2.  Genuine W-2s (IRS and
        Pub. 1141 substitute forms alike) print "OMB No. 1545-0008".  Four other
        W-2s from earlier review batches in our archive carry the same wrong
        1545-0029, consistent with a shared forgery template.

        Fires only when at least one OMB number is printed AND none of them is
        1545-0008 (multi-copy layouts repeat the correct number; any correct
        occurrence suppresses the flag).  No OMB text at all (e.g. rasterized
        scans with no text layer) is not flagged by this check.
        """
        ombs = set(re.findall(r'OMB\s*No\.?\s*:?\s*(\d{4}-\d{4})\b', text))
        if not ombs or '1545-0008' in ombs:
            return
        found = ', '.join(sorted(ombs))
        self._add_flag(
            'Wrong OMB Control Number for a W-2',
            f'The form prints "OMB No. {found}", but every genuine Form W-2 (including '
            f'payroll-software substitute forms) prints OMB No. 1545-0008. 1545-0029 is the '
            f'control number of Form 941 (the employer quarterly return). A W-2 carrying a '
            f'different form\'s OMB number is a strong reason to review how the document was '
            f'produced; the same wrong number has appeared on several previously reviewed W-2s, '
            f'consistent with a shared template.',
            'critical',
            35
        )

    def _check_form_line_geometry(self, file_path: str):
        """Flag a vector-PDF tax form whose ruled lines are not axis-aligned.

        Added 2026-12-02 after Myssy Clayson forwarded a W-2 with several missing
        box borders and border lines drawn at a slant, visually forming triangular
        wedges across the form.  A genuine form grid (IRS or payroll-software
        substitute) is drawn with horizontal and vertical strokes; that sample's
        page 1 contained 100 slanted segments out of 274 (36%).  Every other
        vector W-2 in our review archive measures ZERO slanted segments, so the
        thresholds below (>= 8 slanted AND >= 5% of segments) separate cleanly.

        Only applies to PDFs with vector line drawings: rasterized scans and
        photos have no drawings and are skipped (no flag either way).  Short
        strokes (< 25 pt, e.g. check marks or signature art) are ignored, and
        slant must exceed 5 degrees so nothing in a normal form grid counts.
        """
        if not file_path.lower().endswith('.pdf') or fitz is None:
            return
        import math as _math
        try:
            doc = fitz.open(file_path)
        except Exception:
            return
        total = skewed = 0
        worst_page = -1
        worst = (0, 0)
        try:
            for pno, page in enumerate(doc):
                p_total = p_skewed = 0
                try:
                    drawings = page.get_drawings()
                except Exception:
                    continue
                for d in drawings:
                    for item in d.get('items', []):
                        if item[0] != 'l':
                            continue
                        p1, p2 = item[1], item[2]
                        length = _math.hypot(p2.x - p1.x, p2.y - p1.y)
                        if length < 25:
                            continue
                        ang = abs(_math.degrees(_math.atan2(p2.y - p1.y, p2.x - p1.x))) % 180
                        off_axis = min(ang, abs(ang - 90), abs(ang - 180))
                        p_total += 1
                        if 5 <= off_axis <= 85:
                            p_skewed += 1
                total += p_total
                skewed += p_skewed
                if p_skewed > worst[1]:
                    worst_page, worst = pno + 1, (p_total, p_skewed)
        finally:
            doc.close()
        if total == 0:
            return
        ratio = skewed / total
        if skewed >= 8 and ratio >= 0.05:
            self._add_flag(
                'Misaligned Form Lines (Broken Form Grid)',
                f'{skewed} of {total} ruled line segments ({ratio:.0%}) are drawn at a slant '
                f'(worst page: {worst_page}). A genuine W-2 grid is drawn with horizontal and '
                f'vertical strokes only; slanted or partially missing borders that form wedge/'
                f'triangle shapes indicate the form layout was rebuilt or damaged during editing '
                f'rather than produced by payroll software.',
                'critical',
                35
            )

    def _check_w2_decimal_formatting(self, text: str, data: Dict):
        """Flag W-2 monetary fields that lack IRS-required two-digit cents (.dd).

        IRS Publication 1141 requires that all dollar amounts on Copy A and
        equivalent employee copies include cents expressed as two digits after
        a decimal point (e.g. 918.00, not 918).  Forged W-2s created in word
        processors or image editors almost always omit the decimal entirely.

        Trigger: 3+ money fields present AND fewer than 50% contain a decimal.
        Severity: critical  |  Score impact: +40

        2026-08-07 refinement: only scan the form-data zone (before IRS
        "Notice to Employee" / "Instructions for Employee" / "Future
        developments" narrative) and only count integers on lines that
        actually look like form values — excluding EIN/SSN/phone/state-ID
        patterns, address lines, and lines dominated by letters.  Previous
        version scored every IRC section code (401, 403, 457, 4137, 8839…)
        and box-label number in the employee instructions as a "missing
        decimal" amount, driving false positives on legitimate Intuit W-2s.
        """
        # Step 1: trim off the IRS narrative section — that is where
        # publication references, IRC codes, and form-1040 mentions live.
        narrative_marker = re.search(
            r'(Future developments\.|Notice to Employee|Instructions for Employee)',
            text,
            re.IGNORECASE
        )
        scan_text = text[:narrative_marker.start()] if narrative_marker else text

        # Step 2: Pattern A — values that clearly have decimals
        decimal_amounts = re.findall(
            r'(?<![\d.])\d{1,6}(?:,\d{3})*\.\d{2}(?![\d.])',
            scan_text
        )

        # Step 3: Pattern B — candidate no-decimal integers, but only from
        # lines that plausibly hold a form value (short, mostly numeric,
        # not an ID/address/label). This is the anti-false-positive filter.
        no_decimal_filtered: list = []
        for raw_line in scan_text.split('\n'):
            line = raw_line.strip()
            if not line or not any(c.isdigit() for c in line):
                continue
            # Skip ID-shaped lines: EIN (##-#######), SSN mask, phone,
            # state ID with 2+ hyphen groups. These are digit-heavy but not
            # dollar amounts.
            if re.fullmatch(r'[\dXx\*\-\s\.]+', line) and line.count('-') >= 1:
                continue
            # Skip lines that reference the OMB control number.
            if 'OMB' in line:
                continue
            # Skip Copy A/B/C/1/2/D headers.
            if re.search(r'Cop[yi]\s*[ABCD12]\b', line, re.IGNORECASE):
                continue
            # Skip lines that mention Form W-2 / Wage and Tax Statement (these
            # frequently sit next to the year, e.g. "Form W-2 2025").
            if re.search(r'(form\s*w-?2|wage\s*and\s*tax\s*statement)', line, re.IGNORECASE):
                continue
            # Skip lines dominated by letters (labels, addresses, city names,
            # box captions like "1 Wages, tips, other compensation").
            letters = sum(1 for c in line if c.isalpha())
            if len(line) > 0 and letters / len(line) > 0.30:
                continue

            # Extract candidate integer amounts from this line.
            for v in re.findall(r'(?<![\d.,])(?<!\.)(\d{2,6})(?![\d.,])', line):
                try:
                    iv = int(v)
                except ValueError:
                    continue
                # Real wage/tax amounts are >= $100 in practice; below that
                # is almost always a box number or IRC code.
                if iv < 100 or iv > 200000:
                    continue
                if re.match(r'^(19|20)\d{2}$', v):
                    continue  # year
                if re.match(r'^\d{5}$', v):
                    continue  # 5-digit zip
                no_decimal_filtered.append(v)

        total_fields = len(decimal_amounts) + len(no_decimal_filtered)
        # 2026-09-21 (Myssy Clayson, file 2755667): redacted documents
        # legitimately show 0 decimal-formatted amounts -- the numbers are
        # blacked out, not omitted by a forger. Skip this check entirely on
        # redacted documents; it can only produce false positives there.
        if total_fields >= 3 and not self.redactions_detected:
            decimal_pct = len(decimal_amounts) / total_fields
            if decimal_pct < 0.50:
                self._add_flag(
                    'Missing Decimal Formatting on Monetary Fields',
                    f'Only {len(decimal_amounts)} of {total_fields} detected monetary values '
                    f'include required cent formatting (e.g. 918.00).  '
                    f'IRS regulations require two-digit cents on all W-2 dollar amounts '
                    f'(Publication 1141).  Omitting decimals is a common pattern in '
                    f'forged W-2s created in word processors or image editors.',
                    'critical',
                    40
                )

    def _check_multiple_w2_on_page(self, text: str):
        """Flag documents that contain two or more W-2 forms on a single page.

        A single image or PDF page should contain exactly one W-2.  Multiple
        W-2s on one page indicate either a scan of an unofficial printout or a
        crudely assembled composite forgery.

        Detection: count distinct EINs or distinct "Employer identification
        number" headers.  Two or more triggers the flag.

        Severity: warning  |  Score impact: +25

        2026-08-07 refinement: the IRS-published multi-copy layout (Copy A,
        B, C, D, 1, 2) legitimately puts several W-2 headers on one page for
        the SAME employer.  When distinct EIN count is 1 (or 0) and we can
        see multiple Copy markers, this is the standard multi-copy print,
        not a composite forgery, and the flag is suppressed.
        """
        # Count distinct EIN values (format: ##-#######)
        eins_found = re.findall(r'\b\d{2}-\d{7}\b', text)
        unique_eins = set(eins_found)
        # 2026-10-08 (Myssy Clayson, file 2763330 LifeLabs): Box 15's
        # "Employer's state ID number" is often formatted like an EIN
        # (e.g. "IL 46-4716239") and was counted as a second employer, so a
        # standard 4-copy print of ONE W-2 was flagged as "2 distinct EINs".
        # A ##-####### value printed right after a 2-letter state code is the
        # state ID, not a second employer's EIN.
        state_ids = set(re.findall(
            r'\b(?:A[KLRZ]|C[AOT]|D[CE]|FL|GA|HI|I[ADLN]|K[SY]|LA|M[ADEINOST]|'
            r'N[CDEHJMVY]|O[HKR]|PA|PR|RI|S[CD]|T[NX]|UT|V[AT]|W[AIVY])'
            r'[\s|:]{1,4}(\d{2}-\d{7})\b',
            text,
        ))
        if state_ids and len(unique_eins - state_ids) >= 1:
            unique_eins = unique_eins - state_ids

        # Count occurrences of the employer block header phrase
        employer_headers = re.findall(
            r'employer(?:\W{0,5})(?:identification|name)',
            text,
            re.IGNORECASE
        )

        # Also count W-2 header occurrences
        w2_headers = re.findall(
            r'(?:form\s*w-?2|wage\s*and\s*tax\s*statement)',
            text,
            re.IGNORECASE
        )

        # Detect standard multi-copy layout markers (Copy A, B, C, D, 1, 2).
        # Also accept boilerplate phrases like "Copies B, C, and 2".
        copy_markers = re.findall(r'Cop[yi]\s*([ABCD12])\b', text, re.IGNORECASE)
        unique_copies = {c.upper() for c in copy_markers}
        copies_reference = bool(re.search(
            r'Copies\s+[ABCD0-9,\s]+and\s+[ABCD0-9]',
            text,
            re.IGNORECASE
        ))
        legit_multi_copy_layout = len(unique_copies) >= 2 or copies_reference

        multiple_eins    = len(unique_eins) >= 2
        multiple_headers = len(employer_headers) >= 2 or len(w2_headers) >= 2

        # Suppression: SAME employer (0 or 1 EIN) + standard multi-copy layout
        # = normal IRS-published multi-copy print, not a forgery.
        if not multiple_eins and legit_multi_copy_layout:
            return

        if multiple_eins or multiple_headers:
            details = []
            if multiple_eins:
                details.append(f'{len(unique_eins)} distinct EINs ({", ".join(sorted(unique_eins))})')
            if multiple_headers:
                details.append(
                    f'{len(employer_headers)} employer-name blocks and '
                    f'{len(w2_headers)} W-2 headers'
                )
            self._add_flag(
                'Multiple W-2 Forms on Single Page',
                f'This document appears to contain more than one W-2 form: '
                + '; '.join(details) + '.  '
                f'Legitimate W-2s are issued as individual pages.  '
                f'Multiple W-2s on one page indicate an unofficial print or a '
                f'composite forgery.',
                'warning',
                25
            )

    def _check_low_wages_with_withholding(self, text: str, data: Dict):
        """Flag implausibly low annual wages that still show tax withholding.

        Workers earning under $2,000 annually from a single employer are
        typically exempt from federal income tax withholding and often exempt
        from state withholding.  Fabricators sometimes forget to zero-out
        withholding when they reduce wages.

        Trigger: Box 1 wages < $2,000 AND any withholding > $0.
        Severity: warning  |  Score impact: +20
        """
        LOW_WAGE_THRESHOLD = 2000.0

        # Try extracted data first; fall back to regex scan of raw OCR text
        wages = data.get('wages')
        if wages is None:
            # Broader pattern: standalone amounts that appear near box 1 / wages labels
            wage_match = re.search(
                r'(?:box\s*1(?![0-9a-dA-D])|wages[,\s]|tips)[^\n]{0,30}?(\d{1,7}(?:\.\d{2})?)',
                text, re.IGNORECASE
            )
            if wage_match:
                try:
                    wages = float(wage_match.group(1).replace(',', ''))
                except ValueError:
                    wages = None

        try:
            wages = float(wages) if wages is not None else None
        except (TypeError, ValueError):
            wages = None

        if wages is None or wages >= LOW_WAGE_THRESHOLD:
            return

        # 2026-09-08 guard #1 (Myssy Clayson follow-through): the document's
        # own $-formatted amounts contradict a sub-$2,000 wages parse. If the
        # doc visibly carries dollar figures well above the low-wage
        # threshold (e.g. an ADP Earnings Summary showing $496,702.91), a
        # tiny "wages" capture is a tokenization artifact (space-separated
        # currency triplets, stray fine-print digits), not a fraud tell.
        # Genuine fabricated low-wage W-2s (2026-07-03 sample: $918/$360)
        # do not display large dollar amounts anywhere on the page.
        largest = data.get('largest_amount')
        try:
            largest = float(largest) if largest is not None else None
        except (TypeError, ValueError):
            largest = None
        if largest is not None and largest >= LOW_WAGE_THRESHOLD and largest >= 4 * max(wages, 1.0):
            return

        # 2026-09-08 (Myssy Clayson, file 2747281): extraction-consistency
        # guard. If a sibling wage field (SS wages / Medicare wages) or any
        # withholding figure is wildly larger than the extracted Box 1 value,
        # the tiny "wages" number is a column/label misparse (e.g. a stray
        # digit from W-2 fine print), not a fraud tell. Real fabricated
        # low-wage W-2s show CONSISTENTLY low figures across boxes.
        def _f(v):
            try:
                return float(str(v).replace(',', '').replace('$', '').strip())
            except (TypeError, ValueError):
                return None

        siblings = [_f(data.get('social_security_wages')),
                    _f(data.get('medicare_wages')),
                    _f(data.get('federal_withheld'))]
        for s in siblings:
            if s is not None and wages > 0 and s >= 4 * wages and s >= LOW_WAGE_THRESHOLD:
                return  # fields disagree wildly -- extraction unreliable

        # Now check for any withholding
        withholding_fields = [
            data.get('federal_withheld'),
            data.get('social_security_tax'),
            data.get('medicare_tax'),
            data.get('state_tax'),
        ]
        # Note: float() must tolerate comma-formatted strings (e.g. "1,234.56")
        # that the AI now returns in full JSON responses (max_tokens raised
        # 1500→2500 in 66b276d means previously-truncated fields now arrive).
        has_withholding = False
        for _v in withholding_fields:
            if _v is not None:
                try:
                    if float(str(_v).replace(',', '').replace('$', '').strip()) > 0:
                        has_withholding = True
                        break
                except (TypeError, ValueError):
                    pass

        # Also scan raw text for withholding clues if structured data is missing
        if not has_withholding:
            wh_match = re.search(
                r'(?:federal.*withheld|ss.*tax|medicare.*tax|state.*tax|'
                r'social security tax withheld)[^\n]{0,20}?(\d+(?:\.\d{2})?)',
                text, re.IGNORECASE
            )
            if wh_match:
                try:
                    has_withholding = float(wh_match.group(1)) > 0
                except ValueError:
                    pass

        if has_withholding:
            self._add_flag(
                'Implausibly Low Wages With Tax Withholding',
                f'Box 1 wages of ${wages:,.2f} are below $2,000 yet the form shows '
                f'tax withholding.  Workers at this income level are generally exempt '
                f'from federal and state income tax withholding.  This pattern is '
                f'common in fabricated W-2s where the wage amount was reduced without '
                f'adjusting withholding lines.',
                'warning',
                20
            )

    def _check_missing_box15_state_id(self, text: str, data: Dict):
        """Flag W-2s with state wages/tax but no employer state ID (Box 15).

        Box 15 (Employer's state ID number) is required whenever Box 16 (state
        wages) or Box 17 (state income tax) are populated.  Forged forms often
        include state amounts while leaving the state ID blank because the
        fabricator doesn't have the employer's real state registration number.

        Severity: warning  |  Score impact: +15
        """
        # Check whether state wage/tax data is present
        state_wages = data.get('state_wages')
        state_tax   = data.get('state_tax')

        has_state_amounts = False
        try:
            if state_wages is not None and float(state_wages) > 0:
                has_state_amounts = True
        except (TypeError, ValueError):
            pass
        try:
            if not has_state_amounts and state_tax is not None and float(state_tax) > 0:
                has_state_amounts = True
        except (TypeError, ValueError):
            pass

        # Also look in raw OCR text for state wage/tax indicators
        if not has_state_amounts:
            if re.search(
                r'(?:box\s*1[67]|state\s*wages|state.*income\s*tax)[^\n]{0,20}?\d+',
                text, re.IGNORECASE
            ):
                has_state_amounts = True

        if not has_state_amounts:
            return

        # Now check whether a Box 15 state ID is populated.
        # Look for a non-blank value after box-15 / state employer ID labels.
        box15_match = re.search(
            r'(?:box\s*15|state(?:\s+employer)?[\s\']*s?\s*(?:id|identification)'
            r'(?:\s*number)?)[\s:]*([\w-]{3,})',
            text, re.IGNORECASE
        )
        if box15_match:
            # Found something — not blank, no need to flag
            return

        # Also accept a bare state-ID pattern: two letters then 8+ digits/dashes
        if re.search(r'\b[A-Z]{2}[-\s]?\d{6,}\b', text):
            return

        self._add_flag(
            'Missing Employer State ID (Box 15)',
            'State wages or state income tax are present on this W-2 but Box 15 '
            '(Employer\'s state ID number) appears to be blank.  All states that '
            'require income tax reporting also require the employer\'s state '
            'registration number.  A blank Box 15 alongside state amounts is a '
            'strong indicator that this W-2 was fabricated.',
            'warning',
            15
        )

    def _check_text_color_channel(self, img_array, results: Dict) -> None:
        """Flag typeset (machine) text that renders in non-black ink.

        Legit tax documents print in black. Blue/red/green machine-text
        fields are a template-overlay tell — fields typed into a form
        template rather than exported from real payer software.

        Added 2026-08-13 based on Myssy Clayson feedback: a cropped
        1099-NEC with payer/recipient fields all in blue typeset scored
        LOW because no text-color check existed.
        """
        try:
            # img_array is HxWx3 RGB. Compute luminance to isolate dark
            # pixels (text) from the light background.
            r = img_array[:, :, 0].astype(float)
            g = img_array[:, :, 1].astype(float)
            b = img_array[:, :, 2].astype(float)

            # Rec. 601 luminance
            luma = 0.299 * r + 0.587 * g + 0.114 * b

            # Text mask: dark pixels but not pure black (excludes marker
            # redactions and shadow artifacts). We want to sample only
            # printed text.
            text_mask = (luma > 20) & (luma < 130)
            total_text = int(text_mask.sum())
            if total_text < 500:
                # Too few text pixels — likely a blank/whitespace-heavy
                # image; skip to avoid false positives.
                return

            # White-balance against the paper white point before judging ink
            # hue. A phone photo of a physical document under warm indoor light
            # (or on a wood surface) casts neutral black ink toward brown, which
            # naively reads as "red". Scans/exports already have a near-neutral
            # white point, so their gains stay ~1.0 and behaviour is unchanged;
            # only genuinely tinted photos get corrected. (Myssy Clayson
            # 2026-08-19: a redacted VillageMD/ADP paystub PHOTO scored 100/100
            # partly on a false "56% renders in red" flag where the measured ink
            # was RGB (91,61,31) - a warm-light brown, not red.)
            gain_r = gain_g = gain_b = 1.0
            bright_mask = luma > 200
            if int(bright_mask.sum()) >= max(1000, total_text):
                wr = float(r[bright_mask].mean())
                wg = float(g[bright_mask].mean())
                wb = float(b[bright_mask].mean())
                w_avg = (wr + wg + wb) / 3.0
                paper_spread = max(wr, wg, wb) - min(wr, wg, wb)
                results['paper_white_rgb'] = (round(wr, 1), round(wg, 1), round(wb, 1))
                results['paper_white_spread'] = round(paper_spread, 1)
                # Correct only when the paper itself is meaningfully tinted (a
                # real colour cast), with bounded gains so we never invent or
                # destroy genuine ink colour.
                if paper_spread > 12 and min(wr, wg, wb) > 1:
                    gain_r = min(max(w_avg / wr, 0.5), 2.0)
                    gain_g = min(max(w_avg / wg, 0.5), 2.0)
                    gain_b = min(max(w_avg / wb, 0.5), 2.0)
            r_bal = r * gain_r
            g_bal = g * gain_g
            b_bal = b * gain_b

            # Exclude near-gray pixels (real black ink prints as neutral
            # gray under scan compression). We only care about coloured text.
            channel_max = np.maximum(np.maximum(r_bal, g_bal), b_bal)
            channel_min = np.minimum(np.minimum(r_bal, g_bal), b_bal)
            saturation = channel_max - channel_min  # simple RGB spread
            colored_text_mask = text_mask & (saturation > 25)

            colored_count = int(colored_text_mask.sum())
            colored_ratio = colored_count / total_text
            results['colored_text_ratio'] = round(colored_ratio, 3)

            # If a meaningful share of text pixels are colored (not just
            # a stray logo watermark), inspect the dominant hue. Threshold
            # chosen at 5% because on a real 1099-NEC only field values
            # (not pre-printed form labels) render in the anomalous color,
            # so even a fully-tampered form typically shows 5–15%
            # colored-text pixels. Myssy's blue-text sample was 9%.
            if colored_ratio < 0.05:
                return

            # Compute mean RGB of the colored text pixels (white-balanced) to
            # identify the dominant hue.
            mean_r = float(r_bal[colored_text_mask].mean())
            mean_g = float(g_bal[colored_text_mask].mean())
            mean_b = float(b_bal[colored_text_mask].mean())
            results['colored_text_rgb'] = (
                round(mean_r, 1),
                round(mean_g, 1),
                round(mean_b, 1),
            )

            # Classify the dominant channel. Thresholds chosen so that
            # subtly-tinted scans (paper aging, JPEG chroma noise) don't
            # trigger — only clearly non-black machine text should hit.
            if mean_b > mean_r + 25 and mean_b > mean_g + 15:
                hue = 'blue'
            elif (mean_r > mean_g + 25 and mean_r > mean_b + 25
                  and mean_r >= 110 and abs(mean_g - mean_b) <= 30):
                # Genuine red ink is reasonably bright AND has its two other
                # channels low and close together. A dark, monotonic R>G>B ramp
                # with a wide G/B gap is warm-light brown (a photo colour cast),
                # not red — reject it even if white-balancing left a residual
                # tint.
                hue = 'red'
            elif mean_g > mean_r + 25 and mean_g > mean_b + 25:
                hue = 'green'
            else:
                # Colored pixels but no dominant hue, or a warm-light brown
                # cast — could be a multi-color logo or lighting tint; not
                # conclusive of tampering.
                return

            # 2026-10-06 (Myssy Clayson, file 2771585, Jellysmack/Workday):
            # modern HRIS systems like Workday legitimately style some
            # fields in color (we already downgrade the colored-tax-year
            # case specifically). Extend that same leniency here: on a
            # known legitimate producer, colored machine text alone is
            # informational, not a template-overlay warning.
            legit_producer = self._has_legitimate_producer()
            if legit_producer or re.search(r'\bworkday\b', (getattr(self, '_last_text_lower', '') or '')):
                self._add_flag(
                    'Colored Machine Text - Known Producer',
                    f'{colored_ratio*100:.0f}% of machine text renders in {hue} '
                    f'(mean RGB {int(mean_r)}, {int(mean_g)}, {int(mean_b)}) '
                    f'instead of black. This document is from a known legitimate '
                    f'payroll/HRIS producer, which can legitimately style fields '
                    f'in color. Not treating this as a fraud signal on its own.',
                    'info',
                    0
                )
            else:
                self._add_flag(
                    'Non-Black Machine Text',
                    f'{colored_ratio*100:.0f}% of machine text renders in {hue} '
                    f'(mean RGB {int(mean_r)}, {int(mean_g)}, {int(mean_b)}) '
                    f'instead of black. Legitimate tax documents print in '
                    f'black; colored typeset fields suggest a template-overlay '
                    f'pattern where data was typed into a form template '
                    f'rather than exported from real payer software.',
                    'warning',
                    25
                )
        except Exception:
            # Never let a visual heuristic break the analyzer.
            pass

    def _check_font_size_consistency(self, img_array, results: Dict) -> None:
        """Backstop CV check: flag several distinct font sizes among typed text
        when overlay signals corroborate.

        A single payroll/tax system renders all field values at one consistent
        size. When a form is assembled by typing/pasting values in multiple
        passes, the values land at several distinct sizes. Detecting precise
        per-value size from a compressed scan is unreliable, so this is a
        deliberately conservative BACKSTOP to the AI vision check: it only
        escalates when it sees >=3 well-separated, well-populated text-line
        heights AND an independent overlay tell already fired (non-black ink or
        inconsistent/bimodal darkness). Absent corroboration it stays silent,
        because a legitimate form naturally uses a few sizes (tax year, labels,
        values). Added 2026-08-18 (Myssy Clayson: 3 font sizes in a W-2 the
        detector never reported).
        """
        try:
            if img_array is None:
                return
            arr = np.asarray(img_array, dtype=float)
            if arr.ndim == 3:
                gray = 0.299 * arr[:, :, 0] + 0.587 * arr[:, :, 1] + 0.114 * arr[:, :, 2]
            else:
                gray = arr
            H, W = gray.shape
            dark = gray < 150
            if int(dark.sum()) < 300:
                return
            # Segment horizontal text-line bands; band height tracks font size.
            row_has = dark.sum(axis=1) > max(3, W * 0.003)
            bands = []
            run = 0
            for v in row_has:
                if v:
                    run += 1
                else:
                    if run > 0:
                        bands.append(run)
                        run = 0
            if run > 0:
                bands.append(run)
            heights = np.array(
                sorted(h for h in bands if 8 <= h <= H * 0.05), dtype=float
            )
            results['text_line_bands'] = int(len(heights))
            if len(heights) < 8:
                return
            # Greedy 1-D clustering: split whenever consecutive heights jump
            # more than 16% (a real size step); dense continua stay merged.
            clusters = [[heights[0]]]
            for x in heights[1:]:
                if x <= clusters[-1][-1] * 1.16:
                    clusters[-1].append(x)
                else:
                    clusters.append([x])
            total = len(heights)
            dominant = [c for c in clusters if len(c) >= max(3, 0.10 * total)]
            results['distinct_text_sizes'] = len(dominant)
            if len(dominant) < 3:
                return
            if not self._has_overlay_corroboration():
                return
            if any(f.get('title') == 'Inconsistent Font Sizes' for f in self.flags):
                return
            sizes = ", ".join(f"~{int(np.median(c))}px" for c in dominant)
            self._add_flag(
                'Inconsistent Font Sizes',
                f'Typed text appears at {len(dominant)} distinct sizes ({sizes}). '
                f'Legitimate payroll/tax output renders all field values at a '
                f'single size; multiple sizes among the values indicate data '
                f'assembled or typed in separate passes. Flagged here because '
                f'overlay ink/darkness signals are also present on this document.',
                'warning',
                20,
            )
        except Exception:
            # Never let a heuristic break the analyzer.
            pass

    def _has_overlay_corroboration(self) -> bool:
        """True when an independent template-overlay tell has already fired.

        Gates the font-size backstop so it cannot false-positive on a clean
        scan (which naturally contains a few font sizes).
        """
        overlay_titles = {
            'Non-Black Machine Text',
            'Inconsistent Text Darkness',
            'Bimodal Text Darkness Pattern',
        }
        return any(f.get('title') in overlay_titles for f in self.flags)

    def _compound_info_flags(self):
        """Aggregate low-severity signals into a single warning.

        Individual 'info' flags often look benign in isolation but a
        document with 3+ minor anomalies is more likely to be tampered
        than one with zero. Add a single 'Multiple Anomalies Detected'
        warning to prevent pattern documents from sneaking through as
        LOW because each hit was weighted charitably.

        Added 2026-08-13 based on Myssy Clayson feedback (cropped
        blue-text 1099-NEC scored LOW because each miss was
        individually 'info').
        """
        # 2026-10-30: explanatory notes ("this is expected because...") are
        # not anomalies; counting them made a clean portal print look odd.
        explanatory = (
            'Expected Text Darkness Variance',
            'ADP Multi-Copy W-2 Layout Detected',
            'AI Visual Observations (Low Weight)',
            'AI Review: Observations (Low Weight',
        )
        info_flags = [
            f for f in self.flags
            if f.get('severity') == 'info' and f.get('score_impact', 0) >= 0
            and not any((f.get('title') or '').startswith(x) for x in explanatory)
            and not (f.get('title') == 'Recently Created'
                     and 'Normal for documents downloaded' in (f.get('description') or ''))
        ]
        # Safety in case of double-invocation
        already_added = any(
            f.get('title') == 'Multiple Anomalies Detected'
            for f in self.flags
        )
        if len(info_flags) >= 3 and not already_added:
            titles = [f.get('title', '') for f in info_flags]
            self._add_flag(
                'Multiple Anomalies Detected',
                f'{len(info_flags)} informational anomalies fired on the '
                f'same document ({", ".join(titles)}). Individually each '
                f'is minor, but the combination is unusual for a '
                f'legitimate document.',
                'warning',
                15
            )

    def _upgrade_metadata_flag_if_content_flagged(self):
        """After all checks: if a W-2 has content-level critical/warning flags,
        upgrade any 'Metadata Missing' flag from info to warning so it keeps its
        score contribution and isn't silently discounted.

        Added 2026-07-03 to prevent metadata-missing from being buried under
        benign explanations when content flags are clearly suspicious.
        """
        # Check whether any non-metadata flag is critical or warning
        content_severities = {
            f['severity']
            for f in self.flags
            if 'Metadata' not in f.get('title', '') and 'metadata' not in f.get('title', '').lower()
        }
        has_content_concerns = bool(
            content_severities & {'critical', 'warning'}
        )

        if not has_content_concerns:
            return

        for flag in self.flags:
            if (
                'metadata' in flag.get('title', '').lower()
                and flag.get('severity') == 'info'
            ):
                # Upgrade to warning and record a note in the description
                flag['severity'] = 'warning'
                flag['description'] += (
                    '  [Severity upgraded from info to warning because '
                    'content-level fraud indicators were also detected.]'
                )
                # The score was already added when _add_flag was called;
                # no re-add needed — just the label change matters for UI priority.

    # -----------------------------------------------------------------------

    def _extract_document_data(self, text: str, doc_type: str) -> Dict:
        return self._extract_document_data_inner(text, doc_type)

    @staticmethod
    def _pick_money_from_line(line_remainder: str, field: str):
        """Select the correct dollar figure from a multi-column stub line.

        Multi-column paystubs (ADP and others) print several numbers after a
        label. Layouts seen in production:

            Gross Pay    80.00    5752.11    134985.57   (hours/current/YTD)
            Net Pay              4483.31     98182.56    (current/YTD)
            Federal Withholding Tax  412.69  14387.20    (current/YTD)

        Rules (Myssy Clayson 2026-09-08, file 2727974):
          * Tokenize every number on the line.
          * For gross_pay with 3+ tokens: if the FIRST token is hours-like
            (<= 500, and the second token is >= 4x the first), drop it and
            take the second token (the current-period dollar amount).
          * Otherwise take the first token (current period; later tokens are
            YTD).
        Returns float or None.
        """
        tokens = re.findall(r'\d[\d,]*\.?\d*', line_remainder or '')
        values = []
        for t in tokens:
            try:
                values.append(float(t.replace(',', '')))
            except ValueError:
                continue
        if not values:
            return None
        if field == 'gross_pay' and len(values) >= 3:
            if values[0] <= 500 and values[1] >= 4 * max(values[0], 1):
                return values[1]
        return values[0]

    def _extract_document_data_inner(self, text: str, doc_type: str) -> Dict:
        """Extract structured data from document text."""
        data = {}
        
        # Common patterns
        ssn_match = re.search(r'(?:SSN|Social)[:\s]*(?:XXX-XX-|xxx-xx-|\*\*\*-\*\*-)(\d{4})', text, re.I)
        if ssn_match:
            data['ssn_last4'] = ssn_match.group(1)
        
        ein_match = re.search(r'(?:EIN|Employer ID|Employer.s.*ID)[:\s]*(\d{2}-\d{7})', text, re.I)
        if ein_match:
            data['ein'] = ein_match.group(1)
        
        # NEW: Extract employer/payer name (for validation)
        # Try various patterns to find employer name
        employer_patterns = [
            r'(?:employer|payer)[\s\']*s?\s*name[:\s]*([^\n]{3,50})',
            r'(?:from|payer)[:\s]*\n?\s*([A-Z][^\n]{2,50})',  # Capitalized name after "From" or "Payer"
            r'(?:company|business)\s*name[:\s]*([^\n]{3,50})',
        ]
        for pattern in employer_patterns:
            emp_match = re.search(pattern, text, re.I)
            if emp_match:
                data['employer_name'] = emp_match.group(1).strip()
                break
        
        # NEW: Extract state from employer address
        # Look for 2-letter state codes in address patterns
        state_pattern = r',\s*([A-Z]{2})\s+\d{5}'
        state_match = re.search(state_pattern, text)
        if state_match:
            data['employer_state'] = state_match.group(1)
        
        # Extract all money amounts
        amounts = re.findall(r'\$[\d,]+\.?\d*', text)
        if amounts:
            # Parse and sort amounts
            parsed = []
            for amt in amounts:
                try:
                    val = float(amt.replace('$', '').replace(',', ''))
                    parsed.append(val)
                except:
                    pass
            if parsed:
                data['amounts_found'] = len(parsed)
                data['largest_amount'] = max(parsed)
                data['smallest_amount'] = min(parsed)
        
        # Pay stub specific extraction
        if doc_type == "Pay Stub":
            patterns = {
                'gross_pay': [
                    # Capture the REST OF THE LINE, not the first number.
                    # Multi-column stubs (ADP: "Gross Pay  80.00  5752.11  134985.57"
                    # = hours / current / YTD) put the HOURS figure first; the
                    # token-selection logic below picks the correct dollar value.
                    # (Myssy Clayson 2026-09-08, file 2727974.)
                    r'(?:gross\s*pay|gross\s*earnings?|total\s*earnings?)[: \t]*([^\n]+)',
                    r'(?:current\s*gross)[: \t]*([^\n]+)',
                ],
                'net_pay': [
                    r'(?:net\s*pay|take\s*home|net\s*amount)[: \t]*([^\n]+)',
                    r'(?:current\s*net)[: \t]*([^\n]+)',
                ],
                'federal_tax': [
                    r'(?:federal\s*tax|fed\s*tax|federal\s*withholding(?:\s*tax)?)[: \t]*([^\n]+)',
                    r'(?:fed\s*w/?h)[: \t]*([^\n]+)',
                ],
                'state_tax': [
                    r'(?:state\s*tax|state\s*withholding)[: \t]*([^\n]+)',
                ],
                'pay_period': [
                    r'(?:pay\s*period|period)[:\s]*(\d{1,2}/\d{1,2}/\d{2,4})\s*(?:to|-)\s*(\d{1,2}/\d{1,2}/\d{2,4})',
                ],
                'pay_date': [
                    r'(?:pay\s*date|check\s*date)[:\s]*(\d{1,2}/\d{1,2}/\d{2,4})',
                ],
                'hourly_rate': [
                    r'(?:hourly\s*rate|rate)[:\s]*\$?([\d,]+\.?\d*)',
                ],
                'hours_worked': [
                    r'(?:hours|regular\s*hours)[:\s]*([\d.]+)',
                ],
            }

            # Fields whose captured group is a LINE REMAINDER that must be
            # token-parsed (see _pick_money_from_line).
            line_money_fields = {'gross_pay', 'net_pay', 'federal_tax', 'state_tax'}

            for field, field_patterns in patterns.items():
                for pattern in field_patterns:
                    match = re.search(pattern, text, re.I)
                    if match:
                        if field == 'pay_period':
                            data['pay_period_start'] = match.group(1)
                            data['pay_period_end'] = match.group(2)
                        elif field in line_money_fields:
                            picked = self._pick_money_from_line(match.group(1), field)
                            if picked is None:
                                continue  # try next pattern
                            data[field] = picked
                        else:
                            val = match.group(1).replace(',', '')
                            try:
                                data[field] = float(val) if '.' in val else int(val)
                            except:
                                data[field] = val
                        break
        
        # W-2 specific extraction
        elif doc_type == "W-2":
            w2_patterns = {
                # 2026-09-08 (Myssy Clayson, file 2747281): two hardening fixes.
                # (1) Box numbers now carry a negative lookahead so "box 1"
                #     cannot match the "box 12"/"box 14" instruction references
                #     that appear in W-2 fine print (that misfire captured the
                #     "2" of "box 12" as wages = $2.00).
                # (2) Captures are SAME-LINE only ([: \t]* instead of [:\s]*).
                #     OCR'd column layouts put labels and values on separate
                #     lines in reading order ("1 Wages ... 2 Federal ... /
                #     7376.75 / 450.87"), so a cross-line grab associates the
                #     wrong value with the label (EIN or a neighboring box).
                #     A missing value is safer than a wrong one: math checks
                #     skip when fields are absent.
                'wages': r'(?:box\s*1(?![0-9a-dA-D])|wages,?\s*tips)[: \t]*\$?(\d[\d,]*\.?\d*)',
                'federal_withheld': r'(?:box\s*2(?![0-9a-dA-D])|federal[^\n]{0,25}withheld)[: \t]*\$?(\d[\d,]*\.?\d*)',
                'social_security_wages': r'(?:box\s*3(?![0-9a-dA-D])|social\s*security\s*wages)[: \t]*\$?(\d[\d,]*\.?\d*)',
                'social_security_tax': r'(?:box\s*4(?![0-9a-dA-D])|social\s*security\s*tax)[: \t]*\$?(\d[\d,]*\.?\d*)',
                'medicare_wages': r'(?:box\s*5(?![0-9a-dA-D])|medicare\s*wages)[: \t]*\$?(\d[\d,]*\.?\d*)',
                'medicare_tax': r'(?:box\s*6(?![0-9a-dA-D])|medicare\s*tax)[: \t]*\$?(\d[\d,]*\.?\d*)',
                'state_wages': r'(?:box\s*16(?![0-9a-dA-D])|state\s*wages)[: \t]*\$?(\d[\d,]*\.?\d*)',
                'state_tax': r'(?:box\s*17(?![0-9a-dA-D])|state[^\n]{0,15}tax)[: \t]*\$?(\d[\d,]*\.?\d*)',
            }
            
            for field, pattern in w2_patterns.items():
                match = re.search(pattern, text, re.I)
                if not match:
                    # Second stage: bridge label-to-value WITHIN the same line
                    # ("Box 1 Wages, tips, other compensation: 55,432.10").
                    # The bridged variant requires CENTS so stray fine-print
                    # digits ("see page 2") can never be captured as money.
                    label_part = pattern.split('[: \\t]*')[0]
                    bridged = label_part + r'[^\n]{0,40}?(\d[\d,]*\.\d{2})'
                    match = re.search(bridged, text, re.I)
                if match:
                    val = match.group(1).replace(',', '')
                    try:
                        data[field] = float(val)
                    except:
                        data[field] = val

        # Education documents (v2.5)
        elif doc_type == "Diploma" or doc_type == "Diploma/Transcript":
            data.update(self._extract_diploma_data(text))
        elif doc_type == "Transcript":
            data.update(self._extract_transcript_data(text))
        elif doc_type == "Professional License/Certification":
            data.update(self._extract_certification_data(text))

        return data

    # ==========================================================
    # EDUCATION EXTRACTION (v2.5)
    # ==========================================================

    def _extract_diploma_data(self, text: str) -> Dict:
        """Extract structured data from a diploma / degree certificate."""
        data: Dict[str, Any] = {}
        text_norm = text.strip()

        # Institution name - try several common patterns (case-insensitive:
        # "University", "UNIVERSITY", "university" are all valid).
        inst_patterns = [
            r'((?:the\s+)?university\s+of\s+[A-Za-z][A-Za-z\s\'-]{2,50})',
            r'([A-Za-z][A-Za-z\s\'-]{2,50}\s+state\s+university)',
            r'([A-Za-z][A-Za-z\s\'-]{2,50}\s+university)',
            r'([A-Za-z][A-Za-z\s\'-]{2,50}\s+institute\s+of\s+technology)',
            r'([A-Za-z][A-Za-z\s\'-]{2,50}\s+college)',
            r'([A-Za-z][A-Za-z\s\'-]{2,50}\s+academy)',
        ]
        for pat in inst_patterns:
            m = re.search(pat, text_norm, re.I)
            if m:
                candidate = m.group(1).strip()
                # Reject obvious noise (single words, all-caps OCR runs, etc.)
                if 4 <= len(candidate) <= 90 and ' ' in candidate:
                    data['institution'] = candidate
                    break

        # GPA on the diploma face (rare but common with honors)
        gpa_match = re.search(
            r'(?:cumulative\s+)?g\.?p\.?a\.?[\s:]+(\d\.\d{1,3})',
            text_norm,
            re.I,
        )
        if gpa_match:
            try:
                val = float(gpa_match.group(1))
                if 0 <= val <= 5:
                    data['cumulative_gpa'] = val
            except ValueError:
                pass

        # Degree phrase - full text (Bachelor of..., Master of..., Doctor of...)
        degree_patterns = [
            r'(bachelor\s+of\s+[A-Za-z\s]{2,40}?)(?=\s+(?:in|is|has|degree|and|with|,|\.|\n|$))',
            r'(master\s+of\s+[A-Za-z\s]{2,40}?)(?=\s+(?:in|is|has|degree|and|with|,|\.|\n|$))',
            r'(doctor\s+of\s+[A-Za-z\s]{2,40}?)(?=\s+(?:in|is|has|degree|and|with|,|\.|\n|$))',
            r'(associate\s+of\s+[A-Za-z\s]{2,40}?)(?=\s+(?:in|is|has|degree|and|with|,|\.|\n|$))',
            r'(juris\s+doctor)',
        ]
        for pat in degree_patterns:
            m = re.search(pat, text_norm, re.I)
            if m:
                data['degree_type'] = m.group(1).strip()
                break

        # Field of study "in <field>"
        if data.get('degree_type'):
            field_match = re.search(
                r'in\s+([A-Z][A-Za-z\s]{3,40}?)(?:\s+(?:with|and|,|\.|\n|$))',
                text_norm,
            )
            if field_match:
                data['field_of_study'] = field_match.group(1).strip()

        # Latin honors
        low = text_norm.lower()
        for honor in self.LATIN_HONORS_THRESHOLDS.keys():
            if honor in low:
                data['honors'] = honor
                break

        # Conferred date / year
        year_match = re.search(r'\b(19\d{2}|20\d{2})\b', text_norm)
        if year_match:
            try:
                data['conferred_year'] = int(year_match.group(1))
            except:
                pass

        return data

    def _extract_transcript_data(self, text: str) -> Dict:
        """Extract structured data from an academic transcript."""
        data: Dict[str, Any] = {}

        # Institution (case-insensitive)
        for pat in [
            r'((?:the\s+)?university\s+of\s+[A-Za-z][A-Za-z\s]{2,50})',
            r'([A-Za-z][A-Za-z\s]{2,50}\s+(?:university|college|institute))',
        ]:
            m = re.search(pat, text, re.I)
            if m:
                data['institution'] = m.group(1).strip()
                break

        # Cumulative GPA
        gpa_patterns = [
            r'(?:cumulative|cum\.?|overall|final)\s+g\.?p\.?a\.?[:\s]+(\d+\.\d{1,3})',
            r'g\.?p\.?a\.?[:\s]+(\d+\.\d{1,3})',
            r'grade\s+point\s+average[:\s]+(\d+\.\d{1,3})',
        ]
        for pat in gpa_patterns:
            m = re.search(pat, text, re.I)
            if m:
                try:
                    val = float(m.group(1))
                    if 0 <= val <= 5:
                        data['cumulative_gpa'] = val
                except:
                    pass
                break

        # Total credits earned
        for pat in [
            r'total\s+credits?(?:\s+earned)?[:\s]+(\d{1,3}\.?\d?)',
            r'credits?\s+earned[:\s]+(\d{1,3}\.?\d?)',
            r'total\s+(?:units|hours)\s+earned[:\s]+(\d{1,3}\.?\d?)',
        ]:
            m = re.search(pat, text, re.I)
            if m:
                try:
                    data['total_credits'] = float(m.group(1))
                except:
                    pass
                break

        # Degree awarded
        deg_match = re.search(
            r'degree\s+(?:awarded|conferred|earned)[:\s]+([A-Za-z\s\.,]+?)(?:\n|$)',
            text,
            re.I,
        )
        if deg_match:
            data['degree_awarded'] = deg_match.group(1).strip()[:80]

        # Extract course rows: <CODE ###> <NAME...> <CREDITS> <GRADE>
        # Tesseract OCR of transcripts is imperfect; this is best-effort.
        course_pattern = re.compile(
            r'([A-Z]{2,5}\s?\d{3,4}[A-Z]?)\s+'         # course code
            r'([A-Z][A-Za-z0-9\s&,\.\-\'/]{4,60}?)\s+'  # course name
            r'(\d{1,2}\.?\d?)\s+'                        # credits
            r'([A-F][+\-]?|P|NP|W|I|CR|NC)\b',           # grade
        )
        courses: List[Dict[str, Any]] = []
        for code, name, credits, grade in course_pattern.findall(text)[:150]:
            try:
                courses.append({
                    'code': code.strip(),
                    'name': name.strip(),
                    'credits': float(credits),
                    'grade': grade.strip().upper(),
                })
            except:
                continue
        if courses:
            data['courses'] = courses

        # Accreditor mentioned?
        low = text.lower()
        for acc_key in self.US_ACCREDITORS.keys():
            if acc_key in low:
                data['accreditor_mentioned'] = self.US_ACCREDITORS[acc_key]
                break

        return data

    def _extract_certification_data(self, text: str) -> Dict:
        """Extract structured data from a professional license or certification."""
        data: Dict[str, Any] = {}

        # License / certification number - require at least one digit so we
        # don't mistakenly grab "ified" out of "certifies", "cert" out of
        # "certificate", etc.
        for pat in [
            r'(?:license|certification|certificate|cert)\s*(?:no\.?|number|#|id)[:\s]*([A-Z0-9][A-Z0-9\-]{3,20})',
            r'(?:registration|reg\.?)\s*(?:no\.?|number)[:\s]*([A-Z0-9][A-Z0-9\-]{3,20})',
            r'(?:credential|badge)\s*(?:id|number)[:\s]*([A-Z0-9][A-Z0-9\-]{3,25})',
        ]:
            m = re.search(pat, text, re.I)
            if m:
                candidate = m.group(1).strip()
                # Must contain at least one digit to look like a real ID
                if any(c.isdigit() for c in candidate):
                    data['license_number'] = candidate
                    break

        # Issue date
        issue_match = re.search(
            r'(?:issued?|effective|awarded)(?:\s+(?:on|date))?[:\s]+([A-Za-z0-9,\s/-]{6,25})',
            text,
            re.I,
        )
        if issue_match:
            data['issue_date'] = issue_match.group(1).strip()

        # Expiration date
        exp_match = re.search(
            r'(?:expir(?:es|ation)|valid\s+(?:until|through))(?:\s+date)?[:\s]+([A-Za-z0-9,\s/-]{6,25})',
            text,
            re.I,
        )
        if exp_match:
            data['expiration_date'] = exp_match.group(1).strip()

        # Recognized issuer?
        low = text.lower()
        for key, name in self.LEGITIMATE_CERTIFICATION_ISSUERS.items():
            if key in low:
                data['issuer_recognized'] = name
                break

        return data

    # ==========================================================
    # EDUCATION VALIDATORS (v2.5)
    # ==========================================================

    def _check_education_source(self, metadata: Dict) -> bool:
        """Positive signal: was this diploma/transcript produced by a known
        education records platform (Parchment, Clearinghouse, MyCreds, Banner)?"""
        creator = (metadata.get('creator', '') or '').lower()
        producer = (metadata.get('producer', '') or '').lower()
        software = (metadata.get('software', '') or '').lower()
        combined = f"{creator} {producer} {software}"

        for key, name in self.LEGITIMATE_EDUCATION_SOURCES.items():
            if key in combined:
                self._add_flag(
                    f'Legitimate Education Source: {name}',
                    f'Document originates from {name}, a recognized education records / secure credentialing platform. Strong positive legitimacy signal.',
                    'info',
                    -25,
                )
                return True
        return False

    def _validate_diploma(self, text: str, data: Dict) -> Dict:
        """Validate a diploma / degree certificate."""
        result = {'valid': True, 'checks': [], 'errors': []}
        text_lower = text.lower()

        # Check 1: Institution against documented diploma mills
        institution = (data.get('institution') or '').lower()
        if institution:
            for mill in self.KNOWN_DIPLOMA_MILLS:
                if mill in institution or (len(institution) > 5 and institution in mill):
                    self._add_flag(
                        'Known Diploma Mill',
                        f'Institution "{data.get("institution")}" matches a documented US diploma mill '
                        '(per GAO reports, Oregon ODA unaccredited list, and academic-integrity research). '
                        'Degrees from this institution are not recognized for employment verification purposes.',
                        'critical',
                        50,
                    )
                    result['errors'].append({
                        'check': 'Diploma Mill',
                        'error': f'{data.get("institution")} is a documented diploma mill',
                    })
                    return result

        # Check 2: Suspicious credential phrases anywhere
        for phrase, score in self.SUSPICIOUS_EDUCATION_PHRASES:
            if phrase in text_lower:
                self._add_flag(
                    'Suspicious Credential Language',
                    f'Document contains phrase "{phrase}", which is strongly associated with diploma mills and fabricated credentials. Legitimate degrees are earned through completed coursework.',
                    'critical',
                    score,
                )
                result['errors'].append({'check': 'Language', 'error': phrase})
                break

        # Check 3: Recognized accreditor mentioned (positive signal)
        for acc_key, acc_name in self.US_ACCREDITORS.items():
            if acc_key in text_lower:
                self._add_flag(
                    f'Recognized Accreditor: {acc_name}',
                    f'Document references {acc_name}, a US Department of Education recognized accreditor. Positive institutional legitimacy signal.',
                    'info',
                    -15,
                )
                result['checks'].append(f'Accreditor: {acc_name}')
                break

        # Check 4: Latin honors GPA sanity (both fields present)
        honors = (data.get('honors') or '').lower()
        if honors:
            gpa = data.get('cumulative_gpa') or data.get('gpa')
            if gpa and honors in self.LATIN_HONORS_THRESHOLDS:
                required = self.LATIN_HONORS_THRESHOLDS[honors]
                if gpa < required - 0.05:  # small tolerance
                    self._add_flag(
                        'Honors GPA Below Threshold',
                        f'Document claims "{honors}" but GPA ({gpa:.2f}) is below the typical minimum ({required:.2f}). '
                        'Institutions vary, but a gap this large warrants verification with the registrar.',
                        'warning',
                        20,
                    )
            result['checks'].append(f'Honors: {honors}')

        # Check 5: Conferred-year sanity
        conferred_year = data.get('conferred_year')
        current_year = datetime.now().year
        if conferred_year:
            if conferred_year > current_year:
                self._add_flag(
                    'Future-Dated Degree',
                    f'Diploma shows conferral year {conferred_year}, which is in the future. Fabricated.',
                    'critical',
                    45,
                )
            elif conferred_year < 1900:
                self._add_flag(
                    'Implausible Degree Year',
                    f'Diploma shows conferral year {conferred_year}, which is implausibly old.',
                    'warning',
                    20,
                )
            else:
                result['checks'].append(f'Conferred: {conferred_year}')

        # Check 6: Degree-type nomenclature
        degree_type = (data.get('degree_type') or '').lower()
        if degree_type:
            recognized_keywords = [
                'bachelor', 'master', 'doctor', 'associate', 'juris',
                'philosophy', 'science', 'arts', 'engineering', 'nursing',
                'business administration', 'fine arts', 'social work',
                'education', 'divinity', 'medicine', 'laws', 'letters',
            ]
            if not any(k in degree_type for k in recognized_keywords):
                self._add_flag(
                    'Unusual Degree Name',
                    f'Degree "{data.get("degree_type")}" does not match standard US degree conventions. Verify authenticity with the institution.',
                    'warning',
                    15,
                )

        # Check 7: No institution identified at all in a diploma
        if not institution and not any(kw in text_lower for kw in ['university', 'college', 'institute', 'academy', 'school']):
            self._add_flag(
                'No Institution Identified',
                'Could not identify an educational institution. Legitimate diplomas prominently display the conferring institution.',
                'warning',
                15,
            )

        # Check 8: Common diploma-mill typos ("univercity", "colledge", "cume laude")
        typos = [
            ('univercity', 'university'),
            ('universtiy', 'university'),
            ('colledge', 'college'),
            ('accademy', 'academy'),
            ('cume laude', 'cum laude'),
            ('magma cum laude', 'magna cum laude'),
            ('summma', 'summa'),
            ('curriculam', 'curriculum'),
            ('diplomma', 'diploma'),
        ]
        for wrong, right in typos:
            if wrong in text_lower:
                self._add_flag(
                    'Misspelling on Credential',
                    f'Document contains "{wrong}" (correct spelling: "{right}"). Legitimate institutions do not misspell degree/institution nomenclature. Strong indicator of diploma-mill origin or fabrication.',
                    'critical',
                    40,
                )
                break

        return result

    def _validate_transcript(self, text: str, data: Dict) -> Dict:
        """Validate an academic transcript."""
        result = {'valid': True, 'checks': [], 'errors': []}
        text_lower = text.lower()

        # Check 1: Institution vs mills
        institution = (data.get('institution') or '').lower()
        if institution:
            for mill in self.KNOWN_DIPLOMA_MILLS:
                if mill in institution or (len(institution) > 5 and institution in mill):
                    self._add_flag(
                        'Known Diploma Mill (Transcript)',
                        f'Transcript institution "{data.get("institution")}" matches a documented diploma mill.',
                        'critical',
                        50,
                    )
                    return result

        # Check 2: Suspicious credential phrases
        for phrase, score in self.SUSPICIOUS_EDUCATION_PHRASES:
            if phrase in text_lower:
                self._add_flag(
                    'Suspicious Credential Language',
                    f'Transcript contains phrase "{phrase}", associated with diploma mills.',
                    'critical',
                    score,
                )
                break

        # Check 3: Accreditor mentioned
        if data.get('accreditor_mentioned'):
            self._add_flag(
                f'Recognized Accreditor: {data["accreditor_mentioned"]}',
                f'Transcript references {data["accreditor_mentioned"]}, a US Department of Education recognized accreditor.',
                'info',
                -15,
            )
            result['checks'].append(f'Accreditor: {data["accreditor_mentioned"]}')

        # Check 4: GPA calculation vs stated cumulative GPA
        courses = data.get('courses', [])
        claimed_gpa = data.get('cumulative_gpa')
        if courses and claimed_gpa is not None:
            total_qp = 0.0
            total_cr = 0.0
            for c in courses:
                gp = self.GRADE_POINT_MAP.get(c.get('grade', '').upper())
                cr = c.get('credits', 0) or 0
                if gp is not None and cr:
                    total_qp += gp * cr
                    total_cr += cr
            if total_cr >= 3:  # need a meaningful sample
                calc_gpa = total_qp / total_cr
                delta = abs(calc_gpa - claimed_gpa)
                if delta > 0.15:
                    self._add_flag(
                        'Transcript GPA Mismatch',
                        f'Stated cumulative GPA ({claimed_gpa:.2f}) does not match GPA calculated from listed courses ({calc_gpa:.2f}, {int(total_cr)} credits, {delta:.2f} apart). '
                        'This discrepancy suggests either fabricated grades, altered GPA, or a transcript covering only a subset of coursework.',
                        'critical' if delta > 0.30 else 'warning',
                        35 if delta > 0.30 else 20,
                    )
                else:
                    result['checks'].append(f'GPA reconciles: stated {claimed_gpa:.2f} vs. calculated {calc_gpa:.2f}')

        # Check 5: Total credits vs sum of course credits
        total_credits = data.get('total_credits')
        if courses and total_credits:
            summed = sum(c.get('credits', 0) or 0 for c in courses)
            gap = abs(summed - total_credits)
            if gap > max(3, total_credits * 0.10):
                self._add_flag(
                    'Credit Total Mismatch',
                    f'Stated total credits ({total_credits}) does not match sum of listed course credits ({summed:.1f}). Off by {gap:.1f}.',
                    'warning',
                    20,
                )

        # Check 6: Impossibly-large individual course credits
        for c in courses:
            credits = c.get('credits', 0) or 0
            if credits > 8:
                self._add_flag(
                    'Unusual Credit Hours',
                    f'Course "{c.get("code")} {c.get("name")}" shows {credits} credit hours. US courses typically range 1-5; anything above 6 is very unusual.',
                    'info',
                    8,
                )
                break

        # Check 7: Statistically improbable all-A transcript
        if courses and len(courses) >= 8:
            all_top = sum(1 for c in courses if c.get('grade', '').upper() in ('A', 'A+'))
            if all_top == len(courses):
                self._add_flag(
                    'All-Perfect Grades',
                    f'All {len(courses)} listed courses show grade A/A+. Possible for exceptional students, but this pattern is very common on fabricated transcripts. Verify with registrar.',
                    'info',
                    10,
                )

        # Check 8: GPA out of 4.0 scale range
        if claimed_gpa is not None and (claimed_gpa < 0 or claimed_gpa > 4.5):
            self._add_flag(
                'GPA Out of Range',
                f'Stated GPA ({claimed_gpa}) is outside the typical US 4.0 scale (0.0-4.3). Verify grading scale before comparing.',
                'warning',
                15,
            )

        # Check 9: Diploma-mill spellings
        typos = [('univercity', 'university'), ('colledge', 'college'),
                 ('curriculam', 'curriculum'), ('transcrpit', 'transcript')]
        for wrong, right in typos:
            if wrong in text_lower:
                self._add_flag(
                    'Misspelling on Transcript',
                    f'Transcript contains "{wrong}" (correct: "{right}"). Legitimate registrars do not misspell fundamental terms.',
                    'critical',
                    35,
                )
                break

        result['checks'].append(f'{len(courses)} courses parsed from transcript')
        return result

    def _validate_certification(self, text: str, data: Dict) -> Dict:
        """Validate a professional license or certification."""
        result = {'valid': True, 'checks': [], 'errors': []}
        text_lower = text.lower()

        # Check 1: Recognized issuer
        if data.get('issuer_recognized'):
            self._add_flag(
                f'Recognized Issuer: {data["issuer_recognized"]}',
                f'Document references {data["issuer_recognized"]}, a recognized professional certification/licensing body. Positive legitimacy signal.',
                'info',
                -20,
            )
            result['checks'].append(f'Issuer: {data["issuer_recognized"]}')
        else:
            self._add_flag(
                'Unrecognized Certification Issuer',
                'Certificate does not reference a recognized professional issuing body. Verify the issuer exists and actually issues this credential (many fake certifications reference vague or invented "institutes" or "boards").',
                'warning',
                15,
            )

        # Check 2: License-number format sanity
        lic = data.get('license_number', '')
        if lic:
            result['checks'].append(f'License #: {lic}')
            if len(lic) <= 3:
                self._add_flag(
                    'Very Short License Number',
                    f'License number "{lic}" is unusually short. Real professional licenses use longer identifiers.',
                    'info',
                    10,
                )
            # Look for placeholder patterns
            if lic.upper() in ('12345', '00000', 'ABCDE', 'XXXXX') or re.match(r'^([A-Z0-9])\1{3,}$', lic):
                self._add_flag(
                    'Placeholder-Looking License Number',
                    f'License number "{lic}" looks like a placeholder rather than a real credential ID.',
                    'critical',
                    35,
                )

        # Check 3: Expiration-date sanity
        exp = data.get('expiration_date', '') or ''
        if exp:
            years = re.findall(r'\b(19\d{2}|20\d{2})\b', exp)
            if years:
                exp_year = int(years[0])
                current_year = datetime.now().year
                if exp_year < current_year - 5:
                    self._add_flag(
                        'Certification Long Expired',
                        f'Certificate expiration ({exp_year}) is more than 5 years past. Verify candidate holds current credential if required for the role.',
                        'warning',
                        15,
                    )
                elif exp_year > current_year + 20:
                    self._add_flag(
                        'Implausibly Distant Expiration',
                        f'Certificate expiration ({exp_year}) is unusually far in the future. Most professional credentials require renewal every 1-5 years.',
                        'info',
                        10,
                    )

        # Check 4: Suspicious credential phrases
        for phrase, score in self.SUSPICIOUS_EDUCATION_PHRASES:
            if phrase in text_lower:
                self._add_flag(
                    'Suspicious Credential Language',
                    f'Document contains phrase "{phrase}", associated with fabricated credentials.',
                    'critical',
                    score,
                )
                break

        # Check 5: Common cert-mill tells
        cert_typos = [
            ('certfied', 'certified'),
            ('cerified', 'certified'),
            ('proffesional', 'professional'),
            ('licence', 'license'),  # British spelling — flag as info only
        ]
        for wrong, right in cert_typos:
            if wrong in text_lower and wrong != 'licence':
                self._add_flag(
                    'Misspelling on Certificate',
                    f'Certificate contains "{wrong}" (correct: "{right}"). Legitimate issuers do not misspell core credential terms.',
                    'warning',
                    20,
                )
                break

        return result

    def _validate_pay_stub_math(self, text: str, data: Dict) -> Dict:
        """Comprehensive pay stub math validation."""
        result = {'valid': True, 'checks': [], 'errors': []}
        
        gross = data.get('gross_pay')
        net = data.get('net_pay')
        federal_tax = data.get('federal_tax')
        state_tax = data.get('state_tax')
        hourly_rate = data.get('hourly_rate')
        hours = data.get('hours_worked')
        
        # Check 1: Net cannot exceed gross
        if gross and net:
            if net > gross:
                # 2026-09-08 (Myssy Clayson, file 2727974): a tiny "gross"
                # next to a plausible net is an extraction artifact (hours
                # column or partial figure grabbed as gross), not fraud.
                # Real net>gross fabrications show a plausible-sized gross.
                if gross < 500:
                    result['errors'].append({
                        'check': 'Net vs Gross',
                        'error': f'Gross (${gross:,.2f}) implausibly small vs net (${net:,.2f}) — extraction unreliable; math checks skipped',
                        'severity': 'info'
                    })
                    self._add_flag(
                        'Extraction Uncertain - Gross Pay Field',
                        f'The extracted gross pay (${gross:,.2f}) is implausibly small next to net pay (${net:,.2f}). '
                        f'This pattern indicates the document\'s column layout confused the field extractor '
                        f'(e.g. an hours figure read as dollars), so wage math checks were skipped. '
                        f'Verify the figures manually; this is not itself a fraud indicator.',
                        'info',
                        0
                    )
                    return result
                result['valid'] = False
                result['errors'].append({
                    'check': 'Net vs Gross',
                    'error': f'Net pay (${net:,.2f}) exceeds gross pay (${gross:,.2f})',
                    'severity': 'critical'
                })
                self._add_flag(
                    'Math Error: Net > Gross',
                    f'Net pay (${net:,.2f}) cannot exceed gross pay (${gross:,.2f}). This is impossible and indicates fraud.',
                    'critical',
                    45
                )
            else:
                deductions = gross - net
                deduction_pct = (deductions / gross) * 100
                result['checks'].append(f'Deduction rate: {deduction_pct:.1f}%')
                
                # Check reasonable deduction range
                if deduction_pct < 10 and gross > 1000:
                    self._add_flag(
                        'Suspiciously Low Deductions',
                        f'Only {deduction_pct:.1f}% deducted from gross pay. Federal + state taxes alone typically exceed 15%.',
                        'warning',
                        20
                    )
                elif deduction_pct > 60:
                    self._add_flag(
                        'Unusually High Deductions',
                        f'{deduction_pct:.1f}% deducted. This exceeds typical maximum combined tax rates.',
                        'warning',
                        15
                    )
        
        # Check 2: Hours × Rate = Gross (approximately)
        if hourly_rate and hours and gross:
            expected_gross = hourly_rate * hours
            if abs(expected_gross - gross) > gross * 0.1:  # More than 10% off
                result['errors'].append({
                    'check': 'Hours × Rate',
                    'error': f'Hours ({hours}) × Rate (${hourly_rate}) = ${expected_gross:,.2f}, but gross is ${gross:,.2f}',
                    'severity': 'warning'
                })
                self._add_flag(
                    'Hours/Rate Mismatch',
                    f'Calculated gross (${expected_gross:,.2f}) doesn\'t match stated gross (${gross:,.2f}).',
                    'warning',
                    15
                )
        
        # Check 3: Tax withholding reasonableness
        if gross and federal_tax:
            annual_gross = gross * 26  # Assume bi-weekly
            fed_rate = federal_tax / gross
            
            # Find expected bracket
            expected_min, expected_max = 0.05, 0.40
            for bracket_max, min_rate, max_rate in self.TAX_BRACKETS:
                if annual_gross <= bracket_max:
                    expected_min, expected_max = min_rate - 0.05, max_rate + 0.05
                    break
            
            if fed_rate < expected_min or fed_rate > expected_max:
                self._add_flag(
                    'Federal Tax Rate Anomaly',
                    f'Federal withholding rate ({fed_rate*100:.1f}%) is outside expected range ({expected_min*100:.0f}%-{expected_max*100:.0f}%) for this income level.',
                    'warning',
                    15
                )
        
        return result
    
    def _validate_w2_math(self, text: str, data: Dict) -> Dict:
        """Comprehensive W-2 validation."""
        result = {'valid': True, 'checks': [], 'errors': []}
        
        wages = data.get('wages')
        federal = data.get('federal_withheld')
        ss_wages = data.get('social_security_wages')
        ss_tax = data.get('social_security_tax')
        medicare_wages = data.get('medicare_wages')
        medicare_tax = data.get('medicare_tax')
        
        # Check 1: Federal withholding rate
        if wages and federal:
            fed_rate = federal / wages
            if fed_rate > 1.0:
                # 2026-09-08 (Myssy Clayson, file 2747281): withholding GREATER
                # THAN wages is an extraction artifact, not fraud math. OCR'd
                # column layouts (labels row, then values row) associate the
                # wrong value with the wages label -- e.g. Box 1's $7,376.75
                # landing in federal_withheld while wages captured a stray "2"
                # from fine print. No fabricator types withholding larger than
                # wages; a misparse does. Skip wage-based math; note it.
                result['errors'].append({
                    'check': 'Federal Rate',
                    'error': f'Withholding (${federal:,.2f}) exceeds wages (${wages:,.2f}) — extraction unreliable; wage math checks skipped',
                    'severity': 'info'
                })
                self._add_flag(
                    'Extraction Uncertain - Wage Fields',
                    f'The extracted figures (wages ${wages:,.2f}, federal withholding ${federal:,.2f}) are '
                    f'internally inconsistent in a way that indicates the document\'s column layout confused '
                    f'the field extractor, not that the document is fraudulent. Wage-based math checks were '
                    f'skipped. Verify the figures manually against the document image.',
                    'info',
                    0
                )
                return result
            if fed_rate > 0.50:
                result['valid'] = False
                result['errors'].append({
                    'check': 'Federal Rate',
                    'error': f'Federal withholding ({fed_rate*100:.1f}%) exceeds maximum possible rate'
                })
                self._add_flag(
                    'Impossible Federal Tax Rate',
                    f'Federal withholding is {fed_rate*100:.1f}% of wages. Maximum federal rate is 37%.',
                    'critical',
                    40
                )
            else:
                result['checks'].append(f'Federal rate: {fed_rate*100:.1f}%')
        
        # Check 2: Social Security tax calculation (6.2% of wages up to cap)
        SS_RATE = 0.062
        SS_CAP_2024 = 168600
        
        if ss_wages and ss_tax:
            expected_ss = min(ss_wages, SS_CAP_2024) * SS_RATE
            if abs(ss_tax - expected_ss) > 100:  # Allow $100 tolerance
                result['errors'].append({
                    'check': 'SS Tax',
                    'error': f'SS tax should be ~${expected_ss:,.2f} but is ${ss_tax:,.2f}'
                })
                self._add_flag(
                    'Social Security Tax Mismatch',
                    f'SS tax (${ss_tax:,.2f}) doesn\'t match expected (${expected_ss:,.2f} = 6.2% of wages).',
                    'warning',
                    20
                )
            else:
                result['checks'].append(f'SS tax verified: ${ss_tax:,.2f}')
        
        # Check 3: Medicare tax calculation (1.45% of all wages)
        MEDICARE_RATE = 0.0145
        
        if medicare_wages and medicare_tax:
            expected_med = medicare_wages * MEDICARE_RATE
            if abs(medicare_tax - expected_med) > 50:
                result['errors'].append({
                    'check': 'Medicare Tax', 
                    'error': f'Medicare tax should be ~${expected_med:,.2f} but is ${medicare_tax:,.2f}'
                })
                self._add_flag(
                    'Medicare Tax Mismatch',
                    f'Medicare tax (${medicare_tax:,.2f}) doesn\'t match expected (${expected_med:,.2f} = 1.45% of wages).',
                    'warning',
                    20
                )
            else:
                result['checks'].append(f'Medicare tax verified: ${medicare_tax:,.2f}')
        
        # Check 4: Wages consistency
        if wages and ss_wages and medicare_wages:
            if wages != ss_wages or wages != medicare_wages:
                # This can be legitimate (wages above SS cap), but flag it
                if wages > SS_CAP_2024 and ss_wages == SS_CAP_2024:
                    result['checks'].append('Wages above SS cap - expected difference')
                elif abs(wages - ss_wages) > 1000 or abs(wages - medicare_wages) > 1000:
                    self._add_flag(
                        'Wage Amounts Inconsistent',
                        f'Box 1 (${wages:,.2f}), Box 3 (${ss_wages:,.2f}), Box 5 (${medicare_wages:,.2f}) show significant differences.',
                        'warning',
                        10
                    )
        
        return result
    
    def _validate_1099(self, text: str, data: Dict) -> Dict:
        """Validate 1099 forms for fraud indicators."""
        result = {'valid': True, 'checks': [], 'errors': []}
        
        text_lower = text.lower()
        
        # Extract 1099 specific data
        nec_match = re.search(r'(?:box\s*1|nonemployee\s*compensation)[:\s]*\$?([\d,]+\.?\d*)', text, re.I)
        if nec_match:
            try:
                compensation = float(nec_match.group(1).replace(',', ''))
                data['nonemployee_compensation'] = compensation
                result['checks'].append(f'Compensation: ${compensation:,.2f}')
            except:
                pass
        
        # Check for bulk filing platform indicators
        bulk_filing_indicators = ['tax1099.com', 'track1099', 'efile4biz', '1099-etc']
        for indicator in bulk_filing_indicators:
            if indicator in text_lower:
                self._add_flag(
                    'Bulk E-Filing Platform',
                    f'Document appears to have been filed through {indicator}. While legitimate, these platforms have minimal payer identity verification.',
                    'info',
                    5
                )
                break
        
        # Check for random alphanumeric account numbers (common in fraud)
        account_match = re.search(r'account\s*(?:number|#|no\.?)?[:\s]*([A-Z0-9]{8,14})', text, re.I)
        if account_match:
            account_num = account_match.group(1)
            # Check if it looks randomly generated (mix of letters and numbers, no pattern)
            has_letters = any(c.isalpha() for c in account_num)
            has_numbers = any(c.isdigit() for c in account_num)
            if has_letters and has_numbers and len(account_num) >= 10:
                self._add_flag(
                    'Random Account Number Pattern',
                    f'Account number "{account_num}" appears randomly generated. This pattern is common with bulk e-filing platforms used in fraud schemes.',
                    'info',
                    5
                )
        
        # Check for multiple payers from same address (requires session tracking)
        # This would need to be implemented at a higher level for batch analysis
        
        return result
    
    def _analyze_visual_forensics(self, image: Image.Image) -> Dict:
        """Perform visual forensic analysis on the document image."""
        results = {
            'checks_performed': [],
            'anomalies': []
        }
        
        if image is None:
            return results
        
        try:
            # Convert to RGB if needed
            if image.mode != 'RGB':
                image = image.convert('RGB')
            
            img_array = np.array(image)

            # 2026-08-10 (Myssy false-positive fix): Detect physical marker /
            # ink redactions BEFORE the darkness-distribution checks. Marker
            # ink sits at luma ~0-30, printed text at luma ~40-100 - that's
            # the exact bimodal signature the tool watches for as a fraud
            # indicator. When the darkness split is caused by legitimate
            # post-hoc marker redactions (not template overlay), those
            # checks fire as false positives. Setting redactions_detected
            # here gates the darkness checks below.
            if not self.redactions_detected and self._detect_visual_redactions(image):
                self.redactions_detected = True
                self._add_flag(
                    'Physical Redactions Detected',
                    'Document contains heavy black marker or ink redactions covering '
                    'sensitive information. This is legitimate when candidates redact '
                    'SSN, wages, or other PII on paper before scanning/photographing.',
                    'info',
                    -5
                )
                results['physical_redactions_detected'] = True
            
            # Check 1: Aspect ratio
            width, height = image.size
            aspect = width / height
            results['aspect_ratio'] = round(aspect, 3)
            results['checks_performed'].append('Aspect ratio check')
            
            if aspect < 0.6 or aspect > 0.9:
                if not (0.7 < aspect < 0.8):  # Not close to letter/A4
                    self._add_flag(
                        'Unusual Document Dimensions',
                        f'Aspect ratio ({aspect:.2f}) differs from standard letter (0.77) or A4 (0.71) paper.',
                        'info',
                        5
                    )
            
            # Check 2: Resolution/DPI estimation
            results['resolution'] = f"{width}x{height}"
            if width < 800 or height < 1000:
                self._add_flag(
                    'Low Resolution',
                    f'Document resolution ({width}x{height}) is below typical scan quality. May indicate screenshot or low-quality source.',
                    'warning',
                    10
                )

            # Check 2b (NEW 2026-08-13, Myssy Clayson): Cropped image detection.
            # Aspect ratios well outside any real document format (0.4–2.0)
            # indicate a heavy crop that likely hides part of the form.
            # A cropped 1099-NEC with aspect 2.71 previously scored LOW
            # because "Unusual Document Dimensions" was only info +5; that
            # severity did not reflect the risk of an intentionally-truncated
            # tax document.
            if aspect > 2.0 or aspect < 0.4:
                self._add_flag(
                    'Cropped or Truncated Image',
                    f'Aspect ratio ({aspect:.2f}) is far outside any '
                    f'standard document format (letter 0.77, A4 0.71, '
                    f'landscape ~1.3). Image appears heavily cropped, '
                    f'likely hiding portions of the form below the '
                    f'visible fields.',
                    'warning',
                    20
                )

            # Check 2c (NEW 2026-08-13, Myssy Clayson): Text color channel
            # analysis. Legit tax documents print in black. Blue/red/green
            # machine text is a template-overlay tell — someone typed fields
            # into a form template rather than exporting from real payer
            # software.
            self._check_text_color_channel(img_array, results)

            # Check 3: Color analysis - pay stubs are usually mostly white/light
            results['checks_performed'].append('Color distribution analysis')
            
            # Calculate mean brightness
            gray = image.convert('L')
            stat = ImageStat.Stat(gray)
            mean_brightness = stat.mean[0]
            results['mean_brightness'] = round(mean_brightness, 1)
            
            if mean_brightness < 180:  # Document should be mostly white
                self._add_flag(
                    'Unusual Color Profile',
                    f'Document is darker than typical (brightness: {mean_brightness:.0f}/255). Legitimate pay stubs are usually on white paper.',
                    'info',
                    5
                )
            
            # Check 4: Edge detection for potential copy-paste artifacts
            results['checks_performed'].append('Edge artifact analysis')
            edges = image.filter(ImageFilter.FIND_EDGES)
            edge_stat = ImageStat.Stat(edges.convert('L'))
            edge_intensity = edge_stat.mean[0]
            results['edge_intensity'] = round(edge_intensity, 2)
            
            # Very high edge intensity might indicate manipulation
            if edge_intensity > 30:
                results['anomalies'].append('High edge intensity detected')
            
            # Check 5: Noise analysis (requires scipy)
            try:
                results['checks_performed'].append('Noise pattern analysis')
                
                # Look for uniform noise (natural) vs irregular noise (edited)
                small = image.resize((100, 140))
                small_array = np.array(small.convert('L'), dtype=float)
                
                # Calculate local variance
                from scipy import ndimage
                local_var = ndimage.generic_filter(small_array, np.var, size=5)
                var_of_var = np.var(local_var)
                results['noise_uniformity'] = round(var_of_var, 2)
            except ImportError:
                # scipy not available, skip noise analysis
                pass
            
            # Check 6: Grayscale variance detection (NEW - catches "printed over template" fraud)
            # When documents are printed multiple times or text is overlaid on templates,
            # the text appears in different shades of black/gray
            results['checks_performed'].append('Grayscale variance analysis')
            
            gray_array = np.array(gray, dtype=float)
            
            # Find dark pixels (text regions) - threshold at 180 to catch text
            dark_mask = gray_array < 180
            if np.sum(dark_mask) > 100:  # Need minimum text pixels
                dark_pixels = gray_array[dark_mask]
                
                # Calculate statistics on text darkness
                text_mean = np.mean(dark_pixels)
                text_std = np.std(dark_pixels)
                text_min = np.min(dark_pixels)
                text_max = np.max(dark_pixels)
                darkness_range = text_max - text_min
                
                results['text_darkness'] = {
                    'mean': round(text_mean, 1),
                    'std': round(text_std, 1),
                    'range': round(darkness_range, 1),
                    'min': round(text_min, 1),
                    'max': round(text_max, 1)
                }
                
                # High standard deviation in text darkness indicates multiple print passes
                # Legitimate single-pass prints have consistent ink density
                # Calibrated against Myssy's samples: legit=50.1, fraud=51-59
                #
                # 2026-08-07 refinement: pre-printed IRS W-2 forms overprinted
                # with payroll data (Intuit, ADP, Paychex…) legitimately show two
                # distinct darkness levels — the dark form template plus the
                # medium payroll data.  When the producer is a known payroll
                # system, downgrade darkness flags to "info" or suppress entirely.
                legit_producer = self._has_legitimate_producer()
                # 2026-08-10 (Myssy false-positive fix): marker redactions on
                # a photo/scan of a paper document produce the same darkness
                # bimodality as "template overlay" fraud. When we've already
                # detected physical redactions, treat these darkness signals
                # the same way we treat pre-printed IRS forms - benign.
                # 2026-11-09 (Myssy Clayson, detector-issues batch): a plain
                # phone photo of a single-copy W-2 produces the same bimodal
                # darkness signature from lighting/shadow/compression alone,
                # with no overlay involved. EXIF camera metadata (set in
                # analyze()) identifies this case.
                suppress_darkness = legit_producer or self.redactions_detected or self._is_photographed_doc
                suppression_reason = (
                    'a pre-printed IRS form overprinted with payroll data'
                    if legit_producer else
                    'heavy marker/ink redactions on the document'
                    if self.redactions_detected else
                    'normal lighting/shadow variance in a photographed document'
                )
                if text_std > 55:
                    if suppress_darkness:
                        # Expected for pre-printed IRS forms + payroll overprint,
                        # or for paper documents with post-hoc marker redactions.
                        self._add_flag(
                            'Expected Text Darkness Variance',
                            f'Text darkness variance (std dev: {text_std:.1f}) is consistent with '
                            f'{suppression_reason}. Not treating as a fraud signal.',
                            'info',
                            0
                        )
                    else:
                        self._add_flag(
                            'Inconsistent Text Darkness',
                            f'Text appears in multiple shades of black (std dev: {text_std:.1f}). '
                            f'This pattern often indicates printing over an existing template or multiple print passes.',
                            'warning',
                            20
                        )
                        results['anomalies'].append('Multiple ink densities detected')
                elif text_std > 50:
                    if suppress_darkness:
                        pass  # not worth noting at this level when we already know why
                    else:
                        # Borderline - note but don't heavily penalize
                        self._add_flag(
                            'Slightly Elevated Text Variance',
                            f'Text darkness shows moderate variation (std dev: {text_std:.1f}). '
                            f'Worth reviewing but may be normal scanning artifacts.',
                            'info',
                            5
                        )
                
                # Also check for bimodal distribution (two distinct darkness levels)
                # This is a stronger indicator of template overlay
                # Only flag if std is already elevated AND we have true bimodal pattern
                if darkness_range > 100 and text_std > 52:
                    # Look for clustering - if there are two distinct groups of dark values
                    dark_text = dark_pixels[dark_pixels < 60]  # Very dark (original template text)
                    medium_text = dark_pixels[(dark_pixels >= 60) & (dark_pixels < 120)]  # Medium gray (added text)
                    
                    # Need substantial amounts of BOTH to indicate overlay
                    if len(dark_text) > 100 and len(medium_text) > 100:
                        dark_ratio = len(medium_text) / len(dark_text)
                        if 0.3 < dark_ratio < 4:  # Both groups are substantial
                            if suppress_darkness:
                                # Legit producers overprint onto pre-printed forms, and
                                # marker redactions produce the same bimodal signature.
                                # Not evidence of tampering.
                                pass
                            else:
                                self._add_flag(
                                    'Bimodal Text Darkness Pattern',
                                    f'Document contains two distinct levels of text darkness '
                                    f'(dark: {len(dark_text)} px, medium: {len(medium_text)} px). '
                                    f'This is a strong indicator of text being overlaid on an existing form.',
                                    'critical',
                                    30
                                )
                                results['anomalies'].append('Bimodal darkness distribution (template overlay likely)')

            # Check 7 (NEW 2026-08-18, Myssy Clayson): font-size inconsistency
            # among the typed values. Runs last so it can corroborate against
            # the darkness/color overlay flags fired above.
            self._check_font_size_consistency(img_array, results)
        except Exception as e:
            results['error'] = str(e)
        
        return results
    
    def _run_ai_vision_analysis(self, file_path: str, doc_type: str, text: str, 
                                 current_results: Dict) -> Dict:
        """Run comprehensive AI vision analysis using Claude."""
        if not self.use_ai:
            return {'available': False, 'reason': 'AI analysis not configured'}
        
        try:
            # Prepare image for API
            ext = Path(file_path).suffix.lower()
            
            if ext == '.pdf':
                # Use the converted image
                if self._current_image:
                    img_buffer = io.BytesIO()
                    self._current_image.save(img_buffer, format='PNG')
                    img_data = base64.standard_b64encode(img_buffer.getvalue()).decode('utf-8')
                    media_type = 'image/png'
                else:
                    return {'available': False, 'reason': 'Could not convert PDF to image'}
            else:
                with open(file_path, 'rb') as f:
                    img_data = base64.standard_b64encode(f.read()).decode('utf-8')
                media_type = f'image/{ext[1:]}'
                if ext == '.jpg':
                    media_type = 'image/jpeg'
            
            # Build context from current findings
            context = f"""
Today's Date: {datetime.now().strftime('%Y-%m-%d')}
Document Type: {doc_type}
Creator Software: {current_results.get('metadata', {}).get('creator', 'Unknown')}
Creation Date: {current_results.get('metadata', {}).get('creation_date', 'Unknown')}
Current Risk Score: {self.risk_score}
Flags Found So Far: {len(self.flags)}
"""

            # v2.5: Education documents get a different prompt — the W-2/box-numbering
            # detection logic below is noise for a diploma or transcript.
            # 2026-09-09 (cost work): the instruction prompt is now fully static
            # per doc_type and sent as a prompt-cached block; the per-document
            # CONTEXT rides in a separate uncached block after the image.
            education_types = ("Diploma", "Transcript", "Professional License/Certification", "Diploma/Transcript")
            if doc_type in education_types:
                prompt = self._build_education_ai_prompt(doc_type)
            else:
                prompt = self._build_employment_ai_prompt(doc_type)

            # Model resilience (2026-08-18, Myssy Clayson investigation): the
            # previously-pinned "claude-sonnet-4-20250514" now returns 404
            # (retired), which had silently disabled ALL AI vision analysis -
            # the detector was running on CV/text checks only, so AI-only tells
            # (font sizes, box structure, date tampering) were never caught.
            # Use a current default, allow an ANTHROPIC_MODEL env override, and
            # fall back across known-good models so a single deprecation cannot
            # disable the AI layer again.
            _model_candidates = [
                os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-4-5"),
                "claude-sonnet-4-5",
                "claude-sonnet-4-5-20250929",
            ]
            _seen = set()
            _models = [m for m in _model_candidates if m and not (m in _seen or _seen.add(m))]
            response = None
            _last_err = None
            for _m in _models:
                try:
                    response = self.ai_client.messages.create(
                        model=_m,
                        # 2500 -> the structured JSON (font/date/visual/template/
                        # manipulation/box-structure/findings) was overflowing the
                        # old 1500 cap and truncating, which made json.loads fail
                        # and silently dropped ALL AI flags on ~1/3 of runs.
                        max_tokens=2500,
                        messages=[
                            {
                                "role": "user",
                                "content": [
                                    # Static instruction prompt FIRST, marked for
                                    # prompt caching. Identical bytes across every
                                    # analysis of the same doc_type, so back-to-back
                                    # analyses (the verification team works in
                                    # batches) bill this ~4.8K-token block at ~10%
                                    # of normal input price on cache hits.
                                    {
                                        "type": "text",
                                        "text": prompt,
                                        "cache_control": {"type": "ephemeral"},
                                    },
                                    {
                                        "type": "image",
                                        "source": {
                                            "type": "base64",
                                            "media_type": media_type,
                                            "data": img_data,
                                        },
                                    },
                                    {
                                        "type": "text",
                                        "text": (
                                            "CONTEXT:\n" + context +
                                            "\nAnalyze the document image above per the "
                                            "instructions and respond with only the JSON object."
                                        ),
                                    },
                                ],
                            }
                        ],
                    )
                    self._ai_model_used = _m
                    break
                except Exception as _e:
                    _last_err = _e
                    # Only fall through on model-not-found; surface other errors.
                    if "not_found" in str(_e) or "404" in str(_e):
                        continue
                    raise
            if response is None:
                raise _last_err if _last_err else RuntimeError("AI model call failed")

            # Parse the response
            response_text = response.content[0].text

            # Try to extract JSON from response
            json_match = re.search(r'\{[\s\S]*\}', response_text)
            if json_match:
                try:
                    ai_result = json.loads(json_match.group())

                    # Common: overall assessment flag
                    assessment = ai_result.get('overall_assessment', '')
                    confidence = ai_result.get('confidence', 50)
                    # 2026-10-08 (Matt Visser): VICTIG flags what looks suspicious and
                    # explains why; it does not decide whether a document is genuine.
                    # The AI's overall read is reported as "indicators found" with the
                    # reasons, never as "fraudulent"/"legitimate" or a confidence %.
                    # (Scores and severities are unchanged.)
                    _lw_doc = bool(getattr(self, '_is_multi_copy_layout', False)
                                   and doc_type == 'W-2' and self._has_legitimate_producer())
                    if _lw_doc and assessment in ('LIKELY_FRAUDULENT', 'SUSPICIOUS'):
                        # Summary built mostly from the geometry/typography
                        # observations that are low weight on this layout.
                        self._add_flag(
                            'AI Review: Observations (Low Weight on This Layout)',
                            "The AI review raised concerns, mostly about box layout and typography on a "
                            "multi-copy payroll-system print; see 'AI Visual Observations (Low Weight)'. "
                            "Any content-based findings are flagged separately below. "
                            "These are reasons for review, not a determination about the document.",
                            'info',
                            0,
                        )
                    elif assessment == 'LIKELY_FRAUDULENT':
                        self._add_flag(
                            'AI Review: Several Suspicious Indicators',
                            "The AI review found several things worth checking: "
                            f"{'; '.join(ai_result.get('key_findings', [])[:3])}. "
                            "These are reasons for review, not a determination about the document.",
                            'critical',
                            35,
                        )
                    elif assessment == 'SUSPICIOUS':
                        self._add_flag(
                            'AI Review: Some Suspicious Indicators',
                            f"The AI review noted: {ai_result.get('recommendation', 'some elements worth a manual look')}. "
                            "These are reasons for review, not a determination about the document.",
                            'warning',
                            20,
                        )
                    else:
                        # Guardrail (2026-08-18): the AI's benefit-of-the-doubt
                        # must not override strong non-AI signals. If a critical
                        # document-integrity flag already fired (e.g. bimodal
                        # template-overlay darkness), do NOT discount the score -
                        # a lenient/variable AI read otherwise let genuinely
                        # tampered forms fall back to LOW.
                        has_critical = any(
                            f.get('severity') == 'critical' for f in self.flags
                        )
                        if has_critical:
                            self._add_flag(
                                'AI Review: No Additional Indicators',
                                "The AI review did not add indicators of its own, but the "
                                "document-integrity flags above still apply, so the score is not discounted.",
                                'info',
                                0,
                            )
                        else:
                            self._add_flag(
                                'AI Review: No Notable Indicators',
                                "The AI review found nothing notable to flag.",
                                'info',
                                -10,
                            )

                    if doc_type in education_types:
                        self._apply_education_ai_flags(ai_result)
                    else:
                        self._apply_employment_ai_flags(ai_result, doc_type)

                    return {
                        'available': True,
                        'result': ai_result,
                        'raw_response': response_text,
                    }
                except json.JSONDecodeError:
                    pass

            # If JSON parsing failed, return raw response
            return {
                'available': True,
                'result': {'raw_analysis': response_text},
                'parsing_note': 'Could not parse structured response',
            }

        except Exception as e:
            return {
                'available': False,
                'error': str(e),
            }

    def _build_education_ai_prompt(self, doc_type: str, context: str = "") -> str:
        """Build the STATIC AI vision prompt for education documents.

        2026-09-09 (cost work): the returned text is now fully static per
        doc_type so it can be sent as a prompt-cached content block
        (cache_control: ephemeral). The per-document CONTEXT is appended by
        the caller as a separate, uncached block AFTER the image. The
        `context` parameter is retained for backward compatibility (tests
        call this with a context arg) but is intentionally ignored.
        """
        return f"""You are an expert forensic document analyst specializing in academic and professional credential fraud. Analyze this {doc_type} image for signs of fabrication, alteration, or diploma-mill origin.

ANALYZE FOR:

1. **Institution / Issuer Authenticity** (CRITICAL)
   - Is the institution or issuing body name spelled correctly and consistent with a real, accredited entity?
   - Common diploma-mill tells: misspellings ("univercity", "colledge", "accademy"), bad Latin ("cume laude", "summma", "curriculam"), or invented-sounding names that mimic real institutions with slight variations.
   - Does the institution use accepted US higher-ed nomenclature (University, College, Institute of Technology, State University)?
   - For professional certs: is the issuer a recognized body (AICPA, PMI, ISACA, state licensing board, medical specialty board, bar association)?

2. **Diploma Visual Design** (For Diplomas)
   - Does the design follow professional academic diploma conventions: formal serif fonts, Latin phrases, embossed or printed seal, signatures of president/registrar/dean?
   - Are signatures present in expected positions with legible titles?
   - Is the institutional seal visible? Does it look embossed/printed professionally, or copied/pasted from a low-resolution graphic?
   - Are Latin honors (cum laude, magna cum laude, summa cum laude) spelled correctly if present?

3. **Transcript Structure** (For Transcripts)
   - Are course codes formatted consistently (e.g., ENGL 101, MATH 240)?
   - Are terms/semesters listed chronologically with reasonable course loads (typically 12-18 credits per full-time semester)?
   - Are grades in a consistent format (letter A-F or numerical, not randomly mixed)?
   - Is the grading scale defined on the document?
   - Are credit hours per course reasonable (typically 1-5 for US institutions)?
   - Does the stated GPA appear consistent with the courses listed (rough sanity check by eye)?

4. **Professional Certification Specifics**
   - Is the credential number formatted consistently with the issuer’s known convention?
   - Are issue and expiration dates present and plausible?
   - Does the credential title match a real product offered by the issuer, or does it look invented?

5. **Diploma-Mill Red Flags** (CRITICAL)
   - Language like "life experience degree", "no attendance required", "based on prior learning only", "degree in one day", "instant PhD"
   - Vague accreditation claims ("internationally accredited", "US recognized") without naming a specific US Department of Education recognized accreditor
   - PO Box or virtual office addresses instead of a physical campus
   - Institution names that mimic real universities with small variations
   - Missing or unclear signatories / titles
   - Overall appearance that resembles a Microsoft Word template rather than professionally printed academic paper

6. **Alteration Signs** (CRITICAL)
   - Name, degree, grade, GPA, or date text that differs in font, weight, alignment, or darkness from surrounding text (indicates a real transcript/diploma was altered)
   - Areas that appear digitally sharpened or blurred inconsistently
   - White or colored rectangles covering original content
   - Copy/paste edges around names, dates, degrees, or grades
   - Signature that looks scanned or clipped from another document

7. **Overall Design Quality**
   - Real credentials: professional printing, quality paper texture, formal design, often embossed elements, correct Latin
   - Diploma mills: Word-template feel, generic borders, printer artifacts, misaligned elements, poor Latin, low-res seals

RESPOND IN THIS JSON FORMAT:
{{
    "overall_assessment": "LIKELY_LEGITIMATE" | "SUSPICIOUS" | "LIKELY_FRAUDULENT",
    "confidence": 0-100,
    "institution_authenticity": {{
        "institution_name_detected": "name as visible on document",
        "appears_legitimate": true/false,
        "spelling_issues": ["list any misspellings in institution name, Latin phrases, or credential names"],
        "concerns": ["specific concerns about the institution or issuer"]
    }},
    "visual_design_quality": {{
        "score": 0-100,
        "appears_professionally_printed": true/false,
        "seal_present_and_authentic": true/false,
        "signatures_present": true/false,
        "concerns": ["visual design concerns"]
    }},
    "content_consistency": {{
        "internally_consistent": true/false,
        "issues": ["e.g., grades don't match stated GPA, credit total mismatch, term ordering issues"]
    }},
    "diploma_mill_indicators": {{
        "detected": true/false,
        "indicators": ["specific mill red flags found"]
    }},
    "alteration_signs": {{
        "detected": true/false,
        "indicators": ["specific alteration evidence: font differences on names/grades, cut-paste artifacts, covered text"]
    }},
    "key_findings": ["most important findings, max 5"],
    "recommendation": "brief recommendation for the verifier"
}}"""

    def _build_employment_ai_prompt(self, doc_type: str, context: str = "") -> str:
        """Build the STATIC AI vision prompt for employment / tax documents.

        2026-09-09 (cost work): the returned text is now fully static per
        doc_type so it can be sent as a prompt-cached content block
        (cache_control: ephemeral). The per-document CONTEXT (today's date,
        creator software, current risk score, etc.) is appended by the
        caller as a separate, uncached block AFTER the image. The `context`
        parameter is retained for backward compatibility but ignored.
        """
        return f"""You are an expert forensic document analyst specializing in employment verification fraud detection. Analyze this {doc_type} image for signs of fraud or manipulation.

CRITICAL POLICY - REDACTIONS ARE EXPECTED (READ FIRST):

VICTIG's verifications team instructs applicants to redact sensitive fields
BEFORE submitting pay stubs, W-2s, and other employment documents. This is
done for legal-compliance reasons - salary history inquiry bans are active in
22+ US states and many local jurisdictions, where it is illegal for employers
or CRAs to verify past income. Redacting wages protects the applicant and
shields VICTIG and its clients from an unlawful income verification claim.

Because of this policy, black bars / black boxes / white boxes / \"REDACTED\"
labels covering the following fields are EXPECTED and NORMAL. They are not
fraud indicators and must NOT be reported in `manipulation_indicators`,
`visual_consistency.issues`, or `template_authenticity.concerns`:

  * Gross pay / net pay / take-home
  * Wages / earnings / salary / hourly rate / hours worked
  * All tax withholdings (federal, state, FICA, Medicare, SDI, SUI)
  * All deductions (401k, health, dental, vision, HSA, FSA)
  * All YTD totals
  * Federal wages (Box 1) / SS wages (Box 3) / Medicare wages (Box 5)
  * State wages (Box 16) / state income tax (Box 17) / local wages/tax
  * Bank account numbers / routing numbers
  * Full SSN / EIN digits (leaving last 4 visible is expected)
  * Home address / phone / date of birth

Redactions on these fields tell you the applicant followed instructions.
A fully-redacted-wages paystub is doing exactly what VICTIG asked for.

HOWEVER, redactions on the following fields ARE genuinely suspicious and
SHOULD be reported (the applicant would have no legitimate reason to hide
these - they are the verifiable fields we need to confirm employment):

  * Employer name / employer address / employer phone
  * Employee name (first or last)
  * Employment dates / hire date / pay period dates / advice date / pay date
  * Tax year on a W-2/1099
  * Job title or department (only if paired with other tells)

Rule of thumb: if the redaction hides a NUMBER, it is almost certainly
compliance-related. If the redaction hides an IDENTITY or DATE that we
need to verify, that IS a fraud tell.

Separately, report your read of the redaction pattern in `redaction_analysis`
(see JSON schema below).

CRITICAL POLICY - MULTI-COPY W-2 LAYOUTS ARE EXPECTED (READ SECOND):

ADP, Paychex, and IRS-published W-2s are frequently printed as MULTI-COPY
layouts: multiple full copies of the same W-2 (Copy B for federal filing,
Copy 2 for state filing, Copy C for employee records, sometimes a second
Copy 2 for city/local) are printed SIDE-BY-SIDE on ONE sheet, separated
by dashed "FOLD AND DETACH HERE" perforation lines. A stub-style
"Employee Reference Copy" / "Earnings Summary" often appears at the top.

You will see this layout on almost every ADP-issued W-2. Recognize it and
DO NOT flag these standard features as fraud:

  * "FOLD AND DETACH HERE" dashed/perforated lines between copies are
    LEGITIMATE form features. They are NOT "form lines crossing text",
    "manipulation", or "overlay evidence". Do NOT list them in
    `lines_crossing_text.issues` or `manipulation_indicators`.
  * IDENTICAL values across Copy B, Copy 2, Copy C, etc. are REQUIRED
    by the IRS - all copies of the same W-2 must show the same figures.
    Matching values across copies are NOT "template reuse", NOT "identical
    placeholder text", and NOT evidence of fabrication. Do NOT list them
    in `invalid_field_values.issues`. Only flag if values across copies
    are INCONSISTENT (which WOULD be a real fraud tell).
  * ADP compact multi-copy layouts render Box 12 (a/b/c/d) and Box 13
    (three checkboxes) in TIGHTLY STACKED cells with VERY SMALL suffix
    letters and label text. This can look, at photo resolution, like
    "four rows all labeled 12" or "three rows all labeled 13" - it is
    almost always the compact rendering, NOT a structural fabrication.
    Only flag Box 12/13 structure as "missing letter suffixes" or
    "three rows without suffixes" if you can CLEARLY READ that the
    suffixes are absent (not just faint/small/tightly-spaced).
  * Compact cells can also make small text (Box 14 codes, state codes in
    Box 15, small dollar amounts in Box 12) look "clipped" at the top or
    bottom border on a photographed W-2 - this is USUALLY tight rendering,
    NOT overlay evidence. Only report clipping when the truncation is
    unambiguous and reproducible across multiple characters in the same
    field.
  * NY W-2s commonly carry Box 14 codes like QOC (Qualified Other
    Comp), NYPSL / NYPSL-E (NY Paid Sick Leave), NYSDI / NYSDI-E (NY
    State Disability), NYPFL / NYPFL-E (NY Paid Family Leave). These
    are LEGITIMATE state codes - not "placeholder text" or template
    residue. Other legitimate state codes include CASDI (California),
    NJSDI/NJFLI (New Jersey), RISDI (Rhode Island), WAPFML (Washington),
    MAPFML (Massachusetts), ORPFML (Oregon). If a Box 14 code is
    unfamiliar, treat it as an EMPLOYER-DEFINED code, not fraud, unless
    other tells corroborate.

Rule of thumb for multi-copy layouts: the ONLY multi-copy specific tell
is INCONSISTENT values ACROSS the copies (Box 1 says $50k on Copy B but
$60k on Copy 2, for example) or CROSSED-OUT / OVERWRITTEN values inside
one copy while the others are clean. Matching values, "FOLD AND DETACH
HERE" perforation lines, and compact 12a-12d/13 cells are all part of
the standard print - never flag them.

Font-size inconsistency, ink-bimodal, wrong tax year styling, math
errors, invalid EIN, and missing decimal formatting continue to apply
normally on multi-copy layouts. Report those if you actually see them.

CRITICAL POLICY - PUERTO RICO W-2 (FORM 499R-2/W-2PR) IS A DIFFERENT, LEGITIMATE
IRS/HACIENDA FORM, NOT A FABRICATED W-2 (READ THIRD):

2026-10-02 (Myssy Clayson, file 2773563, UPS): Form 499R-2/W-2PR
("Comprobante de Retencion") is the official wage/tax statement for
employees in Puerto Rico, issued under Puerto Rico Treasury Department
(Hacienda) rules, NOT the standard US IRS W-2. It has a DIFFERENT box
layout, different labels (often bilingual Spanish/English), and different
font/sizing conventions than a mainland US W-2. Do NOT compare its
structure against standard-W-2 box numbering/sizing rules and do NOT treat
structural differences from a US W-2 as "template manipulation" or
"fabrication" -- a 499R-2/W-2PR is EXPECTED to look different. Only flag
genuine internal inconsistencies (e.g. math errors, inconsistent values
within the W-2PR itself), not deviation from US W-2 conventions.

CRITICAL POLICY - "NET CHECK" VS "NET PAY" ON ADP PAY STUBS (READ FOURTH):

ADP pay stub vouchers commonly print TWO separate net-amount fields, and
they are NOT the same thing:

  * "Net Check" (sometimes just "Check") is the amount of the PAPER CHECK
    issued to the employee. If the employee is on direct deposit, this is
    LEGITIMATELY $0.00 - the money went to their bank account instead of a
    physical check. A $0.00 Net Check next to a nonzero Gross Pay is NORMAL
    and expected for any direct-deposit employee. Do NOT flag this as
    "mathematical impossibility", "wage amount manipulation", or any other
    fraud indicator.
  * "Net Pay" (sometimes "Net Amount" or appearing near "Checking"/account
    info on the voucher/detail section) is the employee's actual take-home
    pay after taxes and deductions. THIS is the figure to use for all
    gross-minus-deductions math checks, net-vs-gross comparisons, and any
    other calculation involving "net pay".

Before flagging any net-pay math issue, confirm which of these two labels
the number you are using is actually attached to. If a stub shows both
"Net Check $0.00" and a separate "Net Pay" figure elsewhere on the page,
use the "Net Pay" figure for math and ignore the $0.00 Net Check entirely -
it is not a fraud signal on its own.

Non-ADP payroll systems (Paylocity, Ceridian, ADP Workforce Now voucher
formats, and many others) use the exact same concept under a DIFFERENT
label: "Check Amount" (sometimes "Check Amt" or just "Check"). "Check
Amount $0.00" next to a nonzero "Net Pay" figure and a "Distribution of Net
Pay" / direct-deposit section listing checking/savings accounts that sum to
the Net Pay figure is the SAME normal direct-deposit pattern - not fraud.
Treat "Check Amount", "Net Check", and "Check" as interchangeable synonyms
for the same paper-check field, and always use "Net Pay" (or "Total Net
Pay") for math, never the check-amount field.

CRITICAL POLICY - MULTI-COLUMN EARNINGS TABLES: HOURS VS DOLLARS VS YTD
(READ FOURTH):

Many payroll stubs (not just ADP) print earnings rows with FIVE or more
numbers after the description, in this exact column order:

    Description   Rate   Hrs(current)   Dollars(current)   YTD-Hrs   YTD-Dollars
    Regular       97.1894   80.00        7,775.15           1,440.00   139,952.70

The two numbers in the middle of the row are the CURRENT PERIOD hours and
current period dollars. The two numbers near the end are YTD HOURS and YTD
DOLLARS - in that order. A number like "1,440.00" appearing between a
current-period dollar amount and a large YTD-dollar amount is almost always
YTD HOURS (e.g., 18 pay periods x 80 hrs = 1,440 hrs), NOT a dollar amount.
Do NOT divide it into gross pay, do NOT compare it against rate x hours as
if it were a dollar figure, and do NOT report a "YTD calculation error"
based on treating a YTD-hours number as if it were YTD dollars. If you are
unsure whether a number in one of these tables is hours or dollars, check
which number is directly followed by another, larger number in the same
row that could plausibly be that field's dollar total - the smaller,
rounder number immediately before a large YTD dollar total is virtually
always YTD hours.

CRITICAL POLICY - CHECK DATE VS DOCUMENT FILE METADATA (READ FIFTH):

Do NOT compare the check date / pay date printed ON the document against
the PDF file's internal creation-date metadata (when the PDF file itself
was generated) and treat a later check date as "future-dated" or
"tampering". It is completely normal and expected for a payroll PDF file to
be generated/exported a few days BEFORE the check date it describes (e.g.,
file metadata dated 9/2 for a check dated 9/4) - payroll is processed in
advance of the actual pay date. This is NOT evidence of date tampering and
must NOT be reported as "Date/Year Tampering", "Check date appears
overlaid", or similar. The ONLY date comparison that matters for
future-dating is the check/pay date versus TODAY'S ACTUAL DATE (provided in
the CONTEXT block) - a check date that is in the past or present relative
to today is normal regardless of what the PDF's internal file metadata
says.

CRITICAL POLICY - IDENTICAL BOXES 1, 3 AND 5 ARE NORMAL (2026-10-08, Myssy Clayson, file 2760873):
Box 1 (wages), Box 3 (social security wages) and Box 5 (Medicare wages) are
the SAME amount whenever the employee has no pre-tax deductions. Do NOT call
identical Boxes 1/3/5 "mathematically impossible" or suspicious on that basis.
Only note it if Box 12 clearly shows a pre-tax deferral code (D, E, F, G, S,
AA, BB or EE) with a non-zero amount, since those lower Box 1 but not Boxes
3/5 - and even then describe it as "worth checking", not "impossible".

CRITICAL POLICY - BROWSER-PRINTED PAYROLL PORTAL W-2s (2026-10-30, Myssy Clayson, Lincoln Property / Dayforce):
Employees often print their W-2 from the employer's payroll portal (Dayforce, ADP,
Paycom, Paylocity, Workday...) straight to PDF, usually THREE copies stacked on one page
(Copy C, Copy B, Copy 2) with a wage-summary table above them. On that layout:
- Box 13 is ONE box holding three small checkboxes (Statutory employee / Retirement plan /
  Third-party sick pay) with an X in one. Do NOT describe it as "three separate rows".
- Box 12 lines are "Code C / D / DD" (12a-12d). They are NOT Box 14 codes and "12b"/"13c"
  are not placeholder text. Box 14 is usually empty.
- The dashed line under Boxes 15-20 is the copy separator, not a line through text.
- The pages are shrunk, so box borders look slightly lighter or heavier from copy to copy.
  Do NOT report border weight, clipping or "overlay" unless text is unambiguously
  unreadable or visibly pasted over a different value.
- A deduction in parentheses in the wage-summary table, e.g. "Deferred Comp (12216.67)", is
  a subtraction. Box 3/5 being higher than Box 1 is expected when Box 12 shows code D/E/G/S.
Only report problems you can read unambiguously.

CRITICAL POLICY - SHADED BOX 9 IS NORMAL (2026-10-08, Myssy Clayson, file 2760672):
Box 9 is unused on current W-2s and is commonly printed shaded, grey, hatched
or cross-hatched. Do NOT report Box 9 shading/hatching as a border anomaly,
manipulation indicator or font/box inconsistency.

ANALYZE FOR:

1. **Font Consistency** (Only flag when combined with other indicators)
   IMPORTANT: These documents are commonly scanned, photocopied, or exported as PDFs,
   which NATURALLY produces font-weight variation, slight typeface differences, and
   inconsistent rendering quality. Font variation ALONE is NOT evidence of fraud.

   ACCEPTABLE variation (do NOT flag):
   - Differences in font weight between headers and body text
   - Slightly darker or lighter text due to scanning or photocopying
   - Mixed clarity between sections of the same document
   - PDFs generated from payroll systems vs. scanned copies
   - Slight differences in typeface or rendering quality from reproduction

   ONLY flag font-related issues when combined with at least one other indicator:
   - Mismatched employer names or EIN inconsistencies
   - Altered numbers (income, wages, taxes) that do not align across fields
   - Misaligned totals or inconsistent arithmetic
   - Signs of digital editing (cut/paste artifacts, layering, overwriting text)
   - Different font styles used within the SAME numeric field or line item in a
     suspicious way (not just general document variation between sections)

   Treat font differences as a formatting artifact of reproduction, NOT a fraud
   signal, unless supported by substantive inconsistencies in the data itself.

   FONT SIZE AMONG THE ENTERED VALUES (important - commonly missed):
   Separately from typeface/weight, compare the SIZE (character height) of the
   TYPED DATA VALUES across the form - wages, tax amounts, name, SSN, EIN, and
   the Box 12/14 entries. A single payroll/tax system prints ALL field values
   at one consistent size. Two or more clearly different sizes AMONG THE VALUES
   (not the pre-printed labels, and setting aside the tax year which is
   intentionally larger) indicate the values were typed or pasted in separate
   passes onto a template. Report this in "value_size_inconsistency" with the
   specific boxes that differ. Value-size mismatch is itself a strong overlay
   tell when clearly present.

2. **Year/Date Tampering** (CRITICAL - Very common on fake W-2s)
   DATE CONTEXT (read this before flagging ANY date):
   - Today's date is provided as "Today's Date" in the CONTEXT block above. Use
     it as "now". Do NOT infer the current date from memory or training data.
   - Pay stubs, W-2s, and 1099s normally show dates in the PAST relative to
     today. A pay period, pay/advice date, or tax year that falls ON OR BEFORE
     today's date is NORMAL and must NOT be reported as "future-dated".
   - Only report a date as future-dated (a fraud indicator) if it is genuinely
     AFTER today's date. Example: if today is 2026-08-19, a pay period of
     06/07/2026-06/20/2026 and an advice date of 06/26/2026 are all in the PAST
     and are NORMAL - do not flag them.
   - Is the tax year clearly visible and in the same font as other text?
   - Look for years that appear printed ON TOP of other text (overprint)
   - Check for black boxes, white boxes, or rectangles covering original dates with new dates overlaid
   - Look for dates where the font color or darkness differs from surrounding text
   - Check if year digits appear misaligned or at different baselines
   - Look for any rectangular areas that seem to cover/redact original content
   - **W-2/1099 SPECIFIC**: The tax year on official IRS forms (W-2, 1099) is displayed LARGER and BOLDER than the rest of the text. If the year appears in the same size/weight as other text, this is suspicious - it may be a template or fabricated form.

3. **Invalid Field Values**
   - Check for "N/A", "Not Needed", "None", or similar text in boxes that should contain numbers or be blank
   - Legitimate W-2s and pay stubs use $0.00 or leave fields empty - never "N/A"

4. **Visual Consistency**
   - Is text alignment uniform throughout?
   - Do numbers align properly in columns?
   - Are there any visible cut/paste lines, edges, or artifacts?
   - Look for areas with different compression, blur, or sharpness levels

5. **Template Authenticity** 
   - Does this look like a genuine payroll system output (ADP, Paychex, etc.)?
   - Is the layout consistent with professional payroll software?
   - Are logos/headers crisp or potentially copied/pasted?

6. **Manipulation Indicators**
   - Any signs of image editing (blur around certain text, sharpening differences)?
   - Inconsistent shadows or lighting around text elements?
   - Text that appears to float or not sit naturally on the background?
   - Different quality/resolution in different areas of the document?
   - White or colored rectangles that might be covering original content
     ** BUT NOT ** if they are covering compliance-redactable fields (wages,
     taxes, deductions, YTD, bank/PII) as described in the CRITICAL POLICY
     block above. Those are expected. Only report rectangles covering
     employer identity, employee identity, or dates.

7. **Box Numbering & Form Structure** (CRITICAL for W-2 / 1099)
   Official IRS forms have a STRICT layout. Deviations are strong fraud indicators.
   - **W-2 Box 12**: Must be split into 12a, 12b, 12c, 12d (four separate rows, each
     with its own letter suffix). Each row has a small "Code" field and an amount.
   - **W-2 Box 13**: A SINGLE box containing THREE CHECKBOXES (Statutory employee,
     Retirement plan, Third-party sick pay). It is NOT three separate rows.
     - 🚨 If you see three rows each labeled "13" (without a/b/c suffixes), this is
       a malformed/fabricated form. Genuine W-2s never label three separate rows
       all as "13".
     - 🚨 If a box is repeated (e.g., "13/13/13" or "14/14") without a/b/c/d
       letter suffixes, flag it as a structural anomaly.
   - **W-2 Box 14**: "Other" — typically one or two free-form lines.
   - **1099**: Box numbers follow the official IRS form layout for the specific
     1099 variant (NEC, MISC, etc.). Duplicate box numbers without suffixes are
     a red flag.
   - Compare against an authentic IRS form layout. Any duplicated box number
     without proper a/b/c/d suffix is structurally invalid.

8. **Overlapping Text / Field Collisions**
   - Look for words that physically overlap or collide with checkboxes, borders,
     or other form elements.
   - Look for text that runs into or through checkbox shapes (e.g., a line of text
     appearing to strike through or underline a checkbox).
   - Look for text from one field bleeding into an adjacent field.
   - Look for words within the same field that overlap each other (e.g., one word
     printed on top of another).
   - These collisions are almost never present on genuine system-generated W-2s
     and strongly suggest the document was assembled from a template or edited
     by hand.

8b. **Highlighter Marks and Hatched/Cross-Hatch Shading Are NOT Overlay Evidence**
   (2026-09-23, Myssy Clayson) Applicants and verifiers commonly mark up a
   document with a colored highlighter (orange, yellow, green, pink) to draw
   attention to a field -- this is normal annotation, NOT "digital
   manipulation" or a colored rectangle overlay. A highlighter mark has soft,
   slightly irregular edges and sits ON TOP of otherwise-normal text (the
   text underneath is still fully legible and unchanged). Do NOT report a
   highlighter mark as a manipulation indicator, colored rectangle overlay,
   or template tampering.
   Similarly, hatched or cross-hatched shading patterns (diagonal line
   fills) appearing in a box are a legitimate print/PDF rendering style used
   by some payroll systems for certain box types (e.g. Box 9 on some W-2
   templates) -- they are NOT "unusual shading inconsistent with standard
   W-2 format." Only flag shading as suspicious if it appears in a box that
   should be plain/white on every W-2 of that same template AND obscures
   otherwise-legible content.

   Pay stubs very commonly shade an entire LABEL COLUMN or header ROW (a
   light gray or tinted background) with BOLD text, specifically to visually
   separate field titles/section headers from the data entries next to them
   -- e.g. a shaded "Description" column next to a plain "Amount" column, or
   a shaded header bar above an earnings table. This is a routine formatting
   choice, not a redaction and not evidence of overlay/manipulation, even
   though the shaded, bold label text will naturally show a different
   darkness/ink level than the plain data text next to it (2026-09-25, Myssy
   Clayson). Do NOT report a shaded label column/header row as a
   "redaction," and do NOT count the darkness difference between a bold
   shaded title and its adjacent plain data as a "bimodal text darkness"
   fraud indicator -- that pattern is expected wherever a document
   distinguishes labels from values using shading and/or bold weight. Only
   treat darkness bimodality as suspicious when it appears WITHIN a single
   data value or WITHIN body text of the same visual weight/background, not
   between a styled label and its value.

9. **Form Lines Crossing OR Clipping Text** (CRITICAL)
   Two related overlay tells belong here — flag EITHER:

   (a) *Lines cutting THROUGH characters* — horizontal/vertical lines, dashed
       lines, or perforation marks that physically cross THROUGH numbers,
       letters, or words (not between rows). Pay special attention to the
       state tax row (boxes 15, 16, 17): does a dashed or solid line cut
       through the State code (e.g. "MO"), Employer's state ID number, or
       any dollar amounts in those boxes?

   (b) *Characters clipped by a cell boundary* — letters whose TOPS or
       BOTTOMS are visibly truncated because the text was rendered above/below
       the cell's top/bottom rule line. On a genuine payroll-system render,
       every character sits fully inside its cell; when you see the top curves
       of letters like P, S, N, Y, D, B, R sliced off flush with the box's
       upper border (or descenders of g/p/y sliced off flush with the lower
       border), the values were pasted on top of a fixed template that did
       not size the cell for them. **W-2 Box 14** ('Other') is a common
       location for this because Box 14 codes like NYPSL-E, NYSDI-E, or
       benefit acronyms are typed as free-form text and are often positioned
       carelessly by fabricated-document tools — zoom mentally on Box 14 and
       check whether the letter tops meet the box border cleanly or are
       shaved off. Also check the Box 12 code/amount rows and Box 15-17
       state row.

   On genuine W-2s, text sits cleanly inside fields. When a line crosses
   through the middle of characters, OR when characters are shaved off at a
   cell boundary, it almost always means the text was overlaid on top of the
   form image rather than rendered by a real payroll system.
   Report exact box numbers where this occurs.

   BEFORE reporting either tell, rule out physical/scan artifacts first
   (2026-09-21, Myssy Clayson -- verifiers reported several false positives
   of exactly this kind):
   - A physically FOLDED document (common for mailed W-2s) casts a soft
     diagonal or horizontal SHADOW across the fold crease. A shadow is NOT
     a line -- it has soft, blurred edges and no consistent stroke width. A
     genuine overlay/fabrication line has a hard edge and consistent width
     across its full length. If what you see could be explained by a fold
     shadow (soft-edged, roughly follows a horizontal or diagonal crease
     across the whole page, not just one box), do NOT report it as a form
     line crossing text.
   - JPEG/scan COMPRESSION artifacts (blockiness, slight blur, minor color
     banding) can make character edges look "clipped" or "truncated" at low
     resolution even though the character is fully rendered. Only report
     clipping when you can clearly see the character's stroke is actually
     cut off (a straight edge exactly at the cell border), not merely soft
     or slightly blurred from image quality.
   - A "FOLD AND DETACH HERE" perforation line running near, but not
     THROUGH, the state tax row (Boxes 15-17) is normal layout on many
     single-copy vouchers, not just multi-copy prints. Only flag it if the
     dashed line itself visibly overlaps a character or digit -- proximity
     alone (running in the margin or between rows near Box 15-17) is not a
     tell.
   - If you are not highly confident you can see a hard-edged line actually
     touching a character, or a clean flush cut at a cell border, do not
     report it. State the specific box and describe exactly what you see
     when you do report it -- vague descriptions like "form lines" without
     a specific box and character are not reportable.

10. **Inconsistent or Missing Box Borders** (CRITICAL for W-2)
    - Compare the border thickness/darkness/completeness of each box against its
      neighbors.
    - In the state tax row, box 15 must have the same complete border as boxes 16
      and 17. If box 15 is missing its top border, has a noticeably lighter border,
      or has a partial/broken border while 16 and 17 are intact, this is a strong
      indicator that box 15 was edited or rebuilt over an original form.
    - Also check the Box 12 a/b/c/d rows and Box 13 area for missing dividers or
      borders that differ from the rest of the form.
    - Report which specific box(es) have border anomalies.

RESPOND IN THIS JSON FORMAT:
{{
    "overall_assessment": "LIKELY_LEGITIMATE" | "SUSPICIOUS" | "LIKELY_FRAUDULENT",
    "confidence": 0-100,
    "font_consistency": {{
        "consistent": true/false,
        "issues": ["only list font issues that are corroborated by other fraud indicators (data inconsistencies, digital editing signs, etc). Do NOT list scan/photocopy artifacts."],
        "corroborating_indicators": ["list the OTHER fraud indicators that support each font flag (e.g., 'altered numbers in same field', 'mismatched EIN'). If empty, do not flag font issues."],
        "value_size_inconsistency": {{
            "detected": true/false,
            "sizes_observed": 0,
            "fields": ["specific VALUE fields/boxes rendered at a different size than the other values, e.g. 'Box 1 wages larger than the Box 2/4/6 tax figures', 'Box 14 values smaller than Boxes 1-6'"]
        }}
    }},
    "date_year_tampering": {{
        "detected": true/false,
        "issues": ["describe any year/date tampering: overprints, covered text, font differences in dates"],
        "year_styling_correct": true/false,
        "year_styling_notes": "For W-2/1099: Is the tax year displayed larger/bolder than other text as on official IRS forms? Note if missing or incorrect."
    }},
    "invalid_field_values": {{
        "detected": true/false,
        "issues": ["list any N/A, Not Needed, or similar invalid text in numeric fields"]
    }},
    "visual_consistency": {{
        "score": 0-100,
        "issues": ["list of visual issues found"]
    }},
    "template_authenticity": {{
        "score": 0-100,
        "appears_to_be": "description of apparent source",
        "concerns": ["list of concerns"]
    }},
    "manipulation_indicators": {{
        "detected": true/false,
        "indicators": ["list of specific indicators: blur, cut lines, rectangles covering text, etc. DO NOT list black bars / white boxes / redactions over wages, taxes, deductions, YTD totals, bank/routing/SSN/PII - those are expected per the CRITICAL POLICY block. Only list rectangles that cover employer name/address, employee name, or dates."]
    }},
    "redaction_analysis": {{
        "redactions_present": true/false,
        "appears_compliance_related": true/false,
        "fields_redacted": ["list of fields that appear redacted, e.g. 'gross pay', 'YTD taxes', 'bank account number', 'employee name'"],
        "suspicious_redactions": ["list ONLY redactions on identity/date fields (employer, employee, dates) - leave empty if only wages/taxes/PII are redacted"]
    }},
    "box_numbering_structure": {{
        "valid": true/false,
        "issues": ["list any structural box-numbering problems, e.g. 'Three rows labeled 13 without a/b/c suffixes — Box 13 should be a single box with three checkboxes', 'Duplicate Box 14 without suffix', etc."]
    }},
    "overlapping_text": {{
        "detected": true/false,
        "issues": ["list specific overlap/collision issues, e.g. 'Word \"employee\" collides with checkbox in Box 13', 'Text bleeding from Box 12 into Box 13'"]
    }},
    "lines_crossing_text": {{
        "detected": true/false,
        "issues": ["list each instance where a form line either (a) CUTS THROUGH text (a line runs across the middle of characters), or (b) CLIPS text at a cell boundary (letter tops or bottoms shaved off flush with the box's top/bottom border, e.g. Box 14 codes like 'NYPSL-E' with the tops of P and S truncated). Include the box number and quote the affected text, e.g. 'Top of characters in Box 14 NYPSL-E and NYSDI-E clipped by cell top border', 'Dashed perforation line crosses through Employer state ID 14244519 in Box 15'"]
    }},
    "box_border_anomalies": {{
        "detected": true/false,
        "issues": ["list each box with missing, lighter, or broken borders compared to neighbors, e.g. 'Box 15 missing top border while Boxes 16 and 17 are intact'"]
    }},
    "key_findings": ["most important findings, max 5"],
    "recommendation": "brief recommendation for the reviewer"
}}"""

    def _apply_education_ai_flags(self, ai_result: Dict) -> None:
        """Turn education-doc AI JSON into fraud flags."""
        # 1) Institution authenticity
        inst = ai_result.get('institution_authenticity', {})
        if inst.get('appears_legitimate') is False:
            self._add_flag(
                'Institution Authenticity Concern',
                f"AI could not confirm the institution as legitimate. "
                f"{', '.join(inst.get('concerns', [])[:2]) or 'See visual analysis for detail.'}",
                'warning',
                25,
            )
        for issue in inst.get('spelling_issues', [])[:2]:
            self._add_flag(
                'Spelling / Latin Anomaly',
                f'{issue}. Legitimate institutions do not misspell their own names, Latin honors, or degree terminology.',
                'critical',
                30,
            )

        # 2) Visual design quality
        design = ai_result.get('visual_design_quality', {})
        if design.get('appears_professionally_printed') is False:
            self._add_flag(
                'Non-Professional Print Quality',
                'AI assesses this document as looking more like a Word template or amateur print than a professionally printed academic credential.',
                'warning',
                20,
            )
        if design.get('seal_present_and_authentic') is False:
            self._add_flag(
                'Missing / Suspect Institutional Seal',
                'The expected institutional seal is missing, low-resolution, or looks copied/pasted rather than embossed or professionally printed.',
                'warning',
                15,
            )
        if design.get('signatures_present') is False:
            self._add_flag(
                'Missing Signatures',
                'Expected signatures (registrar, president, dean) are missing. Real diplomas display these signatories.',
                'warning',
                15,
            )
        for concern in design.get('concerns', [])[:2]:
            self._add_flag('Visual Design Concern', concern, 'info', 5)

        # 3) Content consistency (GPA/credits/term ordering)
        cc = ai_result.get('content_consistency', {})
        if cc.get('internally_consistent') is False:
            for issue in cc.get('issues', [])[:3]:
                self._add_flag(
                    'Credential Content Inconsistency',
                    issue,
                    'warning',
                    20,
                )

        # 4) Diploma mill indicators
        mill = ai_result.get('diploma_mill_indicators', {})
        if mill.get('detected'):
            for indicator in mill.get('indicators', [])[:3]:
                self._add_flag(
                    'Diploma Mill Indicator (AI)',
                    indicator,
                    'critical',
                    35,
                )

        # 5) Alteration signs (name/grade/date edits on a real credential)
        alt = ai_result.get('alteration_signs', {})
        if alt.get('detected'):
            for indicator in alt.get('indicators', [])[:3]:
                self._add_flag(
                    'Credential Alteration Sign',
                    indicator,
                    'critical',
                    30,
                )

    def _is_wage_redaction_finding(self, indicator: str) -> bool:
        """True when an AI manipulation indicator is describing a
        compliance-related redaction on a wage/tax/PII field, not real
        digital manipulation.

        VICTIG instructs applicants to redact wages, taxes, deductions, YTD,
        and PII before submission (salary-history-ban compliance in 22+ US
        states). The AI vision model often reads a solid black bar over these
        fields as \"suspicious digital manipulation\" - a critical false
        positive. This helper suppresses those.

        Suppression rule: the indicator describes a covering/redaction pattern
        AND references a wage/tax/PII field AND does NOT reference an
        identity/date field (employer, employee name, dates). If it mentions
        an identity/date field, we keep the flag - real fraud tell.

        Added 2026-08-27 (Myssy Clayson): Dion George Experis paystubs scored
        100/100 because black bars over gross/net/YTD were read as \"white or
        colored rectangles covering original content.\"
        """
        text = (indicator or '').lower()
        # Covering/redaction language
        covering_terms = (
            'black bar', 'black box', 'black rectangle', 'black boxes',
            'black bars', 'white box', 'white rectangle', 'white boxes',
            'covered', 'covering', 'covers ', 'obscured', 'obscures',
            'redact', 'blacked out', 'blocked out', 'rectangle', 'rectangles',
            'concealed', 'hidden', 'masked',
        )
        if not any(term in text for term in covering_terms):
            return False
        # Identity/date terms - if present, DO NOT suppress
        identity_terms = (
            'employer name', 'employer address', 'company name',
            'employee name', 'applicant name', 'first name', 'last name',
            'pay period date', 'advice date', 'pay date', 'issue date',
            'hire date', 'tax year', 'period begin', 'period end',
        )
        if any(term in text for term in identity_terms):
            return False
        # Wage/tax/PII terms - if present, suppress
        wage_terms = (
            'wage', 'wages', 'earning', 'earnings', 'gross', 'net pay',
            'take-home', 'take home', 'salary', 'hourly', 'hours',
            'tax', 'taxes', 'withholding', 'withheld', 'fica',
            'medicare', 'social security', 'sdi', 'sui', 'futa', 'suta',
            'deduction', 'deductions', '401k', '401(k)', 'hsa', 'fsa',
            'health', 'dental', 'vision', 'insurance',
            'ytd', 'year to date', 'year-to-date',
            'bank', 'routing', 'account number', 'account num',
            'ssn', 'social security number',
            'dollar', '$', 'amount', 'amounts', 'figure', 'figures',
            'value', 'values', 'monetary', 'currency', 'income',
        )
        return any(term in text for term in wage_terms)

    def _is_false_future_date_claim(self, issue: str) -> bool:
        """True when an AI date-tampering 'issue' is a 'future-dated' claim whose
        cited dates are not actually after today.

        The vision model often mislabels a legitimate PAST pay period, advice/pay
        date, or tax year as 'future-dated' because it does not reliably know the
        current date. Suppress only when (a) the issue is phrased as a future
        claim AND (b) every date it cites is on or before today. Any genuinely
        future date keeps the flag; non-future tampering language (overprint,
        covered/edited dates, font mismatch) is never touched. Added 2026-08-19
        (Myssy Clayson: June-2026 paystub analysed in Aug-2026 flagged future).
        """
        text = (issue or '').lower()
        future_terms = (
            'future', "haven't occurred", "hasn't occurred", 'hasnt occurred',
            'have not occurred', 'has not occurred', 'not yet occurred',
            'yet to occur', 'not occurred yet', "haven't happened",
            "hasn't happened", 'cannot be issued', "can't be issued",
            'impossible date', 'dated in the future', 'in the future',
        )
        if not any(t in text for t in future_terms):
            return False
        today = datetime.now().date()
        found_date = False
        has_future = False
        # Full dates: M/D/Y or M-D-Y (2- or 4-digit year).
        for mo, dy, yr in re.findall(r'\b(\d{1,2})[/-](\d{1,2})[/-](\d{2,4})\b', issue):
            try:
                mo, dy, yr = int(mo), int(dy), int(yr)
                if yr < 100:
                    yr += 2000
                if not (1 <= mo <= 12 and 1 <= dy <= 31):
                    continue
                found_date = True
                if datetime(yr, mo, dy).date() > today:
                    has_future = True
            except Exception:
                continue
        # ISO dates: Y-M-D.
        for yr, mo, dy in re.findall(r'\b(\d{4})-(\d{1,2})-(\d{1,2})\b', issue):
            try:
                yr, mo, dy = int(yr), int(mo), int(dy)
                if not (1 <= mo <= 12 and 1 <= dy <= 31):
                    continue
                found_date = True
                if datetime(yr, mo, dy).date() > today:
                    has_future = True
            except Exception:
                continue
        # Bare 4-digit years (2000-2099).
        for yr in re.findall(r'\b(20\d{2})\b', issue):
            found_date = True
            if int(yr) > today.year:
                has_future = True
        return found_date and not has_future

    def _apply_employment_ai_flags(self, ai_result: Dict, doc_type: str) -> None:
        """Turn employment / tax-document AI JSON into fraud flags."""
        is_multi_copy = getattr(self, '_is_multi_copy_layout', False)

        # 2026-10-30 (Myssy Clayson, Lincoln Property / Dayforce W-2s scored
        # 100/100): on a multi-copy W-2 print that comes from a recognised
        # payroll system, the vision model cannot reliably resolve box-level
        # geometry (three copies shrunk onto one page) and keeps inventing
        # new wordings of the same misreads -- Box 13 "three separate rows",
        # Box 12 codes read as Box 14 codes, "line crosses Box 15", "lighter
        # Box 15 border". Pattern-matching each wording was whack-a-mole.
        # For these documents, geometry/typography observations are kept
        # visible but carry NO score (one info flag listing them at the end).
        # Content checks (math, EIN/SSN, names, dates, text-layer checks) and
        # the deterministic image checks are unaffected.
        lowweight = bool(is_multi_copy and doc_type == 'W-2' and self._has_legitimate_producer())
        lowweight_notes: List[str] = []

        def _lw(category: str, text: str) -> bool:
            """Record a low-weight observation. Returns True when the caller should skip scoring."""
            if not lowweight:
                return False
            lowweight_notes.append(f'{category}: {str(text)[:200]}')
            return True

        # Font consistency - only flag when AI provided corroborating indicators.
        # (Per Trish Gustin feedback June 2026: scanning/photocopying naturally
        # produces font variation; flag only when other fraud signals support it.)
        font_check = ai_result.get('font_consistency', {})
        if font_check.get('consistent') is False:
            font_issues = font_check.get('issues', [])
            corroborating = font_check.get('corroborating_indicators', [])
            if corroborating and font_issues:
                for issue in font_issues[:3]:
                    if _lw('Font', issue):
                        continue
                    self._add_flag(
                        'Font Mismatch with Corroborating Indicators',
                        f"{issue} (supported by: {', '.join(corroborating[:2])})",
                        'warning',
                        10,
                    )

        # NEW 2026-08-18 (Myssy Clayson): explicit font-SIZE inconsistency among
        # the typed values. Fire when the model reports 2+ distinct value sizes
        # and corroboration exists (AI-provided indicators, or an overlay
        # ink/darkness flag already fired in visual forensics). Deduped against
        # the CV backstop, which may have already added this flag.
        size_check = (font_check or {}).get('value_size_inconsistency', {}) or {}
        if size_check.get('detected'):
            fields = size_check.get('fields', []) or []
            n_sizes = size_check.get('sizes_observed')
            corroborated = bool(font_check.get('corroborating_indicators')) or self._has_overlay_corroboration()
            already = any(f.get('title') == 'Inconsistent Font Sizes' for f in self.flags)
            if corroborated and not already and _lw('Font size', "; ".join(fields[:3]) or 'values render at multiple sizes'):
                pass
            elif corroborated and not already:
                detail = "; ".join(fields[:3]) if fields else "the typed values render at multiple sizes"
                count = f"{n_sizes} distinct sizes" if isinstance(n_sizes, int) and n_sizes else "multiple sizes"
                self._add_flag(
                    'Inconsistent Font Sizes',
                    f'The W-2/1099 values appear in {count}: {detail}. A single '
                    f'payroll system prints all field values at one size; '
                    f'differing sizes among the values indicate data typed or '
                    f'pasted onto a template in separate passes.',
                    'warning',
                    20,
                )

        # Date / year tampering
        date_check = ai_result.get('date_year_tampering', {})
        if date_check.get('detected'):
            for issue in date_check.get('issues', [])[:2]:
                # Guard against the model's most common date hallucination:
                # calling a PAST pay period / pay date / tax year "future-dated"
                # because it does not reliably know today's date. If the issue is
                # fundamentally a future-date claim but none of the dates it
                # cites are actually after today, drop it. (Myssy Clayson
                # 2026-08-19: a June-2026 paystub analysed in Aug-2026 was
                # flagged "future-dated".) Other tampering claims (overprint,
                # covered/edited dates, font mismatch) are unaffected.
                if self._is_false_future_date_claim(issue):
                    continue
                self._add_flag(
                    'Date/Year Tampering Detected',
                    issue,
                    'critical',
                    35,
                )

        # Tax-year styling (W-2 / 1099 specific)
        if doc_type in ('W-2', '1099') and date_check.get('year_styling_correct') is False:
            year_notes = date_check.get(
                'year_styling_notes',
                'Tax year does not appear in larger/bolder font as expected on official IRS forms.',
            )
            self._add_flag(
                'Tax Year Styling Incorrect',
                f'{year_notes} On official W-2 and 1099 forms, the tax year is displayed larger and bolder than other text. '
                'This discrepancy may indicate a template or fabricated document.',
                'warning',
                20,
            )

        # Invalid field values (N/A in numeric fields, etc.)
        # 2026-09-02 (Myssy Clayson, file 2745525): on multi-copy ADP W-2
        # layouts, drop AI "placeholder/template text" claims (typically an
        # OCR/vision misread of a legit small-font Box 14 code like QOC) and
        # "identical values across copies" claims (matching values across
        # Copy B / Copy 2 / Copy C are REQUIRED, not template reuse).
        invalid_check = ai_result.get('invalid_field_values', {})
        if invalid_check.get('detected'):
            for issue in invalid_check.get('issues', [])[:2]:
                if is_multi_copy and self._looks_like_multi_copy_false_positive(issue, 'invalid_value'):
                    self._note_multi_copy_suppression(issue, 'Invalid Field Value (AI)')
                    continue
                # Box 12/13/14 code readings: the text-layer check
                # (_check_box14_codes) is authoritative; the model's read of
                # tiny code labels on a shrunk multi-copy page is not.
                if re.search(r'\bbox\s*1[234]\b', issue or '', re.IGNORECASE) and _lw('Box 12-14 codes', issue):
                    continue
                self._add_flag(
                    'Invalid Field Value (AI)',
                    issue,
                    'critical',
                    30,
                )

        # Manipulation indicators (blur, cut lines, covered text)
        # 2026-08-27 (Myssy Clayson): filter out manipulation indicators that
        # describe compliance-related redactions on wage/tax/PII fields. VICTIG
        # instructs applicants to redact these BEFORE submitting under salary-
        # history-ban compliance, so the AI treating a black bar over gross pay
        # as "suspicious digital manipulation" is a false positive. The AI
        # prompt was updated to not include these in `manipulation_indicators`,
        # and this deterministic filter is a belt-and-suspenders backstop.
        mi = ai_result.get('manipulation_indicators', {})
        if mi.get('detected'):
            for indicator in mi.get('indicators', [])[:2]:
                if self._is_wage_redaction_finding(indicator):
                    continue
                # 2026-10-06 (Myssy Clayson, file 2773343, Knowles offer
                # letter): the earlier offer-letter-redaction fix only
                # suppressed AI findings phrased as "redaction" -- this file
                # still fired via `manipulation_indicators` describing the
                # exact same redacted salary bar as a "rectangle with sharp
                # digital edges" / "digital manipulation". Same underlying
                # fact (a compliance redaction on an offer letter's
                # compensation field), different wording -- suppress here too.
                indicator_lower = (indicator or '').lower()
                if (doc_type == 'Offer Letter' and
                        re.search(r'\b(salary|compensation|base\s*pay|wage)\b', indicator_lower) and
                        re.search(r'\b(rectangle|redact|overlay|black\s*box|digital(?:ly)?\s*(?:edit|manipulat))', indicator_lower)):
                    self._add_flag(
                        'Compensation Redaction - Compliance Context',
                        f'{indicator} VICTIG treats compensation redactions on offer letters '
                        f'the same as wage redactions on pay stubs/W-2s -- expected for '
                        f'salary-history-ban compliance, not suspicious.',
                        'info',
                        0,
                    )
                    continue
                # 2026-09-02: on multi-copy ADP layouts, "text overlaid on
                # template" and "text clipping at cell boundaries" are the
                # exact AI-vision false-positive pattern (the compact 12a-12d
                # cells and small state row look tight and clipped to the
                # model). Real overlay/manipulation would corroborate with
                # font-size inconsistency or ink-bimodal flags, which fire
                # independently.
                if _lw('Manipulation', indicator):
                    continue
                if is_multi_copy and self._looks_like_multi_copy_false_positive(indicator, 'manipulation'):
                    self._note_multi_copy_suppression(indicator, 'AI Detected Manipulation')
                    continue
                self._add_flag(
                    'AI Detected Manipulation',
                    indicator,
                    'critical',
                    15,
                )

        # 2026-08-27 (Myssy Clayson): honour the AI's `redaction_analysis`
        # block. If the model reports SUSPICIOUS redactions on identity/date
        # fields (employer name, employee name, dates), flag as critical. If
        # all reported redactions are compliance-related, add an info-level
        # note explaining why they were expected.
        ra = ai_result.get('redaction_analysis', {})
        if ra.get('redactions_present'):
            # 2026-10-02 (Myssy Clayson, file 2773343): a redacted BASE SALARY
            # field on an OFFER LETTER was flagged as suspicious, but Myssy
            # confirmed this is appropriate. Offer letters are subject to the
            # same salary-history-ban compliance rationale as pay stubs/W-2s
            # -- applicants are told to redact compensation figures before
            # submission. Treat salary/compensation redactions on offer
            # letters the same as wage redactions elsewhere: expected, not
            # suspicious.
            for sus in (ra.get('suspicious_redactions', []) or [])[:3]:
                sus_lower = (sus or '').lower()
                is_offer_letter_salary = (
                    doc_type == 'Offer Letter' and
                    re.search(r'\b(salary|compensation|base\s*pay|wage)\b', sus_lower)
                )
                if is_offer_letter_salary:
                    self._add_flag(
                        'Compensation Redaction - Compliance Context',
                        f'{sus} VICTIG treats compensation redactions on offer letters '
                        f'the same as wage redactions on pay stubs/W-2s -- expected for '
                        f'salary-history-ban compliance, not suspicious. Verify employment '
                        f'using employer name, position, and dates, which should still be visible.',
                        'info',
                        0,
                    )
                    continue
                self._add_flag(
                    'Suspicious Redaction on Identity/Date Field',
                    f'{sus} Redactions on employer name, employee name, or dates '
                    f'are not part of the compliance-redaction policy (which '
                    f'covers wages, taxes, and PII only). Verify why these '
                    f'identity/date fields are obscured.',
                    'critical',
                    30,
                )
            if ra.get('appears_compliance_related') and doc_type in ('Pay Stub', 'W-2', '1099'):
                fields = ra.get('fields_redacted', []) or []
                already = any(f.get('title') == 'Wage/PII Redactions - Compliance Context'
                              for f in self.flags)
                if not already:
                    detail = ', '.join(fields[:5]) if fields else 'wage and PII fields'
                    self._add_flag(
                        'Wage/PII Redactions - Compliance Context',
                        f'Document has redactions on {detail}. VICTIG asks '
                        f'applicants to redact wages/taxes/PII before submission '
                        f'for salary-history-ban compliance (22+ states). '
                        f'These redactions are expected. Verify employment '
                        f'using employer name, employee name, and pay period '
                        f'dates, which should still be visible.',
                        'info',
                        0,
                    )

        # Box numbering / structural (v2.3)
        box_check = ai_result.get('box_numbering_structure', {})
        if box_check.get('valid') is False:
            is_photo = getattr(self, '_is_photographed_doc', False)
            for issue in box_check.get('issues', [])[:3]:
                # 2026-09-02: on multi-copy ADP layouts, drop AI claims that
                # "Box 12 has four rows without a/b/c/d suffixes" or "Box 13
                # has three separate rows". Genuine multi-copy ADP forms have
                # tightly stacked 12a-12d cells with tiny suffix letters and a
                # single Box 13 with three checkboxes; the AI misreads the
                # compact layout as unlabeled rows. Deterministic checks
                # (font-size, ink-bimodal, math, EIN, decimal formatting)
                # still fire independently if the form is actually forged.
                if _lw('Box structure', issue):
                    continue
                if is_multi_copy and self._looks_like_multi_copy_false_positive(issue, 'box_structure'):
                    self._note_multi_copy_suppression(issue, 'Invalid Box Numbering / Structure')
                    continue
                # 2026-11-09 (Myssy Clayson, detector-issues batch): the same
                # misread (compact suffix letters / checkbox labels read as
                # "missing") happens on a plain single-copy phone-photographed
                # W-2, not just multi-copy ADP prints. Photo resolution and
                # angle compress small suffix text the same way a shrunk
                # multi-copy layout does. Downgrade to a low-weight info note
                # instead of a critical flag so a reviewer still sees it, but
                # it does not drive the risk score the way a real structural
                # defect should.
                if is_photo and self._looks_like_multi_copy_false_positive(issue, 'box_structure'):
                    self._add_flag(
                        'Box Structure Observation (Photographed Document)',
                        f'{issue} This document was identified as a phone photo (camera EXIF present); '
                        f'compact suffix letters and checkbox labels are commonly unreadable at photo '
                        f'resolution/angle and this pattern alone is not treated as fabrication evidence.',
                        'info',
                        0,
                    )
                    continue
                self._add_flag(
                    'Invalid Box Numbering / Structure',
                    f'{issue} Official IRS forms have a strict box layout; deviations strongly suggest fabrication or template editing.',
                    'critical',
                    35,
                )

        # Overlapping text / collisions with checkboxes (v2.3)
        overlap_check = ai_result.get('overlapping_text', {})
        if overlap_check.get('detected'):
            for issue in overlap_check.get('issues', [])[:3]:
                if _lw('Overlapping text', issue):
                    continue
                self._add_flag(
                    'Overlapping Text Detected',
                    f'{issue} Text overlapping form fields or checkboxes is rare on system-generated documents and suggests manual editing or template assembly.',
                    'warning',
                    20,
                )

        # Lines crossing through text (v2.4)
        lines_check = ai_result.get('lines_crossing_text', {})
        if lines_check.get('detected'):
            for issue in lines_check.get('issues', [])[:3]:
                # 2026-09-02: on multi-copy ADP layouts, "FOLD AND DETACH
                # HERE" perforation lines between copies are legitimate form
                # features and the compact-cell "clipping" claims are OCR
                # artifacts. Drop those specific patterns; keep real
                # line-through-text findings.
                if _lw('Line through text', issue):
                    continue
                if is_multi_copy and self._looks_like_multi_copy_false_positive(issue, 'lines_crossing'):
                    self._note_multi_copy_suppression(issue, 'Form Line Crosses Through Text')
                    continue
                self._add_flag(
                    'Form Line Crosses Through Text',
                    f'{issue} Form lines or perforation marks cutting through characters strongly suggest the text was overlaid on top of the form image rather than rendered by a payroll system.',
                    'critical',
                    30,
                )

        # Inconsistent / missing box borders (v2.4)
        border_check = ai_result.get('box_border_anomalies', {})
        if border_check.get('detected'):
            for issue in border_check.get('issues', [])[:3]:
                if _lw('Box borders', issue):
                    continue
                self._add_flag(
                    'Inconsistent Box Borders',
                    f'{issue} Genuine W-2s have uniform border weight across boxes in the same row; missing or lighter borders suggest the box was rebuilt or edited.',
                    'warning',
                    20,
                )

        if lowweight_notes:
            self._add_flag(
                'AI Visual Observations (Low Weight)',
                'This is a multi-copy W-2 print from a recognised payroll system '
                '(copy labels and perforation lines are drawn as graphics, three copies '
                'per page). The AI vision review made the observations below about box '
                'layout, borders and typography, but it cannot reliably resolve that '
                'level of detail at this scale, so they carry no score. They are listed '
                'so a reviewer can glance at the form if something looks off. Math, '
                'SSN/EIN, name, date and other text-layer checks still apply.\n\n'
                + '\n'.join(f'  \u2022 {n}' for n in lowweight_notes[:12]),
                'info',
                0,
            )

    # -------------------------------------------------------------------
    # 2026-09-21 (Myssy Clayson, files 2760672/2756600/2757019/2760506):
    # single-copy W-2 clipping/shadow false positives. Verifiers reported
    # the AI flagging "Box 14 text clipping", "perforation line too close
    # to Box 15-17", "form line crosses through text", and "clipped state
    # code" on documents where none of that was actually visible -- the
    # common thread is a folded, scanned, or compressed single-copy W-2
    # (not a multi-copy layout), where fold shadows and JPEG compression
    # mimic the visual signature of overlay/clipping but are not fraud.
    # See improvements_from_myssy.md for the full context.
    # -------------------------------------------------------------------

    def _is_adp_multi_copy_layout(self, text: str) -> bool:
        """Detect legitimate multi-copy ADP / IRS W-2 layouts.

        Multi-copy layouts print multiple copies of the same W-2 side-by-side
        on one sheet (Copy B / Copy C / Copy 2 / etc.), separated by
        ``FOLD AND DETACH HERE`` perforation lines. These are the standard
        ADP, Paychex, and IRS-published layouts; they are NOT fraud.

        Detection is deliberately conservative so it does not accidentally
        suppress critical flags on a non-multi-copy forgery that happens to
        say "Copy B" once in a header line:

        - ``FOLD AND DETACH HERE`` alone is sufficient. This phrase is
          virtually never present outside genuine multi-copy prints.
        - Otherwise, require 2+ corroborating signals.
        """
        if not text:
            return False

        # Strong signal — alone is sufficient
        if re.search(r'fold\s+and\s+detach\s+here', text, re.IGNORECASE):
            return True

        # 2026-10-30 (Myssy Clayson, Lincoln Property / Dayforce W-2s): a
        # browser print of a payroll-portal W-2 draws the copy labels and the
        # FOLD AND DETACH HERE line as vector art, so none of that wording is
        # in the text layer. What IS in the text layer is the same employee
        # SSN and the same employer EIN repeated once per copy. A single-copy
        # W-2 never repeats both, so this alone is sufficient.
        eins = re.findall(r'(?<!\d)\d{2}-\d{7}(?!\d)', text)
        ssns = re.findall(r'(?<![\dXx*])[\dXx*]{3}-[\dXx*]{2}-\d{4}(?!\d)', text)
        if (eins and max(eins.count(e) for e in set(eins)) >= 2
                and ssns and max(ssns.count(x) for x in set(ssns)) >= 2):
            return True

        text_lower = text.lower()
        signals = 0

        # Multiple distinct Copy markers (Copy B, Copy C, Copy 2, etc.)
        copy_markers = re.findall(r'Cop[yi]\s*([ABCD12])\b', text, re.IGNORECASE)
        if len({c.upper() for c in copy_markers}) >= 2:
            signals += 1

        # ADP branding
        if re.search(r'(?:©|\(c\))\s*\d{0,4}\s*ADP\b', text, re.IGNORECASE):
            signals += 1
        if 'adp, inc' in text_lower or 'adp inc.' in text_lower:
            signals += 1
        if 'w-2 and earnings summary' in text_lower or 'w-2 & earnings summary' in text_lower:
            signals += 1

        # Reference copy phrases
        if 'reference copy' in text_lower or 'employee reference copy' in text_lower:
            signals += 1

        # "Copies B, C, and 2" boilerplate
        if re.search(r'Copies\s+[ABCD0-9,\s]+and\s+[ABCD0-9]', text, re.IGNORECASE):
            signals += 1

        # Multi-copy filing narrative (Federal + State income tax return blurb
        # printed on Copy B and Copy 2 respectively).
        if 'federal income tax return' in text_lower and 'state income tax return' in text_lower:
            signals += 1

        return signals >= 2

    # Known false-positive patterns the AI vision model produces on
    # legitimate multi-copy W-2 layouts. Each pattern maps to a flag kind
    # so the caller can drop only the specific misread, not blanket-drop
    # every AI critical flag.
    _MULTI_COPY_FP_PATTERNS = {
        'box_structure': [
            # "Box 12 shows four rows all labeled '12' without a/b/c/d suffixes"
            re.compile(r'box\s*12[^\n]*?(?:without|no|missing|not\s+properly)[^\n]{0,40}(?:a/b/c|suffix|letter)', re.IGNORECASE),
            # "Box 13 shows three separate rows all labeled '13'"
            re.compile(r'(?:three|3)[^\n]{0,30}(?:row|separate)[^\n]{0,30}(?:labeled|labelled)?[^\n]{0,10}[\'"]?13[\'"]?', re.IGNORECASE),
            # "Box 12 four rows all labeled 12"
            re.compile(r'(?:four|4)[^\n]{0,30}(?:row|entr)[^\n]{0,30}(?:labeled|labelled|all)[^\n]{0,10}[\'"]?12[\'"]?', re.IGNORECASE),
            # Model characterizes the compact layout as fabricated-template pattern
            re.compile(r'characteristic\s+of\s+fraudulent\s+w[-\s]?2\s+templates?', re.IGNORECASE),
            re.compile(r'\bmalformed\b[^\n]{0,80}\bbox\s*1[234]\b', re.IGNORECASE),
            re.compile(r'\bbox\s*1[234]\b[^\n]{0,80}\bmalformed\b', re.IGNORECASE),
            re.compile(r'never\s+occur\s+on\s+legitimate\s+payroll', re.IGNORECASE),
        ],
        'lines_crossing': [
            # Perforation / fold-detach language — these lines are legit
            re.compile(r'perforat', re.IGNORECASE),
            re.compile(r'fold\s*and\s*detach', re.IGNORECASE),
            re.compile(r'dashed[^\n]{0,40}(?:between|separat)[^\n]{0,30}cop', re.IGNORECASE),
            # "Top clipping" / "bottom clipping" / "shaved off" — compact
            # multi-copy cells legitimately look tight to a vision model
            re.compile(r'(?:top|bottom)\s+clipp', re.IGNORECASE),
            re.compile(r'shaved\s+off', re.IGNORECASE),
            re.compile(r'clipp(?:ed|ing)\s+(?:at\s+)?(?:cell|box)\s+(?:top|bottom|boundar)', re.IGNORECASE),
            re.compile(r'truncated/shaved', re.IGNORECASE),
            re.compile(r'character\s+clipping\s+at\s+cell', re.IGNORECASE),
        ],
        'manipulation': [
            # Text overlaid on template — classic compact-layout misread
            re.compile(r'overlaid\s+on', re.IGNORECASE),
            re.compile(r'values\s+were\s+overlaid', re.IGNORECASE),
            re.compile(r'text\s+(?:was\s+)?overlaid', re.IGNORECASE),
            re.compile(r'text\s+clipp(?:ed|ing)\s+at\s+cell', re.IGNORECASE),
            # "Box border inconsistencies suggest selective editing"
            re.compile(r'border\s+inconsistenc[^\n]{0,60}(?:selective|editing|edit)', re.IGNORECASE),
            # "Multi-stage document assembly"
            re.compile(r'multi[-\s]?stage\s+document\s+assembly', re.IGNORECASE),
        ],
        'invalid_value': [
            # "Box 14 contains 'X' which appears to be placeholder/template text"
            re.compile(r'\bplaceholder\b', re.IGNORECASE),
            re.compile(r'template\s+text', re.IGNORECASE),
            re.compile(r'template\s+reuse', re.IGNORECASE),
            # "Multiple instances of identical X across all three copies"
            re.compile(r'(?:identical|matching|same|multiple\s+instances)[^\n]{0,60}(?:copies|copy)', re.IGNORECASE),
            re.compile(r'across\s+all\s+(?:three|3|two|2)\s+copies', re.IGNORECASE),
            # 2026-10-30 (Myssy, Dayforce W-2s): Box 3/5 above Box 1 is NORMAL
            # whenever Box 12 shows a pre-tax deferral (401k etc.), and a
            # deduction printed in parentheses in the wage-summary table is a
            # subtraction, not a "negative value".
            re.compile(r'box\s*[35]\b[^\n]{0,120}\b(?:higher|greater|more|exceed)[^\n]{0,40}box\s*1\b', re.IGNORECASE),
            re.compile(r'(?:negative|parenthes)[^\n]{0,100}\bdeferred\s+comp', re.IGNORECASE),
            re.compile(r'\bdeferred\s+comp[^\n]{0,100}(?:negative|parenthes)', re.IGNORECASE),
        ],
    }

    def _looks_like_multi_copy_false_positive(self, issue_text: str, flag_kind: str) -> bool:
        """Return True if the AI issue text matches a known false-positive
        pattern on legitimate multi-copy W-2 layouts.

        Caller must gate on ``self._is_multi_copy_layout`` before invoking.
        """
        if not issue_text:
            return False
        patterns = self._MULTI_COPY_FP_PATTERNS.get(flag_kind, [])
        return any(p.search(issue_text) for p in patterns)

    def _note_multi_copy_suppression(self, issue_text: str, original_title: str) -> None:
        """Add a single audit-trail info flag when AI false positives were
        suppressed on a legitimate multi-copy W-2 layout.

        Also stashes the suppressed issue text on the flag's description so
        reviewers can see exactly what was dropped.
        """
        note_title = 'ADP Multi-Copy W-2 Layout Detected'
        existing = next((f for f in self.flags if f.get('title') == note_title), None)
        entry = f'{original_title}: {issue_text[:180]}'
        if existing:
            desc = existing.get('description', '')
            if entry not in desc:
                existing['description'] = desc + f'\n  • {entry}'
            return
        self._add_flag(
            note_title,
            (
                'Document is a legitimate multi-copy W-2 print '
                '(e.g. ADP Copy B / Copy 2 / Copy C side-by-side with '
                '"FOLD AND DETACH HERE" perforation lines). AI-vision '
                'structural flags known to false-positive on compact '
                'multi-copy layouts have been suppressed (Box 12/13 '
                'structure, perforation-line "clipping", "overlaid on '
                'template", identical values across copies). Deterministic '
                'checks (math, EIN, decimal formatting, font-size, '
                'ink-bimodal) still apply — if the form is actually forged, '
                'those fire independently.\n\nSuppressed AI findings:\n'
                f'  • {entry}'
            ),
            'info',
            0,
        )

    def _generate_recommendations(self, results: Dict) -> List[str]:
        """Generate actionable recommendations based on analysis."""
        recommendations = []
        
        risk_score = self.risk_score
        flags = self.flags
        
        critical_flags = [f for f in flags if f.get('severity') == 'critical']
        warning_flags = [f for f in flags if f.get('severity') == 'warning']
        
        if risk_score >= 65 or len(critical_flags) >= 2:
            recommendations.append("⛔ HIGH RISK: Request alternative documentation or direct employer verification")
            recommendations.append("📞 Contact the employer directly using independently verified contact information")
            recommendations.append("🔍 Request original documents if only copies were provided")
        elif risk_score >= 35 or len(critical_flags) >= 1:
            recommendations.append("⚠️ ELEVATED RISK: Additional verification recommended")
            recommendations.append("📋 Cross-reference with other provided documents")
            recommendations.append("📞 Consider direct employer verification for this candidate")
        else:
            recommendations.append("✅ Document appears legitimate based on automated analysis")
            recommendations.append("👁️ Perform standard visual review as part of normal process")
        
        # Specific recommendations based on flags
        for flag in critical_flags:
            if 'AI' in flag['title'] or 'Photoshop' in flag['title']:
                recommendations.append("🤖 AI/editing software detected - request original payroll system export")
            if 'Math' in flag['title']:
                recommendations.append("🧮 Mathematical errors found - likely fabricated document")
            if 'Created Today' in flag['title']:
                recommendations.append("📅 Document created very recently - verify pay period dates match")
            # Education-specific recommendations (v2.5)
            if 'Diploma Mill' in flag['title']:
                recommendations.append("🎓 Diploma mill detected - degree is not recognized. Verify candidate holds a credential from an accredited institution.")
            if 'GPA Mismatch' in flag['title']:
                recommendations.append("📊 Transcript GPA does not reconcile with listed courses - request an official transcript directly from the registrar")
            if 'Spelling' in flag['title'] and 'Latin' in flag.get('title', ''):
                recommendations.append("🔤 Institution or Latin honor misspelled - request verification through National Student Clearinghouse or the registrar")
            if 'Institution Authenticity' in flag['title'] or 'Unrecognized Certification Issuer' in flag['title']:
                recommendations.append("🏫 Institution/issuer not confirmed - verify existence and accreditation via US Dept of Education database (nces.ed.gov)")

        # Deduplicate while preserving order
        seen = set()
        deduped = []
        for r in recommendations:
            if r not in seen:
                seen.add(r)
                deduped.append(r)
        return deduped[:5]  # Max 5 recommendations
    
    def _add_flag(self, title: str, description: str, severity: str, score_impact: int):
        """Add a fraud indicator flag."""
        self.flags.append({
            'title': title,
            'description': description,
            'severity': severity,
            'score_impact': score_impact
        })
        self.risk_score += score_impact
    
    def _calculate_risk_level(self, score: int) -> str:
        """Calculate overall risk level from score.
        
        Thresholds adjusted 2026-05-21 to reduce false positives:
        - HIGH: 65+ (was 50) - Strong fraud indicators
        - MEDIUM: 35-64 (was 25-49) - Needs review
        - LOW: 0-34 (was 0-24) - Appears legitimate
        """
        if score >= 65:
            return 'HIGH'
        elif score >= 35:
            return 'MEDIUM'
        else:
            return 'LOW'


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        analyzer = DocumentAnalyzer(use_ai=True)
        results = analyzer.analyze(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "Pay Stub")
        
        print(f"\n{'='*60}")
        print(f"DOCUMENT FRAUD ANALYSIS REPORT")
        print(f"{'='*60}")
        print(f"\nRisk Level: {results['risk_level']}")
        print(f"Risk Score: {results['risk_score']}/100")
        print(f"\nFlags ({len(results['flags'])}):")
        for flag in results['flags']:
            icon = '🔴' if flag['severity'] == 'critical' else '🟡' if flag['severity'] == 'warning' else '🔵'
            print(f"  {icon} {flag['title']}")
            print(f"     {flag['description']}")
        
        print(f"\nRecommendations:")
        for rec in results['recommendations']:
            print(f"  • {rec}")
        
        if results.get('ai_analysis', {}).get('available'):
            print(f"\nAI Analysis Available: Yes")
            ai = results['ai_analysis'].get('result', {})
            if 'overall_assessment' in ai:
                print(f"  Assessment: {ai['overall_assessment']}")
                print(f"  Confidence: {ai.get('confidence', 'N/A')}%")
    else:
        print("Usage: python document_analyzer.py <file_path> [doc_type]")

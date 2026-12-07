import logging
import math
import os
import re
from typing import Dict, Any, List, Optional

import requests
from dotenv import load_dotenv
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# Load .env (searching upwards from the working directory); real environment variables take precedence
load_dotenv()

logger = logging.getLogger("cve_scanner")

DEFAULT_OSV_URL = os.environ.get("OSV_API_URL")
DEFAULT_TIMEOUT = int(os.environ.get("OSV_TIMEOUT", "10"))
DEFAULT_RETRIES = int(os.environ.get("OSV_RETRIES", "3"))
SEVERITY_ORDER = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

_CVSS3_WEIGHTS = {
    'AV': {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.2},
    'AC': {'L': 0.77, 'H': 0.44},
    'UI': {'N': 0.85, 'R': 0.62},
    'C': {'H': 0.56, 'L': 0.22, 'N': 0.0},
    'I': {'H': 0.56, 'L': 0.22, 'N': 0.0},
    'A': {'H': 0.56, 'L': 0.22, 'N': 0.0},
}


def cvss3_score(vector: str) -> Optional[float]:
    """Compute the CVSS v3.x base score from a vector string."""
    try:
        m = dict(p.split(':') for p in vector.split('/')[1:])
        scope_changed = m['S'] == 'C'
        pr = {'N': 0.85, 'L': 0.68 if scope_changed else 0.62,
              'H': 0.5 if scope_changed else 0.27}[m['PR']]
        iss = 1 - ((1 - _CVSS3_WEIGHTS['C'][m['C']]) *
                   (1 - _CVSS3_WEIGHTS['I'][m['I']]) *
                   (1 - _CVSS3_WEIGHTS['A'][m['A']]))
        impact = (7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15) if scope_changed else 6.42 * iss
        expl = 8.22 * _CVSS3_WEIGHTS['AV'][m['AV']] * _CVSS3_WEIGHTS['AC'][m['AC']] * pr * _CVSS3_WEIGHTS['UI'][m['UI']]
        if impact <= 0:
            return 0.0
        raw = min((1.08 if scope_changed else 1) * (impact + expl), 10)
        return math.ceil(raw * 10) / 10
    except (KeyError, ValueError):
        return None


def score_to_level(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


class CVEChecker:
    def __init__(self, base_url: Optional[str] = None, timeout: int = DEFAULT_TIMEOUT, retries: int = DEFAULT_RETRIES):
        # Internal OSV mirrors can be selected via OSV_API_URL (proxy settings are honoured by requests)
        self.base_url = base_url or DEFAULT_OSV_URL
        self.timeout = timeout
        self.errors: List[str] = []
        self.session = requests.Session()
        retry = Retry(total=retries, backoff_factor=1,
                      status_forcelist=(429, 500, 502, 503, 504),
                      allowed_methods=frozenset(["POST"]))
        self.session.mount("https://", HTTPAdapter(max_retries=retry))
        self.session.mount("http://", HTTPAdapter(max_retries=retry))
        self.detect_ecosystem_map = {
            'python': 'PyPI',
            'javascript': 'npm',
            'java': 'Maven',
            'golang': 'Go',
            'ruby': 'RubyGems',
            'rust': 'crates.io',
            'php': 'Packagist',
            'dotnet': 'NuGet',
            'docker': 'Linux',
            'debian': 'Debian',
            'rpm': 'Linux'  
        }


    def detect_ecosystem(self, package: Dict) -> Optional[str]:
        """
        Detect the ecosystem based on package metadata or file structure
        """
        # If ecosystem explicitly provided
        if 'ecosystem' in package:
            return package['ecosystem']
        
        # Auto-detect based on project files
        if 'package.json' in package.get('context', {}).get('files', []):
            return 'npm'
        elif 'requirements.txt' in package.get('context', {}).get('files', []):
            return 'PyPI'
        elif 'pom.xml' in package.get('context', {}).get('files', []):
            return 'Maven'
        elif 'go.mod' in package.get('context', {}).get('files', []):
            return 'Go'
        
        # Fallback to language field
        return self.detect_ecosystem_map.get(package.get('language', '').lower(), package.get('ecosystem',''))
    

    def normalize_version(self, version: str, ecosystem: str) -> str:
        """
        Normalize version numbers across ecosystems
        """
        if ecosystem == 'PyPI':
            return version.split('+')[0]  # Remove build suffixes
        elif ecosystem == 'npm':
            return version.lstrip('^~=>')  # Remove npm version prefixes
        return version

    def _enhance_vulnerabilities(self, vulns: List[Dict], package: Dict) -> List[Dict]:
        """
        Enhance raw vulnerability data with additional context
        """
        enhanced = []
        for vuln in vulns:
            enhanced.append({
                'id': vuln.get('id', ''),
                'summary': vuln.get('summary', ''),
                'details': vuln.get('details', ''),
                'severity': self._get_severity(vuln),
                'severity_level': self._get_severity_level(vuln),
                'aliases': vuln.get('aliases', []),
                'affected_versions': self._get_affected_versions(vuln),
                'fixed_versions': self._get_fixed_versions(vuln),
                'references': vuln.get('references', []),
                'package': package['name'],
                'current_version': package['version'],
                'ecosystem': self.detect_ecosystem(package)
            })
        return enhanced  
    
    def _get_severity(self, vuln: Dict) -> str:
        """Extract the highest severity rating"""
        severities = []
        for rating in vuln.get('severity', []):
            if rating['type'] == 'CVSS_V3':
                severities.append(f"CVSS v3: {rating['score']}")
            elif rating['type'] == 'CVSS_V2':
                severities.append(f"CVSS v2: {rating['score']}")
        return ", ".join(severities) if severities else "UNKNOWN"

    def _get_severity_level(self, vuln: Dict) -> str:
        """Map advisory severity to LOW/MEDIUM/HIGH/CRITICAL/UNKNOWN for policy gating"""
        label = str(vuln.get('database_specific', {}).get('severity', '')).upper()
        if label == 'MODERATE':
            label = 'MEDIUM'
        if label in SEVERITY_ORDER and label != 'UNKNOWN':
            return label
        best = 0.0
        for rating in vuln.get('severity', []):
            score = str(rating.get('score', ''))
            if rating.get('type') == 'CVSS_V3':
                value = cvss3_score(score)
            else:
                value = float(score) if re.fullmatch(r'\d+(\.\d+)?', score) else None
            best = max(best, value or 0.0)
        return score_to_level(best)

    def _get_affected_versions(self, vuln: Dict) -> str:
        """Format affected version ranges"""
        ranges = []
        for affected in vuln.get('affected', []):
            for version_range in affected.get('ranges', []):
                if version_range['type'] == 'ECOSYSTEM':
                    for event in version_range['events']:
                        if 'introduced' in event:
                            ranges.append(f">= {event['introduced']}")
                        elif 'fixed' in event:
                            ranges.append(f"< {event['fixed']}")
        return ", ".join(ranges) if ranges else "All versions"
    
    def _get_fixed_versions(self, vuln: Dict) -> List[str]:
        """Extract all fixed versions"""
        fixed_versions = set()
        for affected in vuln.get('affected', []):
            for version_range in affected.get('ranges', []):
                if version_range['type'] == 'ECOSYSTEM':
                    for event in version_range['events']:
                        if 'fixed' in event:
                            fixed_versions.add(event['fixed'])
        return sorted(fixed_versions)

    def check_package(self, package: Dict) -> List[Dict]:
        """
        Check for CVEs in any package across multiple ecosystems
        
        Args:
            package: Dictionary containing:
                - name: Package name
                - version: Package version
                - language/ecosystem: Optional ecosystem hint
                - context: Additional context (files, paths, etc.)
        
        Returns:
            List of vulnerability dictionaries
        """
        ecosystem = self.detect_ecosystem(package)
        if not ecosystem:
            return []
        
        normalized_version = self.normalize_version(package['version'], ecosystem)
        
        query = {
            "version": normalized_version,
            "package": {
                "name": package['name'],
                "ecosystem": ecosystem
            }
        }
        
        try:
            response = self.session.post(
                self.base_url,
                json=query,
                timeout=self.timeout,
                headers={'Accept': 'application/json'}
            )
            response.raise_for_status()
            
            vulns = response.json().get('vulns', [])
            return self._enhance_vulnerabilities(vulns, package)
            
        except (requests.exceptions.RequestException, ValueError) as e:
            # Recorded so callers can fail the build instead of silently passing
            msg = f"Error checking {package['name']}@{package['version']}: {e}"
            logger.error(msg)
            self.errors.append(msg)
            return []
        
    def generate_report(self, vulnerabilities):
        if not vulnerabilities:
            return "## ✅ No vulnerabilities found"
    
        report = ["## 🚨 Security Vulnerabilities Found", ""]
        
        for vuln in vulnerabilities:
            package_name = vuln.get("package", "unknown")
            current_version = vuln.get("current_version", "unknown")
            vuln_id = vuln.get("id", "N/A")
            severity = vuln.get("severity", "UNKNOWN")
            details = vuln.get("details", "No details available")
            affected_versions = vuln.get("affected_versions", "Not specified")
            fixed_versions = ", ".join(vuln.get("fixed_versions", []))
            references = vuln.get("references", [])
    
            report.append(f"### `{package_name}`@`{current_version}`")
            report.append(f"**ID**: {vuln_id}")
            report.append(f"**Severity**: {vuln.get('severity_level', 'UNKNOWN')} ({severity})")
            report.append(f"**Affected Versions**: {affected_versions}")
            report.append(f"**Fixed Versions**: {fixed_versions if fixed_versions else 'Not available'}")
            report.append("")
            report.append(f"**Details**:\n{details.strip()}")
            
            if references:
                report.append("\n**References:**")
                for ref in references:
                    ref_type = ref.get("type", "LINK")
                    url = ref.get("url", "")
                    report.append(f"- [{ref_type}]({url})")
    
            report.append("\n---\n")
    
        return "\n".join(report)


"""Dependency CVE scanner: discovers manifests, queries OSV, applies policy, emits reports.

Exit codes: 0 = pass, 1 = findings at/above --fail-on, 2 = scan errors (e.g. OSV unreachable).
"""
import argparse
import json
import logging
import re
import sys
from datetime import date
from pathlib import Path
from typing import Dict, List, Optional

from cve_checker import CVEChecker, DEFAULT_TIMEOUT, SEVERITY_ORDER

logger = logging.getLogger("cve_scanner")

SKIP_DIRS = {'.git', 'node_modules', '.venv', 'venv', 'env', '__pycache__', 'dist', 'build', 'target', 'vendor'}
REQ_PIN = re.compile(r'^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9_.!+\-]+)')
GO_REQ = re.compile(r'^\s*(?:require\s+)?([\w.\-/~]+\.[\w.\-/~]+)\s+v([\w.+\-]+)')


def parse_requirements(path: Path) -> List[Dict]:
    deps = []
    for line in path.read_text(encoding='utf-8', errors='ignore').splitlines():
        m = REQ_PIN.match(line.split('#')[0].strip())
        if m:
            deps.append({'name': m.group(1), 'version': m.group(2), 'ecosystem': 'PyPI'})
    return deps


def parse_package_json(path: Path) -> List[Dict]:
    data = json.loads(path.read_text(encoding='utf-8', errors='ignore'))
    deps = []
    for section in ('dependencies', 'devDependencies'):
        for name, ver in data.get(section, {}).items():
            ver = ver.lstrip('^~=><v ')
            if re.match(r'^\d+(\.\d+)*', ver):
                deps.append({'name': name, 'version': ver, 'ecosystem': 'npm'})
    return deps


def parse_go_mod(path: Path) -> List[Dict]:
    deps = []
    for line in path.read_text(encoding='utf-8', errors='ignore').splitlines():
        m = GO_REQ.match(line.split('//')[0])
        if m:
            deps.append({'name': m.group(1), 'version': m.group(2), 'ecosystem': 'Go'})
    return deps


PARSERS = {
    'requirements.txt': parse_requirements,
    'package.json': parse_package_json,
    'go.mod': parse_go_mod,
}


def discover_dependencies(root: Path) -> List[Dict]:
    """Walk the tree and return pinned dependencies tagged with their source manifest."""
    found = []
    for path in sorted(root.rglob('*')):
        if path.name not in PARSERS or SKIP_DIRS & set(path.relative_to(root).parts):
            continue
        try:
            for dep in PARSERS[path.name](path):
                dep['source'] = str(path.relative_to(root))
                found.append(dep)
        except (OSError, ValueError) as e:
            logger.warning("Could not parse %s: %s", path, e)
    return found


def load_waivers(path: Optional[str]) -> Dict[str, str]:
    """Waiver file: JSON list of {"id", "reason", "expires": "YYYY-MM-DD"}; expired waivers are ignored."""
    if not path:
        return {}
    waivers = {}
    for item in json.loads(Path(path).read_text(encoding='utf-8')):
        expires = item.get('expires')
        if expires and date.fromisoformat(expires) < date.today():
            logger.warning("Waiver for %s expired on %s", item['id'], expires)
            continue
        waivers[item['id']] = item.get('reason', '')
    return waivers


def is_waived(vuln: Dict, waivers: Dict[str, str]) -> bool:
    return any(i in waivers for i in [vuln['id'], *vuln.get('aliases', [])])


def to_sarif(vulns: List[Dict]) -> Dict:
    level = {'CRITICAL': 'error', 'HIGH': 'error', 'MEDIUM': 'warning', 'LOW': 'note', 'UNKNOWN': 'warning'}
    return {
        'version': '2.1.0',
        '$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
        'runs': [{
            'tool': {'driver': {'name': 'general-cve-scanner', 'rules': [
                {'id': v['id'], 'shortDescription': {'text': v.get('summary') or v['id']}}
                for v in {v['id']: v for v in vulns}.values()]}},
            'results': [{
                'ruleId': v['id'],
                'level': level[v['severity_level']],
                'message': {'text': f"{v['package']}@{v['current_version']} is vulnerable "
                                    f"(fixed in: {', '.join(v['fixed_versions']) or 'n/a'})"},
                'locations': [{'physicalLocation': {'artifactLocation': {'uri': v.get('source', '')}}}],
            } for v in vulns],
        }],
    }


def render(vulns: List[Dict], fmt: str, checker: CVEChecker) -> str:
    if fmt == 'json':
        return json.dumps(vulns, indent=2)
    if fmt == 'sarif':
        return json.dumps(to_sarif(vulns), indent=2)
    return checker.generate_report(vulns)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Dependency CVE scanner (OSV) for CI/CD pipelines")
    parser.add_argument('--path', default='.', help='Project directory to scan')
    parser.add_argument('--format', default='markdown', choices=['markdown', 'json', 'sarif'])
    parser.add_argument('--output', help='Report file (default: stdout)')
    parser.add_argument('--fail-on', default='HIGH', choices=[s.lower() for s in SEVERITY_ORDER[1:]] + ['none'],
                        type=str.lower, help='Minimum severity that fails the build (default: high)')
    parser.add_argument('--waivers', help='JSON file of accepted/waived vulnerability IDs')
    parser.add_argument('--osv-url', help='OSV query endpoint (default: $OSV_API_URL or public OSV)')
    parser.add_argument('--timeout', type=int, default=DEFAULT_TIMEOUT, help='HTTP timeout in seconds')
    parser.add_argument('-v', '--verbose', action='store_true')
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format='%(levelname)s %(message)s', stream=sys.stderr)

    root = Path(args.path)
    if not root.is_dir():
        logger.error("Path not found: %s", root)
        return 2

    deps = discover_dependencies(root)
    logger.info("Found %d pinned dependencies", len(deps))

    checker = CVEChecker(base_url=args.osv_url, timeout=args.timeout)
    waivers = load_waivers(args.waivers)

    vulns = []
    cache: Dict[tuple, List[Dict]] = {}
    for dep in deps:
        key = (dep['ecosystem'], dep['name'], dep['version'])
        if key not in cache:
            cache[key] = checker.check_package(dep)
        for v in cache[key]:
            vulns.append({**v, 'source': dep['source'], 'waived': is_waived(v, waivers)})

    active = [v for v in vulns if not v['waived']]
    report = render(active, args.format, checker)
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(report, encoding='utf-8')
        logger.info("Report written to %s", args.output)
    else:
        print(report)

    logger.info("%d vulnerabilities (%d waived)", len(active), len(vulns) - len(active))

    if checker.errors:
        logger.error("%d lookups failed; results are incomplete", len(checker.errors))
        return 2
    if args.fail_on != 'none':
        threshold = SEVERITY_ORDER.index(args.fail_on.upper())
        # UNKNOWN severity is treated as failing so unscored advisories are not silently ignored
        if any(v['severity_level'] == 'UNKNOWN' or SEVERITY_ORDER.index(v['severity_level']) >= threshold
               for v in active):
            return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())

/**
 * Dependency Vulnerability & Advisory Scanner for package.json / lockfile manifests.
 * Uses deterministic SemVer comparison against a curated real-world CVE catalog.
 */

const ADVISORY_CATALOG = [
  {
    pkg: 'lodash',
    affectedBelow: '4.17.21',
    cve: 'CVE-2021-23337',
    severity: 'High',
    score: 7.2,
    title: 'Command Injection via template() function',
    fixedIn: '4.17.21',
  },
  {
    pkg: 'minimist',
    affectedBelow: '1.2.6',
    cve: 'CVE-2021-44906',
    severity: 'Critical',
    score: 9.8,
    title: 'Prototype Pollution in argument parsing',
    fixedIn: '1.2.6',
  },
  {
    pkg: 'jsonwebtoken',
    affectedBelow: '9.0.0',
    cve: 'CVE-2022-23529',
    severity: 'High',
    score: 7.6,
    title: 'Insecure key handling in verify() when secretOrPublicKey is untrusted',
    fixedIn: '9.0.0',
  },
  {
    pkg: 'axios',
    affectedBelow: '1.6.0',
    cve: 'CVE-2023-45857',
    severity: 'Medium',
    score: 6.5,
    title: 'XSRF-TOKEN header exposure to third-party domains',
    fixedIn: '1.6.0',
  },
  {
    pkg: 'express',
    affectedBelow: '4.19.2',
    cve: 'CVE-2024-29041',
    severity: 'Medium',
    score: 6.1,
    title: 'Open redirect via malformed URL in res.location / res.redirect',
    fixedIn: '4.19.2',
  },
  {
    pkg: 'qs',
    affectedBelow: '6.10.3',
    cve: 'CVE-2022-24999',
    severity: 'High',
    score: 7.5,
    title: 'Prototype Pollution via __proto__ query string keys',
    fixedIn: '6.10.3',
  },
  {
    pkg: 'semver',
    affectedBelow: '7.5.2',
    cve: 'CVE-2022-25883',
    severity: 'High',
    score: 7.5,
    title: 'Regular Expression Denial of Service (ReDoS)',
    fixedIn: '7.5.2',
  },
  {
    pkg: 'ws',
    affectedBelow: '8.17.1',
    cve: 'CVE-2024-37890',
    severity: 'High',
    score: 7.5,
    title: 'Denial of Service when handling requests with many HTTP headers',
    fixedIn: '8.17.1',
  },
  {
    pkg: 'path-to-regexp',
    affectedBelow: '0.1.10',
    cve: 'CVE-2024-45296',
    severity: 'High',
    score: 7.5,
    title: 'Backtracking Regular Expression Denial of Service',
    fixedIn: '0.1.10',
  },
  {
    pkg: 'tar',
    affectedBelow: '6.2.1',
    cve: 'CVE-2024-28863',
    severity: 'Medium',
    score: 6.5,
    title: 'Unbounded directory creation leading to Denial of Service',
    fixedIn: '6.2.1',
  },
  {
    pkg: 'serialize-javascript',
    affectedBelow: '3.1.0',
    cve: 'CVE-2020-7660',
    severity: 'High',
    score: 8.1,
    title: 'Remote Code Execution via unsafe regex serialization',
    fixedIn: '3.1.0',
  },
  {
    pkg: 'ejs',
    affectedBelow: '3.1.10',
    cve: 'CVE-2024-33883',
    severity: 'Medium',
    score: 5.3,
    title: 'Template injection / prototype pollution via settings view options',
    fixedIn: '3.1.10',
  },
];

function parseSemverTuple(raw) {
  const cleaned = String(raw || '')
    .trim()
    .replace(/^[\^~>=<\s]+/, '')
    .split('-')[0];
  const parts = cleaned.split('.').map((n) => Number.parseInt(n, 10));
  if (parts.length < 2 || parts.some((n) => Number.isNaN(n))) return null;
  return [parts[0] || 0, parts[1] || 0, parts[2] || 0];
}

function compareSemver(a, b) {
  for (let i = 0; i < 3; i += 1) {
    if (a[i] < b[i]) return -1;
    if (a[i] > b[i]) return 1;
  }
  return 0;
}

export function scanPackageManifest(rawJson) {
  let manifest;
  try {
    manifest = typeof rawJson === 'string' ? JSON.parse(rawJson) : rawJson;
  } catch {
    throw new Error('Invalid JSON. Paste a valid package.json or package-lock.json manifest.');
  }

  const dependencies = new Map();

  // Standard package.json
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    if (manifest[field] && typeof manifest[field] === 'object') {
      for (const [name, version] of Object.entries(manifest[field])) {
        dependencies.set(name, { name, version: String(version), scope: field });
      }
    }
  }

  // package-lock.json v2/v3
  if (manifest.packages && typeof manifest.packages === 'object') {
    for (const [pkgPath, info] of Object.entries(manifest.packages)) {
      if (!pkgPath || !info?.version) continue;
      const name = pkgPath.split('node_modules/').pop();
      if (name) {
        dependencies.set(name, { name, version: String(info.version), scope: 'lockfile' });
      }
    }
  }

  if (dependencies.size === 0) {
    throw new Error('No dependencies found in manifest.');
  }

  const findings = [];
  const cleanPackages = [];

  for (const dep of dependencies.values()) {
    const advisories = ADVISORY_CATALOG.filter((a) => a.pkg === dep.name);
    const parsedVer = parseSemverTuple(dep.version);
    let matched = false;

    if (parsedVer && advisories.length > 0) {
      for (const adv of advisories) {
        const fixVer = parseSemverTuple(adv.fixedIn);
        if (fixVer && compareSemver(parsedVer, fixVer) < 0) {
          matched = true;
          findings.push({
            package: dep.name,
            installedSpec: dep.version,
            scope: dep.scope,
            cve: adv.cve,
            severity: adv.severity,
            score: adv.score,
            title: adv.title,
            fixedIn: adv.fixedIn,
            remediation: `npm install ${dep.name}@^${adv.fixedIn}`,
          });
        }
      }
    }

    if (!matched) {
      cleanPackages.push(dep);
    }
  }

  findings.sort((a, b) => b.score - a.score);

  return {
    projectName: manifest.name || 'Unnamed Manifest',
    totalPackagesScanned: dependencies.size,
    vulnerableCount: findings.length,
    cleanCount: cleanPackages.length,
    findings,
    cleanPackages,
  };
}


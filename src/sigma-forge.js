// Sigma Forge — turn a plain-language / JSON detection intent into a
// validated Sigma rule skeleton. Pure logic, defensive only, by Cyberjay.

const INTENTS = [
  { keys: ['powershell', 'encoded command', '-enc', 'encodedcommand'], technique: 'T1059.001', tactic: 'execution',
    title: 'Encoded PowerShell Execution', category: 'process_creation', product: 'windows',
    selection: { 'Image|endswith': '\\powershell.exe', 'CommandLine|contains': [' -enc ', ' -EncodedCommand '] },
    level: 'high', note: 'Encoded PowerShell is a common execution / defence-evasion pattern; legitimate admin scripts also use it, so allowlist known automation.' },
  { keys: ['mimikatz', 'lsass', 'credential dumping', 'sekurlsa'], technique: 'T1003.001', tactic: 'credential_access',
    title: 'Possible LSASS Credential Dumping', category: 'process_access', product: 'windows',
    selection: { 'TargetImage|endswith': '\\lsass.exe', 'GrantedAccess': ['0x1010', '0x1410', '0x147a'] },
    level: 'critical', note: 'Process access to LSASS with dump-capable access masks. Security products also touch LSASS — filter by source image.' },
  { keys: ['certutil', 'download cradle', 'urlcache'], technique: 'T1105', tactic: 'command_and_control',
    title: 'Certutil Download', category: 'process_creation', product: 'windows',
    selection: { 'Image|endswith': '\\certutil.exe', 'CommandLine|contains': ['-urlcache', '-decode'] },
    level: 'high', note: 'Certutil abused to download or decode payloads (ingress tool transfer).' },
  { keys: ['scheduled task', 'schtasks', 'at.exe'], technique: 'T1053.005', tactic: 'persistence',
    title: 'Scheduled Task Creation', category: 'process_creation', product: 'windows',
    selection: { 'Image|endswith': '\\schtasks.exe', 'CommandLine|contains': '/create' },
    level: 'medium', note: 'Task creation is routine for installers/updaters; alert value comes from the task action path and author.' },
  { keys: ['run key', 'registry persistence', 'currentversion\\run'], technique: 'T1547.001', tactic: 'persistence',
    title: 'Registry Run Key Persistence', category: 'registry_set', product: 'windows',
    selection: { 'TargetObject|contains': '\\CurrentVersion\\Run' },
    level: 'medium', note: 'Run/RunOnce autostart writes. Many legitimate updaters write here — pair with the value data pointing to a user-writable path.' },
  { keys: ['new service', 'service creation', 'sc create', '7045'], technique: 'T1543.003', tactic: 'persistence',
    title: 'Windows Service Creation', category: 'system', product: 'windows',
    selection: { 'EventID': 7045 },
    level: 'medium', note: 'Event 7045 (service installed). Filter on service binary path outside System32 / Program Files.' },
  { keys: ['psexec', 'lateral movement', 'remote service'], technique: 'T1021.002', tactic: 'lateral_movement',
    title: 'PsExec-Style Remote Service Execution', category: 'process_creation', product: 'windows',
    selection: { 'Image|endswith': ['\\psexec.exe', '\\psexesvc.exe'] },
    level: 'high', note: 'PsExec is also a legitimate admin tool; scope to non-admin hosts and unusual source accounts.' },
  { keys: ['account creation', 'net user', 'new local user', '4720'], technique: 'T1136.001', tactic: 'persistence',
    title: 'Local Account Creation', category: 'security', product: 'windows',
    selection: { 'EventID': 4720 },
    level: 'medium', note: 'Event 4720 (user account created). High value on servers, noisy on imaged workstations.' },
  { keys: ['whoami', 'discovery', 'systeminfo', 'net group'], technique: 'T1033', tactic: 'discovery',
    title: 'System Owner / User Discovery', category: 'process_creation', product: 'windows',
    selection: { 'Image|endswith': ['\\whoami.exe', '\\systeminfo.exe'] },
    level: 'low', note: 'Discovery commands are weak alone; use as a correlation signal, not a paging alert.' },
  { keys: ['ransomware', 'shadow copy', 'vssadmin', 'bcdedit'], technique: 'T1490', tactic: 'impact',
    title: 'Shadow Copy Deletion', category: 'process_creation', product: 'windows',
    selection: { 'Image|endswith': '\\vssadmin.exe', 'CommandLine|contains': 'delete shadows' },
    level: 'critical', note: 'Inhibit system recovery — a late-stage ransomware precursor. Rarely legitimate outside backup maintenance windows.' },
  { keys: ['mshta', 'rundll32', 'regsvr32', 'lolbin'], technique: 'T1218', tactic: 'defense_evasion',
    title: 'Signed Binary Proxy Execution', category: 'process_creation', product: 'windows',
    selection: { 'Image|endswith': ['\\mshta.exe', '\\rundll32.exe', '\\regsvr32.exe'], 'CommandLine|contains': ['http://', 'https://'] },
    level: 'high', note: 'LOLBin fetching remote content. The URL in the command line is what makes this high-fidelity.' },
  { keys: ['brute force', 'password guessing', '4625', 'failed logon'], technique: 'T1110', tactic: 'credential_access',
    title: 'Repeated Failed Logons', category: 'security', product: 'windows',
    selection: { 'EventID': 4625 },
    level: 'medium', note: 'A single 4625 is noise — this rule needs a correlation/count threshold in the SIEM, Sigma alone cannot count.' },
];

const GENERIC = {
  technique: 'T1059', tactic: 'execution', title: 'Suspicious Process Execution',
  category: 'process_creation', product: 'windows',
  selection: { 'CommandLine|contains': 'suspicious' }, level: 'medium',
  note: 'No known intent matched; a generic skeleton was generated and must be specialised before use.',
};

function yamlScalar(v) {
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  const s = String(v);
  return /[:#\[\]{}&*!|>'"%@`,]/.test(s) || s.trim() !== s ? `'${s.replace(/'/g, "''")}'` : s;
}

function selectionYaml(selection, indent = '        ') {
  const lines = [];
  for (const [field, value] of Object.entries(selection)) {
    if (Array.isArray(value)) {
      lines.push(`${indent}${field}:`);
      for (const v of value) lines.push(`${indent}    - ${yamlScalar(v)}`);
    } else {
      lines.push(`${indent}${field}: ${yamlScalar(value)}`);
    }
  }
  return lines;
}

function parseInput(input) {
  const text = String(input ?? '').trim();
  if (!text) return { empty: true, text, spec: {} };
  if (text.startsWith('{')) {
    try {
      const spec = JSON.parse(text);
      if (spec && typeof spec === 'object' && !Array.isArray(spec)) return { empty: false, text, spec, json: true };
    } catch { /* fall through: treat as free text */ }
  }
  return { empty: false, text, spec: {}, json: false };
}

export const tool = {
  id: 'sigma-forge',
  name: 'Sigma Forge',
  suite: 'SOC / Detection',
  tagline: 'Turn a detection intent into a validated Sigma rule with MITRE mapping and breadth checks.',
  mitre: ['T1059.001', 'T1003.001', 'T1105', 'T1547.001', 'T1490'],
  frameworks: ['MITRE ATT&CK', 'Sigma', 'NIST CSF DE.CM'],
  inputLabel: 'Detection intent (JSON spec or plain text)',
  sample: JSON.stringify({
    title: 'Encoded PowerShell Execution',
    intent: 'powershell encoded command spawned by Office',
    level: 'high',
    author: 'Cyberjay',
  }, null, 2),

  run(input) {
    const reasoning = [];
    const findings = [];
    const { empty, text, spec, json } = parseInput(input);

    if (empty) {
      return {
        score: 0,
        verdict: 'No input — describe the behaviour to detect, e.g. "powershell encoded command".',
        findings: [{ severity: 'info', title: 'Empty input', detail: 'Provide a JSON spec ({title, intent, level}) or a plain-text intent such as "certutil download" or "shadow copy deletion".' }],
        output: '',
        reasoning: ['Input was empty, so no rule was generated.'],
      };
    }

    reasoning.push(json ? 'Parsed input as a JSON detection spec.' : 'Input was not JSON; treating it as a free-text intent.');
    const haystack = `${spec.intent ?? ''} ${spec.title ?? ''} ${spec.description ?? ''} ${json ? '' : text}`.toLowerCase();

    const intent = INTENTS.find((i) => i.keys.some((k) => haystack.includes(k)));
    const base = intent ?? GENERIC;
    reasoning.push(intent
      ? `Matched intent keywords to ${base.technique} (${base.title}).`
      : 'No catalogued intent matched; falling back to a generic skeleton that needs specialising.');

    // Caller-supplied fields override the template where provided.
    const title = String(spec.title ?? base.title).slice(0, 120);
    const level = ['informational', 'low', 'medium', 'high', 'critical'].includes(String(spec.level ?? '').toLowerCase())
      ? String(spec.level).toLowerCase() : base.level;
    const category = String(spec.category ?? spec.logsource?.category ?? base.category);
    const product = String(spec.product ?? spec.logsource?.product ?? base.product);
    const author = String(spec.author ?? 'Cyberjay').slice(0, 60);
    const technique = String(spec.technique ?? base.technique).toUpperCase();
    const selection = (spec.selection && typeof spec.selection === 'object' && Object.keys(spec.selection).length)
      ? spec.selection : base.selection;
    const filter = (spec.filter && typeof spec.filter === 'object' && Object.keys(spec.filter).length)
      ? spec.filter : null;
    const condition = String(spec.condition ?? (filter ? 'selection and not filter' : 'selection'));

    // --- Validation of required Sigma fields -------------------------------
    const required = { title, logsource: `${product}/${category}`, detection: selection, condition, level };
    let score = 100;
    for (const [field, value] of Object.entries(required)) {
      if (value === undefined || value === null || value === '' ||
          (typeof value === 'object' && Object.keys(value).length === 0)) {
        score -= 25;
        findings.push({ severity: 'high', title: `Missing required field: ${field}`, detail: `A Sigma rule without ${field} will not convert or will not fire predictably.` });
      }
    }
    reasoning.push('Validated required Sigma fields: title, logsource, detection, condition, level.');

    if (!/^T\d{4}(\.\d{3})?$/.test(technique)) {
      score -= 15;
      findings.push({ severity: 'medium', title: 'Malformed MITRE technique ID', detail: `"${technique}" is not of the form T#### or T####.###; the attack tag would be invalid.` });
    } else {
      findings.push({ severity: 'info', title: `MITRE ATT&CK mapping: ${technique}`, detail: base.note });
    }

    // --- Breadth / false-positive checks -----------------------------------
    const values = Object.values(selection).flatMap((v) => (Array.isArray(v) ? v : [v])).map(String);
    const fields = Object.keys(selection);
    if (values.some((v) => v === '*' || v === '**')) {
      score -= 35;
      findings.push({ severity: 'critical', title: 'Overly broad rule: bare wildcard', detail: 'A selection value of "*" matches every event in the log source. Anchor on a specific image, event ID, or command-line fragment.' });
    }
    if (values.some((v) => v.replace(/[*\\]/g, '').length > 0 && v.replace(/[*\\]/g, '').length < 3)) {
      score -= 15;
      findings.push({ severity: 'medium', title: 'Overly broad rule: very short match string', detail: 'Match strings under 3 meaningful characters fire on unrelated events. Lengthen the fragment or add a second field.' });
    }
    if (fields.length === 1 && /commandline/i.test(fields[0]) && !filter) {
      score -= 15;
      findings.push({ severity: 'medium', title: 'Single-field CommandLine rule with no filter', detail: 'Command-line-only rules are noisy. Add an Image/ParentImage anchor and a filter for known-good automation.' });
    }
    if (!filter) {
      score -= 5;
      findings.push({ severity: 'low', title: 'No filter / allowlist block', detail: 'Consider a filter selection for known-good software (updaters, admin tooling) before deploying to production.' });
    }
    if (!intent) {
      score -= 25;
      findings.push({ severity: 'medium', title: 'Intent not recognised', detail: 'Generated a generic skeleton. Replace the placeholder selection with the real fields for the behaviour you want to catch.' });
    }
    if (level === 'critical' && fields.length < 2) {
      score -= 10;
      findings.push({ severity: 'medium', title: 'Critical level on a thin selection', detail: 'Paging analysts on a single-field match burns trust fast. Either add fields or lower the level.' });
    }
    reasoning.push('Checked the selection for breadth: wildcards, short fragments, single-field matches, missing filter.');

    score = Math.max(0, Math.min(100, score));
    const verdict = score >= 85 ? 'Rule is deployment-ready as a starting point — test against known-good telemetry first.'
      : score >= 60 ? 'Usable skeleton with tuning needed before production.'
      : 'Not ready: fix the flagged breadth/validation issues first.';

    const yaml = [
      `title: ${yamlScalar(title)}`,
      'id: 00000000-0000-4000-8000-000000000000  # replace with a fresh UUID before publishing',
      'status: test',
      `description: ${yamlScalar(base.note)}`,
      'references:',
      `    - https://attack.mitre.org/techniques/${technique.replace('.', '/')}/`,
      `author: ${yamlScalar(author)}`,
      'logsource:',
      `    category: ${yamlScalar(category)}`,
      `    product: ${yamlScalar(product)}`,
      'detection:',
      '    selection:',
      ...selectionYaml(selection),
      ...(filter ? ['    filter:', ...selectionYaml(filter)] : []),
      `    condition: ${yamlScalar(condition)}`,
      'falsepositives:',
      '    - Legitimate administration or software automation matching the selection',
      `level: ${level}`,
      'tags:',
      `    - attack.${base.tactic}`,
      `    - attack.${technique.toLowerCase()}`,
    ].join('\n');

    reasoning.push(`Assembled Sigma YAML for ${technique} at level "${level}"; quality score ${score}/100.`);
    return { score, verdict, findings, output: yaml, reasoning };
  },
};

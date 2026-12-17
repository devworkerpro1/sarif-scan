const fs = require('fs');
const rules = [
  {id: 'SEC001', text: 'Hardcoded token', re: /TOKEN-[A-Z0-9]{8}/, level: 'error', sev: '9.0'},
  {id: 'SEC002', text: 'Hardcoded password', re: /password\s*=\s*\S+/i, level: 'warning', sev: '5.0'}
];

const results = [];
for (const f of fs.readdirSync('src')) {
  const lines = fs.readFileSync('src/' + f, 'utf8').split('\n');
  lines.forEach((line, i) => {
    for (const r of rules) {
      if (!r.re.test(line)) continue;
      results.push({
        ruleId: r.id,
        level: r.level,
        message: { text: r.text },
        locations: [{
          physicalLocation: {
            artifactLocation: { url: 'src/' + f},
            region: { startLine: i + 1 },
          },
        }],
      });
    }
  });
}

const sarif = {
  version: '2.1.0',
  runs: [{
    tool: {driver: {
      name: 'Mini Scan',
      rules: rules.map((r) => ({
        id: r.id,
        shortDescription: {text: r.text },
        help: {text: 'Move the value to a repository secret.' },
        defaultConfiguration: { level: r.level },
        properties: { 'security-severity': r.sev, tags: ['security'] },
      })),
    }},
    results,
}],
};
fs.writeFileSync('results.sarif', JSON.stringify(sarif, null, 2));
fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, '## Mini Scan\nFindings: ' + results.length + '\n');
console.log('Findings: ' + results.length);

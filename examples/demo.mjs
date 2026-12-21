import { tool } from '../src/sigma-forge.js';
const r = tool.run(tool.sample);
console.log(`Score: ${r.score}/100`);
console.log(r.verdict);
for (const f of r.findings) console.log(`[${f.severity}] ${f.title} — ${f.detail}`);
console.log('\n' + r.output);

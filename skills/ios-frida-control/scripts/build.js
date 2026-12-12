// Cross-platform: compile every agents/*_agent.js into agents/*_agent.bundle.js (ObjC bridge bundled).
const { execFileSync } = require('child_process');
const fs = require('fs'), path = require('path');
const bin = path.join(__dirname, 'node_modules', '.bin', process.platform === 'win32' ? 'frida-compile.cmd' : 'frida-compile');
for (const f of fs.readdirSync(path.join(__dirname, 'agents')).filter(f => /_agent\.js$/.test(f))) {
  const src = path.join('agents', f), out = src.replace(/\.js$/, '.bundle.js');
  execFileSync(bin, [src, '-o', out, '-c'], { cwd: __dirname, stdio: 'inherit', shell: process.platform === 'win32' });
  console.log('built', out);
}

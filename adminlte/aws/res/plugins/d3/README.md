# D3 for the Modernize page

Vendored so the offline report needs no CDN (d3js.org and unpkg.com are often
unreachable from AWS China) and runs only reviewed code.

| File | Package | npm tarball integrity |
|---|---|---|
| d3.min.js | d3@5.16.0 (dist/d3.min.js), BSD-3-Clause | sha512-4PL5hHaHwX4m7Zr1UapXW23apo6pexCgdetdJ5kTmADpG/7T9Gkxw0M0tf/pjoB63ezCCm0u5UaFYy2aMt0Mcw== |
| d3-sankey.min.js | d3-sankey@0.7.1 (build/d3-sankey.min.js), BSD-3-Clause | sha512-KAyowBWtTLQxyXq1UhXcdCXKbuCQvL51FgqOS+fKlNTQ/4FfSWabRlWs2DezzwKyredAsOhBSQZN/i0XdeE2tQ== |

To update, download the tarball from registry.npmjs.org, check its sha512
against the registry's `dist.integrity`, and copy the same files.

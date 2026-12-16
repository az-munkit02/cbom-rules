# Third-party notices

## cipherscope

- Source: https://github.com/script3r/cipherscope, patterns.toml at commit 7d1852c
- License: MIT
- crypto-imports.json copies the include and apis regexes from patterns.toml, then adds our own entries.
- The library and symbol lists in crypto-asset/c/, cpp/, go/ and rust/ follow patterns.toml. The rules are our own opengrep rules.
- fixtures/ holds our own test files. The cipherscope test fixtures are not in this repo.

```
Copyright 2025 Isaac Elbaz

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the “Software”), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

## scanoss/open-crypto-rules

Used only as a benchmark (GPL-3.0). No rule or fixture from it is in this repo.

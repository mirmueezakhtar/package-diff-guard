# package-diff-guard

![tests](https://github.com/mirmueezakhtar/package-diff-guard/actions/workflows/tests.yml/badge.svg)

Compares two versions of an npm or PyPI package and shows what the new one can do that the old one could not: start programs, read keys, send data, hide code.

![The dashboard of package-diff-guard](docs/demo.gif)

**Why?** In 2025 and 2026, worms like Shai-Hulud and ChainDrop took over the accounts of real developers and put malware into updates of packages that people already trusted. A list of known bad packages does not help in the first hours. And since npm blocks install scripts by default, attackers hide the code in a normal function instead ([InfoWorld](https://infoworld.com/article/4224395/new-npm-malware-finds-a-way-around-install-script-defenses.html)). But the change is always visible when you compare the two versions.

```
$ package-diff-guard tree-1.0.0.tgz tree-1.0.1.tgz
tree-1.0.0.tgz -> tree-1.0.1.tgz
STOP    do not install this version before somebody has read the code  (93/100)

  HIGH   unpacks hidden text and starts something
         tree.js
  MEDIUM hard to read: a block of 856 encoded characters
         tree.js
  MEDIUM now starts a process that goes on alone in the background
         tree.js:1
  MEDIUM now starts other programs
         tree.js:1
  1 small changes, see them with --all
```

## Features

- Compares two versions from npm or PyPI, or two files
- Reports only what is new: starting programs, reading keys, sending data, hiding code
- Shows the exact line of code for each finding
- A map of all changed files, with the dangerous ones in red
- Runs in the browser, in the terminal and as a GitHub Action

**Who is it for?** Developers and teams who want to look at an update before they install it.

## Install

```bash
pip install git+https://github.com/mirmueezakhtar/package-diff-guard
```

Every [release](https://github.com/mirmueezakhtar/package-diff-guard/releases) also has the whole program as one file. Start it with `python package-diff-guard.pyz`. It needs Python 3.10 or newer and no other libraries.

## Dashboard

```bash
package-diff-guard ui
```

Type a package and two versions, or choose two files. Every finding shows the line of code it is about.

The page runs on your computer, and only your computer can open it.

## Screenshots

### Compare two versions

Type a package, the version you have and the version you want. The example is an invented package whose new version hides code in a normal function.

![Compare two versions](docs/screen-registry.png)

### Dark colors and phone

<img src="docs/dark.png" width="640" alt="Dark colors"> <img src="docs/phone.png" width="190" alt="On a phone">

## How it works

```mermaid
flowchart LR
  A[Old version] --> C[Read in memory]
  B[New version] --> C
  C --> D[What can each file do?]
  D --> E[Keep only what is new]
  E --> F{Score}
  F -->|0 to 24| G[OK]
  F -->|25 to 69| H[Review]
  F -->|70 and more| I[Stop]
```

## Use

```bash
package-diff-guard npm:express@4.19.2 npm:express@4.21.2
package-diff-guard pypi:requests==2.31.0 pypi:requests==2.32.3
package-diff-guard old.tgz new.tgz
package-diff-guard node_modules/some-package npm:some-package@2.0.0
```

| Result | Points | Meaning |
|---|---|---|
| OK | 0 to 24 | no new risky behavior found |
| REVIEW | 25 to 69 | look at the changes before you update |
| STOP | 70 to 100 | do not install before somebody has read the code |

`--fail-on review` or `--fail-on stop` sets when the exit code is 1, for CI. `--json` is for scripts, `--all` shows small changes too.

## What it looks for

- **Installation:** new or changed install scripts, `binding.gyp`, code in `setup.py`, `.pth` files that Python runs at every start
- **Stealing:** places of keys (`.npmrc`, `.aws`, `.ssh`, tokens), all environment variables at once, cloud metadata
- **Sending:** new addresses, webhooks of Slack, Telegram or Discord, blockchains
- **Hiding:** encoded blocks, `eval`, names like `_0x3f2a`, code behind 200 spaces, new program files
- **Spreading:** `npm publish`, `git push`, changes to GitHub workflows and to settings of AI tools

Two together count most: a file that reads keys **and** can send something, or a file that unpacks text **and** starts a program.

Only new things are reported. A package for web requests may use the network. If a package could do something before, but in another file, it gets a third of the points, and code in tests a quarter.

## Does it cry wolf?

Checked on 22 real updates, among them express, axios, vite, webpack, typescript, react, eslint, requests, flask, urllib3 and pydantic: **19 OK, 3 REVIEW, 0 STOP.** The three were vite 5 to 6, typescript 5.6 to 5.7 and prettier 3.3 to 3.4, all with very large bundled files.

The attacks in the tests are written after public reports. No real malware is in this repo, and the detection rate on real malware was not measured.

## Safety

Packages are read in memory. Nothing is installed, unpacked to the disk or run. Archives that are too large, or larger than they say, are refused.

## Limitations

- It searches for patterns and does not understand the code. Somebody who knows the rules can write around them. OK means "nothing found", not "safe".
- Only the package itself is compared. New dependencies are listed, their code is not checked.
- Files above 5 MB are listed and not searched.
- For PyPI, the source package is used if there is one. The wheel can be different.

## GitHub Action

```yaml
- uses: mirmueezakhtar/package-diff-guard@main
  with:
    old: npm:express@4.19.2
    new: npm:express@4.21.2
    fail-on: stop
```

The result is also shown on the summary page of the run.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT. The font of the dashboard is [Archivo](https://github.com/Omnibus-Type/Archivo), under the SIL Open Font License.

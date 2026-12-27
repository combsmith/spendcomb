# Hash-locked workflow dependencies

GitHub Actions workflows install Python packages exclusively from these lock
files with `pip install --require-hashes --only-binary :all:` to satisfy the
OpenSSF Scorecard `Pinned-Dependencies` check and allow `dependency-audit`
(`pip-audit`) to auto-discover and scan every extra (`requirements.txt`).
The project itself is then installed with
`pip install --no-deps --no-build-isolation -e .`.

| Lock | Used by | Interpreter | Covers |
| --- | --- | --- | --- |
| `minimal/requirements.txt` | `ci.yml` (`minimal-deps-gate`) | universal, 3.11+ | runtime (`PyYAML`) + build backend |
| `ci/requirements.txt` | `ci.yml`, `sonarcloud.yml` | universal, 3.11+ | runtime + `test` + `beancount` + `fava` + `mcp` + build backend |
| `ci-ml/requirements.txt` | `ci.yml` (`python-ml`) | universal, 3.11+ | runtime + `test` + `ml` + build backend |
| `browser/requirements.txt` | `ci.yml` (`browser-smoke`) | universal, 3.11+ | runtime + `test` + `browser` (`playwright`) + build backend |
| `build/requirements.txt` | `publish.yml` (Phase 3) | 3.12 | `build` extra (`build`, `twine`) + build backend |
| `mutation/requirements.txt` | `mutation.yml` (Phase 1) | 3.12 | runtime + `test` + `beancount` + `fava` + `mcp` + `mutation` + build backend |
| `copilot/requirements.txt` | `copilot-setup-steps.yml` | 3.12 | runtime + `dev` + build backend |

## Regenerating

Compile only against the default PyPI index (`https://pypi.org/simple`):

```bash
uv pip compile pyproject.toml requirements/build-backend.in \
  --universal --python-version 3.11 --generate-hashes --no-annotate \
  -o requirements/minimal/requirements.txt

uv pip compile pyproject.toml requirements/build-backend.in \
  --extra test --extra beancount --extra fava --extra mcp \
  --universal --python-version 3.11 --generate-hashes --no-annotate \
  -o requirements/ci/requirements.txt

uv pip compile pyproject.toml requirements/build-backend.in \
  --extra build --python-version 3.12 --generate-hashes --no-annotate \
  -o requirements/build/requirements.txt

uv pip compile pyproject.toml requirements/build-backend.in \
  --extra test --extra beancount --extra fava --extra mcp --extra mutation \
  --universal --python-version 3.11 --generate-hashes --no-annotate \
  -o requirements/mutation/requirements.txt

uv pip compile pyproject.toml requirements/build-backend.in \
  --extra dev --python-version 3.12 --generate-hashes --no-annotate \
  -o requirements/copilot/requirements.txt

uv pip compile pyproject.toml requirements/build-backend.in \
  --extra test --extra browser --universal --python-version 3.11 \
  --generate-hashes --no-annotate \
  -o requirements/browser/requirements.txt
```

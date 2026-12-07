# Contributing to oaf-api

Thank you for your interest in contributing to oaf-api, part of OpenAgenticFramework! We welcome contributions from the community.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [How to Contribute](#how-to-contribute)
- [Development Workflow](#development-workflow)
- [Coding Standards](#coding-standards)
- [Commit Guidelines](#commit-guidelines)
- [Pull Request Process](#pull-request-process)
- [Contributor License Agreement](#contributor-license-agreement)

## Code of Conduct

By participating in this project, you agree to maintain a respectful and inclusive environment. We expect all contributors to:

- Be respectful and constructive
- Welcome newcomers and help them get started
- Focus on what is best for the community
- Show empathy towards other community members

## Getting Started

1. **Fork the repository** on GitHub
2. **Clone your fork** locally:
   ```bash
   git clone https://github.com/<your-username>/oaf-api.git
   cd oaf-api
   ```
3. **Add upstream remote**:
   ```bash
   git remote add upstream https://github.com/OpenAgenticFramework/oaf-api.git
   ```
4. **Install dependencies** and run the checks: see [Commands](#commands) below.
5. **Create a branch** for your work:
   ```bash
   git checkout -b feature/your-feature-name
   ```

## How to Contribute

### Reporting Bugs

Before creating a bug report:
- Check the [existing issues](https://github.com/OpenAgenticFramework/oaf-api/issues) to avoid duplicates
- Collect information about the bug (version, OS, error messages, etc.)

When filing a bug report, include:
- Clear title and description
- Steps to reproduce
- Expected vs actual behavior
- Screenshots (if applicable)
- Environment details

### Suggesting Enhancements

Enhancement suggestions are welcome! Please:
- Check existing issues and discussions first
- Provide a clear use case
- Explain why this enhancement would be useful
- Consider backward compatibility

### Code Contributions

We welcome code contributions for:
- Bug fixes
- New features
- Performance improvements
- Documentation improvements
- Test coverage

## Development Workflow

1. **Sync with upstream**:
   ```bash
   git fetch upstream
   git checkout main
   git merge upstream/main
   ```

2. **Create a feature branch**:
   ```bash
   git checkout -b feature/your-feature-name
   ```

3. **Make your changes** following our coding standards

4. **Write tests** for new functionality

5. **Run tests and the linter** to ensure nothing breaks: see [Commands](#commands).


7. **Commit your changes** following commit guidelines

8. **Push to your fork**:
   ```bash
   git push origin feature/your-feature-name
   ```

9. **Open a Pull Request** on GitHub

### Commands

Run these from the repository root. CI runs the same ones.

Setup needs read access to the private `oaf-kernel` over SSH (your own key, or the deploy key loaded in
an SSH agent).

| What | Command |
|---|---|
| Install | `uv sync` (CI: `uv sync --frozen`) |
| Lint | `uv run ruff check .` and `uv run ruff format --check .` |
| Typecheck | `uv run mypy src` (the check is pinned to `platform = "linux"` in `pyproject.toml`, because the image runs on Linux only and typeshed declares `os.getresuid`/`getresgid` there alone; so it answers the same on a Mac as on the runners, and no local flag is needed) |
| Database-access lint (no `set_config('app.` or bare `session.begin()` outside the kernel) | `uv run oaf-lint src` |
| Unit tests | `uv run pytest -q -rA --ignore=tests/db --ignore=tests/contract --ignore=tests/m03 --ignore=tests/m01 --ignore=tests/m13 --ignore=tests/m02 --ignore=tests/m04 --ignore=tests/m05 --ignore=tests/m06 --ignore=tests/m08 --ignore=tests/m15 --ignore=tests/m17 --ignore=tests/isolation --ignore=tests/events --ignore=tests/m18 --ignore=tests/m12/test_rate_limit_db.py` |
| Database tests (Postgres 16; must show 0 skipped) | `OAF_TEST_DATABASE_URL=postgresql://postgres:postgres@localhost:<port>/postgres CI=true uv run pytest -q -rA tests/db tests/contract tests/m03 tests/m01 tests/m13 tests/m02 tests/m04 tests/m05 tests/m06 tests/m08 tests/m15 tests/m17 tests/m18 tests/events tests/m12/test_rate_limit_db.py` |
| Contract suites against the real modules | `OAF_TEST_DATABASE_URL=… CI=true uv run pytest -q tests/contract` |
| Isolation suite (must show 0 skipped) | `OAF_TEST_DATABASE_URL=… CI=true uv run pytest -q -rA tests/isolation` |
| Bootstrap roles | `OAF_BOOTSTRAP_ADMIN_URL=postgresql://postgres:postgres@localhost:<port>/postgres uv run oaf-migrate bootstrap --secrets-dir <dir>` |
| Migrate, then the guard | `uv run oaf-migrate upgrade --module oaf --migrations oaf_api.db.migrations.oaf --database-url postgresql://oaf_owner:<pw from <dir>/oaf_owner.password>@localhost:<port>/oaf` |
| Run the API locally | `OAF_DATABASE_URL=… OAF_ADMISSION_PASSWORD_FILE=<secrets>/oaf_admission.password uv run uvicorn oaf_api.app:create_app --factory --port 8000` |
| Run the internal listener locally (ADR 0020 point 1; never published off the internal network) | `OAF_DATABASE_URL=… OAF_ADMISSION_PASSWORD_FILE=<secrets>/oaf_admission.password uv run uvicorn oaf_api.app:create_internal_app --factory --port 9000` |
| Run `oaf-auth`, `oaf-worker`, `oaf-sweeper`, `oaf-admin` | |
| Guard at a phase | `uv run python -m oaf_api.db.guard --phase <n>` |
| Build the image | `docker build --ssh default --build-arg BUILD_COMMIT=$(git rev-parse HEAD) -t oaf-api:dev .` |

`OAF_TEST_DATABASE_URL` must be a superuser on a Postgres 16 that is yours alone: the tests create and
drop roles cluster-wide. Without it the database tests skip, and under `CI=true` they fail, which is what
you want. Start one on `a machine with enough memory` or `a machine with enough memory` only, named for this project, and remove it after:

```bash
docker run -d --name oaf-smoke-pg-<you> -e POSTGRES_PASSWORD=postgres -p 127.0.0.1::5432 postgres:16
docker port oaf-smoke-pg-<you> 5432      # the <port> above
docker rm -f oaf-smoke-pg-<you>          # when done
```

CI (`test.yml`) runs four jobs on the self-hosted runner: `test` (lint, format, mypy, `oaf-lint`, unit
tests), `db-tests`, `isolation` (the tenant isolation suite, ADR 0014's phase 1 gate) and `guard`
(bootstrap, then migrate on an empty Postgres 16; the post-upgrade guard fails the job on any finding). `image.yml` builds the image on every pull request and pushes to GHCR on
tags and on every push to `main` (tagged `sha-<commit>` and `main`, digest in the job summary), never on
a dispatch (ADR 0021 point 9). `kernel-contract.yml` runs `tests/contract` nightly against
`oaf-kernel`'s `main`, and on dispatch against a named kernel commit, installed in place of the pin.
`licences.yml` checks every runtime dependency's licence with `scripts/licences/` (a copy of the glue
repository's shared check at v0.1.0 plus one alias; the allowlist is verbatim and changes there first).
`openapi.yml` checks that `openapi/v1.json` matches the code and the tenant-naming and schema-name rules,
and runs `oasdiff breaking` against every released API version (fails closed; skipped only while the
forge lists no release). Regenerate the document with `uv run python scripts/export_openapi.py --write`
after any change to a public route; `oasdiff` comes from `scripts/install_oasdiff.sh` (pinned, checksummed).

## Coding Standards

### General Guidelines

- Write clear, readable, and maintainable code
- Follow existing code style and patterns
- Add comments for complex logic
- Keep functions small and focused
- Avoid code duplication

### Language-Specific Standards

- Backend: Python, FastAPI. Frontend: React, TypeScript.
- Design rules specific to this repository are in [docs/development.md](docs/development.md).

### Testing

- Write unit tests for new functionality
- Maintain or improve test coverage
- Ensure all tests pass before submitting PR
- Include integration tests where appropriate

## Commit Guidelines

We follow the [Conventional Commits](https://www.conventionalcommits.org/) specification:

```
<type>(<scope>): <subject>

<body>

<footer>
```

### Types

- **feat**: New feature
- **fix**: Bug fix
- **docs**: Documentation changes
- **style**: Code style changes (formatting, missing semicolons, etc.)
- **refactor**: Code refactoring
- **perf**: Performance improvements
- **test**: Adding or updating tests
- **chore**: Maintenance tasks

### Examples

```
feat(auth): add OAuth2 authentication

Implement OAuth2 authentication flow using the authorization code grant.
Includes token refresh and revocation.

Closes #123
```

```
fix(api): handle null response in user endpoint

Add null check to prevent crash when API returns empty response.

Fixes #456
```

## Pull Request Process

1. **Update documentation** if needed
2. **Add tests** for new functionality
3. **Ensure CI passes** (all tests and linting)
4. **Update CHANGELOG.md** with your changes
5. **Request review** from maintainers
6. **Address feedback** promptly and professionally
7. **Squash commits** if requested (we may do this when merging)

### PR Checklist

- [ ] Code follows project style guidelines
- [ ] Tests added/updated and passing
- [ ] Documentation updated
- [ ] Commits follow commit guidelines
- [ ] No breaking changes (or documented if necessary)
- [ ] CHANGELOG.md updated

## Contributor License Agreement

Before we can merge your first pull request you must sign our Contributor License Agreement. A bot posts the agreement on your pull request; reply with the statement it asks for.

Everything here is under the **Apache License 2.0**. See [LICENSE](LICENSE).

Your contribution is licensed under that same license. You keep the copyright in what you
write; the agreement is a license grant, not an assignment.

## Questions?

If you have questions about contributing, please:
- Check existing documentation
- Search closed issues
- Ask in GitHub Discussions
- Contact us at contact@ainvirion.com

---

Thank you for contributing to OpenAgenticFramework!

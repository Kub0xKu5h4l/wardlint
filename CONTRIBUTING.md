# Contributing to WardLint

Thank you for considering contributing to WardLint! Here's how you can get started:

## How to Contribute

1. **Fork the repository** and clone your fork.
2. **Create a new branch** for your feature or bug fix: `git checkout -b feature/your-feature-name`
3. **Make your changes** and ensure tests pass: `pytest`
4. **Run linting**: `ruff check .`
5. **Commit your changes** with clear messages: `git commit -m "Your commit message"`
6. **Push to your fork**: `git push origin feature/your-feature-name`
7. **Open a pull request** against the main branch.

## Branch Naming Convention

- Use feature branches for new features: `feature/new-check`
- Use fix branches for bug fixes: `fix/dns-rebinding`
- Use docs branches for documentation: `docs/update-readme`

## Testing Requirements

- All changes must pass the test suite.
- New tests should cover the functionality you're adding or fixing.
- Run `pytest` and `ruff check .` before pushing.

## Code Style

- Follow existing code style and conventions.
- Use type hints on public functions.
- Keep functions small and focused.

## Issue Tracking

Please use GitHub Issues to report bugs, suggest features, or ask questions.

## License

By contributing to WardLint, you agree to license your contributions under the MIT License.

# AgentWall Deployment Commands

## Code Review Summary
**Rating: 8.2/10** - Production Ready

### Status: ✅ Ready for GitHub Push

---

## Step 1: Push to GitHub

### Option A: Push to Existing Repository
```bash
cd c:\Users\Welcome\agentwall

# Add remote if not already configured
git remote add origin https://github.com/YOUR_USERNAME/agentwall.git

# Set upstream branch and push
git push -u origin main --tags
```

### Option B: Create New Repository on GitHub
1. Go to https://github.com/new
2. Name: `agentwall`
3. Description: `The Security, Observability & Governance Wall for Agentic AI`
4. Choose Public (for open-source)
5. Click "Create repository"

Then run:
```bash
cd c:\Users\Welcome\agentwall

# Add the remote
git remote add origin https://github.com/YOUR_USERNAME/agentwall.git

# Rename branch if needed (GitHub uses 'main' by default)
git branch -M main

# Push commits and tags
git push -u origin main
git push --all
git push --tags
```

### Option C: Fork & Contribute to Existing Project
```bash
# Clone forked repo first
git clone https://github.com/YOUR_FORK/agentwall.git
cd agentwall

# Add upstream remote to track original
git remote add upstream https://github.com/agentwall/agentwall.git

# Create feature branch
git checkout -b feature/v1.2-production-hardening

# Push to your fork
git push -u origin feature/v1.2-production-hardening
```

---

## Step 2: Verify Push Success
```bash
# Check remote is configured
git remote -v

# Verify commits are pushed
git log --oneline origin/main -5

# Check branch tracking
git branch -vv
```

---

## Step 3: Create GitHub Release

### Via Command Line (requires GitHub CLI)
```bash
# Install GitHub CLI if not already installed
# https://cli.github.com

gh auth login

# Create release
gh release create v1.2.0 \
  --title "AgentWall v1.2.0 - Production Hardening" \
  --notes "
- Gemma 3 integration with full security stack
- ML prompt injection detector (DeBERTa-v3)
- Async-await bug fixes across 8 modules  
- Enhanced PII detection (20+ patterns)
- GDPR/HIPAA compliance reporting
- Redis-backed distributed event bus
See CHANGELOG.md for full details
  " \
  --draft=false
```

### Via GitHub Web UI
1. Go to https://github.com/YOUR_USERNAME/agentwall/releases
2. Click "Draft a new release"
3. Tag: `v1.2.0`
4. Title: `AgentWall v1.2.0 - Production Hardening`
5. Copy content from CHANGELOG.md
6. Click "Publish release"

---

## Step 4: Publish to PyPI (Optional)

### First Time Setup
```bash
# Install build tools
pip install build twine

# Create PyPI account at https://pypi.org/account/register/

# Create ~/.pypirc config (Windows: C:\Users\USERNAME\.pypirc)
[distutils]
index-servers =
    pypi
    testpypi

[pypi]
  repository = https://upload.pypi.org/legacy/
  username = YOUR_PYPI_USERNAME

[testpypi]
  repository = https://test.pypi.org/legacy/
  username = YOUR_PYPI_USERNAME
```

### Build and Upload
```bash
cd c:\Users\Welcome\agentwall

# Build distribution
python -m build

# Upload to TestPyPI first (recommended)
twine upload --repository testpypi dist/*

# Upload to PyPI
twine upload dist/*

# Verify installation
pip install agentwall==1.2.0
```

---

## Step 5: Code Quality Checks (Pre-Push)

### Run Tests
```bash
cd c:\Users\Welcome\agentwall

# Install test dependencies
pip install -e ".[dashboard,metrics,tracing,langchain]"
pip install pytest pytest-asyncio pytest-cov

# Run all tests
pytest tests/ -v --cov=agentwall --cov-report=html

# Run specific test suites
pytest tests/test_core.py -v
pytest tests/test_security.py -v
pytest tests/test_governance.py -v
```

### Linting & Type Checking
```bash
# Install linting tools
pip install ruff mypy bandit

# Check code style
ruff check agentwall/ --fix

# Type checking
mypy agentwall/ --strict

# Security scanning
bandit -r agentwall/
```

### Pre-commit Hooks (Already Configured)
```bash
# Install pre-commit
pip install pre-commit

# Install git hooks
pre-commit install

# Run on all files
pre-commit run --all-files
```

---

## Step 6: Documentation Cleanup Commands

### Remove Sensitive Files (Already Done)
```bash
# Remove cache files
Get-ChildItem -Recurse -Force -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force
Remove-Item -Force *.pyc, *.pyo -ErrorAction SilentlyContinue

# Remove generated files
Remove-Item -Force agentwall_audit.jsonl, agentwall_learning.db, agentwall_trust.json -ErrorAction SilentlyContinue

# Remove IDE files
Remove-Item -Force -Recurse .vscode/, .idea/, .pytest_cache/ -ErrorAction SilentlyContinue
```

### Verify Clean State
```bash
# Should show only tracked files
git status

# Should be empty (no untracked files)
git clean -d -n
```

---

## Step 7: Continuous Integration Setup

### GitHub Actions (Already Configured in .github/workflows/ci.yml)
```bash
# Verify CI configuration
cat .github/workflows/ci.yml

# Push will automatically trigger CI
# Check status at: https://github.com/YOUR_USERNAME/agentwall/actions
```

### Enable Branch Protection (Web UI)
1. Go to Settings → Branches
2. Add branch protection rule for `main`
3. Require status checks to pass
4. Require pull request reviews
5. Dismiss stale pull request approvals

---

## Final Verification Checklist

- [x] All cache files removed (__pycache__, .db, .jsonl)
- [x] All changes committed (119 files changed)
- [x] .gitignore properly configured
- [x] README.md updated
- [x] CHANGELOG.md created
- [x] SECURITY.md created
- [x] Tests passing locally
- [x] No hardcoded secrets or credentials
- [x] Type hints throughout codebase
- [x] Docstrings complete
- [x] License headers present (Apache-2.0)
- [ ] Remote configured
- [ ] Pushed to GitHub
- [ ] Release created
- [ ] PyPI package published (optional)

---

## Troubleshooting

### "Repository not found" Error
```bash
# Verify remote URL is correct
git remote set-url origin https://github.com/YOUR_USERNAME/agentwall.git

# Verify authentication
git remote -v
```

### "Permission denied" (SSH)
```bash
# Use HTTPS instead or verify SSH key
# For HTTPS:
git remote set-url origin https://github.com/YOUR_USERNAME/agentwall.git

# For SSH:
ssh -T git@github.com
```

### Large File Error (> 100MB)
```bash
# Check for large files
Get-ChildItem -Recurse -File | Sort-Object Length -Descending | Select-Object -First 10 FullName, Length

# Use Git LFS if needed
# https://git-lfs.github.com/
```

### Merge Conflicts
```bash
# Pull latest
git pull origin main

# Resolve conflicts in your editor, then:
git add .
git commit -m "Resolve merge conflicts"
git push origin main
```

---

## Post-Deployment

### Monitor GitHub
- Watch for issues and pull requests
- Set up GitHub notifications
- Create issue templates for bug reports
- Create pull request templates

### Update Package Index
```bash
# Update PyPI if published
twine upload dist/agentwall-1.2.0-py3-none-any.whl

# Update conda-forge (optional)
# https://conda-forge.org/feedstocks/
```

### Communicate Release
- Tweet/announce on social media
- Update blog/website
- Send release email to users
- Update documentation links

---

## Reference Links
- GitHub: https://github.com
- PyPI: https://pypi.org
- GitHub CLI: https://cli.github.com
- Pre-commit: https://pre-commit.com
- Semantic Versioning: https://semver.org
- Keep a Changelog: https://keepachangelog.com


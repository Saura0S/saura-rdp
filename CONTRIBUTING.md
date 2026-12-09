# Contributing to BionicRemote Suite

Thank you for helping improve **BionicRemote Suite**!

## Development Setup

```bash
git clone https://github.com/Saura0S/saura-rdp.git
cd saura-rdp
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Verification Checks Before Opening a Pull Request

1. Compile all Python modules:
   ```bash
   python3 -m compileall -q app.py bionic_remote tests
   ```
2. Run the full unit test suite:
   ```bash
   python3 -m unittest discover -s tests -v
   ```
3. Validate Bash script syntax and lint rules:
   ```bash
   bash -n remote_access.sh install_kali.sh
   shellcheck remote_access.sh install_kali.sh
   ```
4. Ensure all `.sh`, `.py`, `.md`, and `.txt` files retain `LF` line endings.

## Coding & Safety Conventions

- Never introduce `shell=True` subprocess calls or pass secrets in command-line arguments.
- Preserve strict private-network (`RFC1918` / loopback / link-local) validation across any new discovery or remote connection feature.
- Add unit tests in `tests/test_suite.py` for any new parser, validator, or storage logic.

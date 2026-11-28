# SSH Brute-Force Log Detector

A Python script that parses Linux authentication logs (`auth.log`) to detect repeated failed SSH login attempts and flag potential brute-force sources.

## Features
- Parses failed SSH password attempts and extracts source IP addresses
- Configurable failed-attempt threshold (`--threshold`)
- Outputs a clear summary of suspicious IPs and total failed attempts

## Usage
```bash
python3 detector.py sample_auth.log --threshold 3


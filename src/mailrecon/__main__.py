"""Allow `python -m mailrecon` (useful when the `mailrecon` command is not on PATH)."""

from mailrecon.main import run

if __name__ == "__main__":
    run()

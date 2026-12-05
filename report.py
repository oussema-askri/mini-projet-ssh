"""Point d'entrée : analyse un journal SSH et génère le rapport.

    python report.py data/SSH_2k.log
    python report.py data/SSH_2k.log --threshold 5 --window 10 --users 5 --json --ml
    python report.py /var/log/auth.log --follow
"""

import sys

from sshdetect.cli import main

if __name__ == "__main__":
    sys.exit(main())

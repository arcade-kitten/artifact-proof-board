# Contributing

Keep the checker offline, auditable, standard-library only and conservative. New functionality needs automated positive and negative tests. Never add real project fixtures, credentials, private audio, logs, user records or personal identifiers. Synthetic fixtures only. Preserve the distinction between declared status, observed file identity and semantic quality.

Run `python -B -m unittest discover -s tests -v` before proposing a change. Test Windows and POSIX path behavior when practical. Document untested platform features instead of claiming broad coverage. Report security concerns privately to the maintainer after a release contact has been established.

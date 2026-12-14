# SAEnguine: MediaTek mt_wifi research kit

- `PLAYBOOK.md`: engagement playbook (targets, setup, step-by-step usage, evidence, reporting)
- `mtpoc/`: PoC code, unmodified copy of https://git.sr.ht/~paravoid/mtpoc at upstream commit `7db9974` ("init")

Source article: https://subjective.work/blog/saenguine/en.html (2026-12-12)

Quick start:
```bash
cd mtpoc && make && sudo python3 run.py --scan-only
```

For authorized testing only. Scripts 05 and 06 reboot the target AP.

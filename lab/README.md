# The lab

`run_lab.sh` starts an SSH server that listens only on `127.0.0.1`, creates three test users,
and logs in to it from different loopback addresses. Nothing leaves the machine.

It creates users and installs packages, so run it in a throwaway container. From the
project folder:

```bash
docker run --rm -v "$PWD:/work" -w /work ubuntu:24.04 bash lab/run_lab.sh /work/my-lab.log
python ssh_detector.py my-lab.log
```

Only attack systems that you own or have written permission to test.

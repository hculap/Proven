# Does Proven R10 work on this Mac?

You are a coding agent on a Mac, and your user gave you this folder. Find out whether a person with a Mac can use Proven inside an x86-64 Linux container, and bring back a report. Talk to your user in their language.

Proven is an experimental API framework for coding agents. Its SDK is a program for Linux x86-64 with AVX2 ([public guide](https://provenapi.org/start.md)). The whole trial below passed in such a container on a hosted x86-64 Linux machine in about 10 minutes. In a container on a hosted Intel Mac the installation took about 25 minutes, and `proven new` had not finished 19 minutes later when we stopped the trial. On Apple Silicon no full proof has finished so far, and step 2 has the results. "It does not work, because …" is as useful as "it works".

## Rules

1. **Ask first.** One question at the start is enough. Name the download (about 2.5 GB), the disk (up to 30 GB), the time (unknown on an Intel Mac, where our hosted trial was unfinished after an hour, and a few minutes or several hours on Apple Silicon) and anything you have to install. Everything stays in one container and one volume, which you offer to remove at the end.
2. **A refusal or a crash of Proven is a result.** Write it down. Don't change the scripts, the SDK or its checks to get past it. You may change how Linux runs, as step 2 describes.
3. **Send nothing.** The outcome is one ZIP file for your user.
4. **No private data in the report.** The scripts record nothing about the Mac itself. Check what you write in the notes: no user name, no host name, no path of the user.

## 1. Look at the Mac

```sh
sw_vers; uname -m; sysctl -n machdep.cpu.brand_string hw.memsize hw.ncpu; df -h /
docker version; docker context ls; docker info --format '{{.OperatingSystem}} {{.NCPU}} {{.MemTotal}}'
```

`arm64` means Apple Silicon, `x86_64` an Intel Mac. The Linux side needs at least 8 GB of memory, 4 processors and 30 GB of free disk. If the user has Docker Desktop, OrbStack or Colima, use it. If there is nothing, suggest Docker Desktop or Colima. Colima is free and needs no window. On an Intel Mac Homebrew compiles Go, Lima and the Docker client, which took about 9 minutes on a hosted Mac:

```sh
brew install colima docker
colima start proven --vm-type vz --cpu 4 --memory 8 --disk 60                 # Intel
colima start proven --vm-type vz --vz-rosetta --cpu 4 --memory 8 --disk 60    # Apple Silicon
```

## 2. Look at the processor that Linux sees

Proven needs twelve processor features and refuses to start when `/proc/cpuinfo` does not name one of them. This prints what is missing:

```sh
docker run --rm --platform linux/amd64 ubuntu:24.04 bash -c '
  /lib64/ld-linux-x86-64.so.2 --help | grep x86-64-v3
  for f in avx avx2 bmi1 bmi2 f16c fma movbe abm sse4_2 popcnt cx16 lahf_lm; do
    grep -qw $f /proc/cpuinfo || echo "missing $f"
  done; echo DONE'
```

You want to see `x86-64-v3 (supported, searched)` and no `missing` line.

**An Intel Mac** should pass at once, as the hosted one did. How fast Proven runs there is open: on the hosted Mac the installation took 25 minutes instead of about one. Go on with step 3.

**Apple Silicon** has to emulate the processor, and we expect trouble. Write down what each variant prints:

- **A. Rosetta**, a quick look. Docker Desktop: Settings, General, "Use Rosetta for x86_64/amd64 emulation on Apple Silicon". OrbStack uses it by default. Colima needs `--vz-rosetta`. A published copy of what Rosetta reports has no `abm`, so we expect at least `missing abm`. On an M1 Pro with Docker Desktop, AVX and AVX2 were missing as well. With `ROSETTA_ADVERTISE_AVX=1` only `abm` was missing. If nothing is missing, go on with step 3.
- **B. A whole emulated machine**. On a hosted M1 Mac with 3 processors and 5 GB of memory for Linux it had every feature, and the trial of the preview passed. The installation and that trial took 47 minutes. The full proof and the build ended with `TIMEOUT` after 25 to 27 minutes each, before the proof itself began. On an M1 Pro the preview worked too, with an answer 3 to 4 seconds after a save, but the full proof and the build crashed in each of its two runs with Bazel status 134. The agent there suspects a fault in QEMU and proposes a single-threaded QEMU as the next attempt, which the commands below do not set up. Try variant B only if your user agrees to about two and a half hours, or more if the proof gets further:

  ```sh
  brew install colima docker qemu lima-additional-guestagents
  colima start proven-x86 --arch x86_64 --vm-type qemu --cpu-type max --cpu 4 --memory 8 --disk 60
  ```

Leave out Docker without Rosetta, where QEMU emulates single programs. We tried it on a hosted ARM machine, and the installer of Proven refused with `AVX2 unavailable`.

If no variant passes, or your user does not want to wait for B, that is the answer. Skip to step 6 and say so.

## 3. Start the container

Run this in the folder of this file. The names are used below.

```sh
docker volume create proven-test
docker run -d --name proven-test --init --platform linux/amd64 \
  -p 127.0.0.1:8090:8090 -v proven-test:/home/tester ubuntu:24.04 sleep infinity
docker cp linux proven-test:/kit
docker exec proven-test bash /kit/setup.sh container
docker exec -u tester -w /home/tester proven-test bash kit/run.sh check
```

`CHECK OK` means that the processor, the commands, 26 GB of free disk and port 8080 are there. It does not look at the memory. Otherwise each `MISSING:` line names what is wrong. If the variant is at fault, remove the container and the volume, and try the next variant.

## 4. Run the trial

It downloads and installs the signed SDK, previews APIs that nobody reviewed, makes a mistake and repairs it, waits for a full proof, and builds the program. `PATIENCE` makes the trial wait longer. Use 2 on an Intel Mac or with Rosetta and 20 on a whole emulated machine.

```sh
caffeinate -i -t 21600 & echo $!  # keeps the Mac awake for up to six hours, `kill NUMBER` ends it
docker exec -d -u tester -w /home/tester -e PATIENCE=2 proven-test \
  bash -c 'bash kit/run.sh all > all.log 2>&1'
docker exec proven-test tail -n 5 /home/tester/all.log
```

Look at the log every few minutes. It ends with `PACKED`. If the preview worked but the proof runs for more than three hours, stop it with `docker restart proven-test`. That is a finding too.

## 5. Look at it from the Mac

A person wants to see the answer in the browser of the Mac. The service listens only inside the container, so a small relay passes it on to port 8090.

```sh
docker exec -d -u tester -w /home/tester -e PATIENCE=2 proven-test \
  bash -c 'bash kit/run.sh serve > serve.log 2>&1'
docker exec proven-test tail -n 3 /home/tester/serve.log   # wait for READY
curl -i http://127.0.0.1:8090/hello                         # or open it in the browser
docker exec -u tester -w /home/tester proven-test bash kit/run.sh stop
```

Expect `{"message":"Hello, world!"}`.

## 6. Bring back the report

Pack what there is, which also writes the empty notes. Fill them in, put them back and pack once more:

```sh
docker exec -u tester -w /home/tester proven-test bash kit/run.sh report
docker cp proven-test:/home/tester/proven-test/NOTES.md NOTES.md
# fill in NOTES.md
docker cp NOTES.md proven-test:/home/tester/proven-test/NOTES.md
docker exec proven-test chown tester:tester /home/tester/proven-test/NOTES.md
docker exec -u tester -w /home/tester proven-test bash kit/run.sh report
docker cp proven-test:/home/tester/proven-test/proven-report.zip ./proven-macos-report.zip
```

If no container ever started, fill in `linux/NOTES.template.md` with the output of steps 1 and 2 and hand over that file. Then tell your user in three or four sentences whether it works, how fast it was, what they had to do first, and where the file is. They pass it on to the maintainer.

## 7. Clean up

Ask, then remove what you made: `docker rm -f proven-test; docker volume rm proven-test`. If you started a Colima profile for this, `colima delete --data proven` removes it with everything in it. The profile of variant B is `proven-x86`.
